# AAT 1 · Secure client-server communication

A client and a multi-client server that exchange text messages over TCP. Every message and every acknowledgment is encrypted and authenticated with **AES-256-GCM**, using keys that are freshly agreed for each connection with an **X25519** handshake and **HKDF-SHA256**, salted with a pre-shared key.

The Java and C programs speak exactly the same protocol, so a C client works with the Java server and the other way round.

## Run the Java version (Windows, macOS or Linux; Java 11+)

```bash
cd java
javac *.java
java Server                       # terminal 1: creates psk.txt on first run
java Client                       # terminal 2: type messages, "quit" to exit
java Client --demo                # or send five scripted messages
```

| Demonstration | Commands |
| --- | --- |
| Multiple clients at once | `java StressTest --clients 5 --messages 3` |
| Message loss and retransmission | `java Server --drop-rate 0.4` then `java Client --demo` |
| What an eavesdropper sees | `java SnifferProxy` then `java Client --port 5051 --demo` |
| Corruption in transit and recovery | `java SnifferProxy --tamper` then `java Client --port 5051 --demo` |
| Tamper, replay, MITM, DoS, garbage | `java AttackDemo` (server running) |
| Connection failure | stop the server, run `java Client --demo` |
| Why not Caesar | `java CaesarDemo` |

Run the client and tools from the same folder as the server, because they read the shared `psk.txt`.

## Run the C version (Linux, macOS or WSL; OpenSSL 3)

```bash
cd c
make                              # Ubuntu/WSL: sudo apt install build-essential libssl-dev
./server 5050                     # or ./server 5050 0.3 for 30% ACK loss
./client 5050 Dana                # interactive; add --demo for scripted messages
```

To mix languages, copy `psk.txt` between the folders and point either client at either server.

## Protocol

```
frame      = length:uint32 | payload                      (max 64 KiB)
handshake  = "CNS1" | X25519 public key (32 B)             (both directions, in clear)
keys       = HKDF-SHA256(salt = PSK, ikm = X25519 secret,
                         info = "CNS1" | client_pub | server_pub) -> 2 x 32 B
message    = type:uint8 | seq:uint64 | AES-256-GCM(plaintext) | tag (16 B)
nonce      = 0x00000000 | seq            AAD = type | seq
types      = 1 MSG, 2 ACK, 3 NACK
```

| Threat | Defence |
| --- | --- |
| Eavesdropping | AES-256-GCM on every message and ACK |
| Tampering or corruption | 128-bit GCM tag; server sends NACK, client retransmits the genuine frame |
| Replay | per-direction sequence numbers; only last+1 or a retransmission of last are accepted |
| Man in the middle | handshake keys are mixed with the pre-shared key; an outsider derives different keys |
| Lost message or ACK | 2 s timeout, up to 3 identical retransmissions, duplicates are ACKed but not shown twice |
| Connection failure | connect retries with 1 s, 2 s, 4 s back-off; reconnect and resend if the link drops |
| Memory DoS | frames above 64 KiB are refused before allocation |

`sample-output/` holds real logs from every scenario above.
