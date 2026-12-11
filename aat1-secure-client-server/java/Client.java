/*
 * Client.java - Encrypted TCP client (CNS AAT 1).
 *
 * - Connects to the server (retrying with back-off if the server is down).
 * - Runs the X25519 + PSK handshake, then encrypts every message with
 *   AES-256-GCM before it is written to the socket.
 * - Waits for the server's encrypted ACK and decrypts it.
 * - Message-loss handling: if no ACK arrives within --timeout seconds the
 *   exact same frame is retransmitted (up to --retries times). If the
 *   connection breaks, the client reconnects with a fresh handshake and
 *   resends the message that was not acknowledged.
 *
 * Usage:  java Client                  interactive: type messages, "quit" to exit
 *         java Client --demo           sends five scripted messages
 *         java Client --name Alice --timeout 2 --retries 3 --port 5050
 */

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import javax.crypto.AEADBadTagException;

public class Client {

    final String host, name;
    final int port, timeoutMs, retries;
    final byte[] psk;
    Socket socket;
    SecureChannel ch;

    public Client(String host, int port, String name, double timeoutSec, int retries, byte[] psk) {
        this.host = host; this.port = port; this.name = name; this.psk = psk;
        this.timeoutMs = (int) (timeoutSec * 1000); this.retries = retries;
    }

    /** Connects and handshakes; retries 3 times with 1 s, 2 s, 4 s back-off. */
    public void connect() throws IOException {
        IOException last = null;
        for (int attempt = 1; attempt <= 3; attempt++) {
            try {
                socket = new Socket();
                socket.connect(new InetSocketAddress(host, port), 5000);
                SecureChannel.log("INFO", "[" + name + "] Connected to " + host + ":" + port);
                ch = new SecureChannel(socket, false, psk);
                SecureChannel.log("INFO", "[" + name + "] Handshake complete | session " + ch.sessionId
                        + " | AES-256-GCM keys derived");
                return;
            } catch (IOException e) {
                // ERROR: server down, wrong port or network unreachable.
                last = e;
                long wait = 1000L << (attempt - 1);
                SecureChannel.log("ERROR", "[" + name + "] Connection failed (attempt " + attempt + "/3): "
                        + e.getMessage() + (attempt < 3 ? " - retrying in " + wait / 1000 + " s" : ""));
                if (attempt < 3) sleep(wait);
            }
        }
        throw new IOException("server unreachable after 3 attempts", last);
    }

    /**
     * Encrypts and sends one message, then waits for its encrypted ACK.
     * @return true if the server acknowledged it
     */
    public boolean sendMessage(String text) throws IOException {
        SecureChannel.Sealed s = ch.seal(SecureChannel.MSG, text.getBytes(StandardCharsets.UTF_8));
        SecureChannel.log("INFO", "[" + name + "] Plaintext  #" + s.seq + ": \"" + text + "\"");
        SecureChannel.log("INFO", "[" + name + "] Ciphertext #" + s.seq + ": " + SecureChannel.preview(s.payload));

        attempts:
        for (int attempt = 1; attempt <= retries + 1; attempt++) {
            try {
                ch.sendFrame(s.payload);                 // the same bytes on every retry
                socket.setSoTimeout(timeoutMs);
                while (true) {
                    SecureChannel.Opened r = ch.open(ch.recvFrame());
                    if (r.type == SecureChannel.ACK && r.text().startsWith("ACK seq=" + s.seq + " ")) {
                        SecureChannel.log("INFO", "[" + name + "] ACK decrypted: \"" + r.text() + "\"");
                        return true;
                    }
                    if (r.type == SecureChannel.NACK && r.text().contains("integrity") && attempt <= retries) {
                        // ERROR: frame was corrupted in transit -> send the genuine bytes again.
                        SecureChannel.log("WARN", "[" + name + "] Server reports corrupted frame (" + r.text()
                                + "). Retransmitting #" + s.seq + " (retry " + attempt + "/" + retries + ")");
                        continue attempts;
                    }
                    if (r.type == SecureChannel.NACK) {
                        SecureChannel.log("ERROR", "[" + name + "] Server rejected message: " + r.text());
                        return false;
                    }
                    // Anything else is a stale ACK from an earlier attempt; keep waiting.
                }
            } catch (SocketTimeoutException e) {
                // ERROR: message or ACK lost -> retransmit the identical frame.
                if (attempt <= retries)
                    SecureChannel.log("WARN", "[" + name + "] No ACK within " + timeoutMs / 1000.0
                            + " s - message or ACK lost. Retransmitting #" + s.seq
                            + " (retry " + attempt + "/" + retries + ")");
            } catch (AEADBadTagException e) {
                SecureChannel.log("ERROR", "[" + name + "] Reply failed integrity check - discarded");
            } catch (EOFException | SocketException e) {
                // ERROR: connection broke -> reconnect with a fresh handshake and resend.
                SecureChannel.log("WARN", "[" + name + "] Connection lost (" + e.getClass().getSimpleName()
                        + ") - reconnecting");
                close();
                connect();
                s = ch.seal(SecureChannel.MSG, text.getBytes(StandardCharsets.UTF_8));  // new keys, new frame
            }
        }
        SecureChannel.log("ERROR", "[" + name + "] Gave up on #" + s.seq + " after " + (retries + 1) + " attempts");
        return false;
    }

    public void close() {
        try { if (socket != null) socket.close(); } catch (IOException ignored) { /* closing anyway */ }
    }

    static void sleep(long ms) {
        try { Thread.sleep(ms); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }

    public static void main(String[] args) {
        String host = "127.0.0.1", name = "client";
        int port = 5050, retries = 3;
        double timeout = 2.0;
        boolean demo = false;
        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--host": host = args[++i]; break;
                case "--port": port = Integer.parseInt(args[++i]); break;
                case "--name": name = args[++i]; break;
                case "--timeout": timeout = Double.parseDouble(args[++i]); break;
                case "--retries": retries = Integer.parseInt(args[++i]); break;
                case "--demo": demo = true; break;
                default: System.err.println("Unknown option " + args[i]); return;
            }
        }
        Thread.currentThread().setName("main");
        Client c;
        try {
            c = new Client(host, port, name, timeout, retries, SecureChannel.loadPsk(false));
            c.connect();
        } catch (IOException e) {
            SecureChannel.log("ERROR", "Cannot start: " + e.getMessage());
            System.exit(1);
            return;
        }
        try {
            if (demo) {
                String[] msgs = {"Hello server, this is " + name,
                        "Sensor reading: temperature 27.4 C, humidity 61%",
                        "Transfer order #4471 approved",
                        "Symbols survive too: @#$%^&*() {} [] <> ~",
                        "Goodbye"};
                int ok = 0;
                for (String m : msgs) { if (c.sendMessage(m)) ok++; sleep(400); }
                SecureChannel.log("INFO", "[" + name + "] Demo finished: " + ok + "/" + msgs.length + " acknowledged");
            } else {
                BufferedReader stdin = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
                while (true) {
                    System.out.print(name + "> ");
                    System.out.flush();
                    String line = stdin.readLine();
                    if (line == null || line.equalsIgnoreCase("quit")) break;
                    if (!line.isBlank()) c.sendMessage(line);
                }
            }
        } catch (IOException e) {
            SecureChannel.log("ERROR", "Session ended: " + e.getMessage());
        } finally {
            c.close();
            SecureChannel.log("INFO", "[" + name + "] Disconnected");
        }
    }
}
