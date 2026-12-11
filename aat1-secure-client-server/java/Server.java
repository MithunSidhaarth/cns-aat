/*
 * Server.java - Multi-client encrypted TCP server (CNS AAT 1).
 *
 * - Listens on a TCP port and serves many clients at once: every accepted
 *   connection is handled by its own thread from a fixed-size thread pool.
 * - Runs the X25519 + PSK handshake with each client (see SecureChannel).
 * - Decrypts each message with AES-256-GCM, displays the original text and
 *   replies with an ENCRYPTED acknowledgment (ACK).
 * - Rejects tampered, replayed, oversized or malformed frames with an
 *   encrypted NACK, without crashing and without affecting other clients.
 * - --drop-rate simulates message loss by randomly "losing" ACKs, so the
 *   client's timeout + retransmission logic can be demonstrated.
 *
 * Usage:  java Server [--port 5050] [--host 127.0.0.1] [--drop-rate 0.3]
 *                     [--max-clients 20] [--idle-timeout 120]
 */

import java.io.EOFException;
import java.io.IOException;
import java.net.*;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Random;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.AEADBadTagException;

public class Server {

    // Statistics shared by all client threads (atomic = thread-safe).
    static final AtomicInteger active = new AtomicInteger(), total = new AtomicInteger(),
            messages = new AtomicInteger(), rejected = new AtomicInteger(), dropped = new AtomicInteger();

    static double dropRate = 0.0;
    static int idleTimeoutSec = 120;
    static final Random random = new Random();

    public static void main(String[] args) throws Exception {
        String host = "127.0.0.1";
        int port = 5050, maxClients = 20;
        for (int i = 0; i < args.length - 1; i += 2) {
            switch (args[i]) {
                case "--host": host = args[i + 1]; break;
                case "--port": port = Integer.parseInt(args[i + 1]); break;
                case "--drop-rate": dropRate = Double.parseDouble(args[i + 1]); break;
                case "--max-clients": maxClients = Integer.parseInt(args[i + 1]); break;
                case "--idle-timeout": idleTimeoutSec = Integer.parseInt(args[i + 1]); break;
                default: System.err.println("Unknown option " + args[i]); return;
            }
        }
        Thread.currentThread().setName("main");
        byte[] psk = SecureChannel.loadPsk(true);

        ServerSocket server = new ServerSocket();
        server.setReuseAddress(true);                    // restart without "address in use"
        try {
            server.bind(new InetSocketAddress(host, port));
        } catch (BindException e) {
            // ERROR: port taken - usually a server is already running.
            SecureChannel.log("ERROR", "Cannot bind " + host + ":" + port + " (" + e.getMessage()
                    + "). Is another server already running?");
            return;
        }
        ExecutorService pool = Executors.newFixedThreadPool(maxClients);
        SecureChannel.log("INFO", String.format("Server listening on %s:%d | max %d clients | ACK drop rate %.0f%%",
                host, port, maxClients, dropRate * 100));

        final int max = maxClients;
        Runtime.getRuntime().addShutdownHook(new Thread(() -> SecureChannel.log("INFO", String.format(
                "Shutting down. clients=%d messages=%d rejected=%d acksDropped=%d",
                total.get(), messages.get(), rejected.get(), dropped.get())), "shutdown"));

        while (true) {
            Socket conn = server.accept();               // blocks until a client connects
            String peer = conn.getInetAddress().getHostAddress() + ":" + conn.getPort();
            if (active.get() >= max) {
                SecureChannel.log("WARN", "Refusing " + peer + " - server full");
                conn.close();
                continue;
            }
            int now = active.incrementAndGet();
            total.incrementAndGet();
            SecureChannel.log("INFO", "Accepted connection from " + peer + " | active clients: " + now);
            pool.submit(() -> {
                Thread.currentThread().setName("Client-" + peer);
                handleClient(conn, peer, psk);
            });
        }
    }

    /** Serves one client until it disconnects. Runs on a pool thread. */
    static void handleClient(Socket conn, String peer, byte[] psk) {
        try {
            conn.setSoTimeout(idleTimeoutSec * 1000);    // drop clients that go silent
            SecureChannel ch = new SecureChannel(conn, true, psk);
            SecureChannel.log("INFO", "Handshake complete | session " + ch.sessionId
                    + " | AES-256-GCM keys derived (X25519 + HKDF)");

            while (true) {
                byte[] frame = ch.recvFrame();
                SecureChannel.log("INFO", "Encrypted frame received: " + SecureChannel.preview(frame));

                SecureChannel.Opened m;
                try {
                    m = ch.open(frame);
                } catch (AEADBadTagException e) {
                    // ERROR: GCM tag mismatch -> frame modified in transit or wrong key.
                    SecureChannel.log("WARN", "INTEGRITY CHECK FAILED - frame tampered or wrong key. Rejected.");
                    nack(ch, "integrity-check-failed");
                    continue;
                } catch (SecureChannel.ReplayException e) {
                    // ERROR: an old frame was sent again (replay attack) or reordered.
                    SecureChannel.log("WARN", "REPLAY BLOCKED - " + e.getMessage());
                    nack(ch, "replay-detected");
                    continue;
                }
                if (m.type != SecureChannel.MSG) {
                    nack(ch, "unexpected-type");
                    continue;
                }

                if (!m.duplicate) {
                    messages.incrementAndGet();
                    SecureChannel.log("INFO", "Decrypted message #" + m.seq + ": \"" + m.text() + "\"");
                } else {
                    SecureChannel.log("INFO", "Duplicate of message #" + m.seq
                            + " (client retransmission) - already shown, re-sending ACK");
                }

                // Simulated message loss: pretend the ACK vanished on the network.
                if (random.nextDouble() < dropRate) {
                    dropped.incrementAndGet();
                    SecureChannel.log("WARN", "[SIMULATED LOSS] ACK for message #" + m.seq + " dropped");
                    continue;
                }

                String ack = "ACK seq=" + m.seq + " sha256=" + SecureChannel.sha256Short(m.plaintext)
                        + " at=" + new SimpleDateFormat("HH:mm:ss").format(new Date());
                SecureChannel.Sealed s = ch.send(SecureChannel.ACK, ack);
                SecureChannel.log("INFO", "Encrypted ACK sent: " + SecureChannel.preview(s.payload));
            }
        } catch (SocketTimeoutException e) {
            SecureChannel.log("WARN", "Client idle for " + idleTimeoutSec + " s - disconnecting");
        } catch (SecureChannel.ProtocolException e) {
            SecureChannel.log("WARN", "Protocol violation: " + e.getMessage() + " - connection closed");
        } catch (EOFException | SocketException e) {
            SecureChannel.log("INFO", "Client disconnected");
        } catch (IOException e) {
            SecureChannel.log("WARN", "I/O error: " + e.getMessage());
        } catch (RuntimeException e) {
            SecureChannel.log("ERROR", "Unexpected error: " + e);   // never kill the server
        } finally {
            try { conn.close(); } catch (IOException ignored) { /* already closed */ }
            SecureChannel.log("INFO", "Connection closed | active clients: " + active.decrementAndGet());
        }
    }

    /** Sends an encrypted NACK so the client knows its frame was refused. */
    static void nack(SecureChannel ch, String reason) throws IOException {
        rejected.incrementAndGet();
        ch.send(SecureChannel.NACK, "NACK reason=" + reason);
    }
}
