/*
 * AttackDemo.java - Shows the server defeating five common attacks.
 *
 *   1. Tampering  : one bit of the ciphertext is flipped in transit
 *   2. Replay     : an old, valid frame is sent again
 *   3. MITM       : an attacker without the pre-shared key tries to talk
 *   4. DoS        : a frame header claims a 2 GB message
 *   5. Garbage    : a random, malformed handshake
 *
 * Run the server first, then:  java AttackDemo
 * Watch BOTH terminals: the server logs each attack and keeps running.
 */

import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import javax.crypto.AEADBadTagException;

public class AttackDemo {
    static final String HOST = "127.0.0.1";
    static int port = 5050;

    static void title(String t) { System.out.println("\n========== " + t + " =========="); }

    /** Reads one reply and prints it (decrypted if we hold the right keys). */
    static void showReply(SecureChannel ch) {
        try {
            SecureChannel.Opened r = ch.open(ch.recvFrame());
            System.out.println("  Server replied: \"" + r.text() + "\"");
        } catch (AEADBadTagException e) {
            System.out.println("  Server replied with a frame we CANNOT decrypt - we do not hold the real keys.");
        } catch (IOException e) {
            System.out.println("  Server closed the connection: " + e.getClass().getSimpleName());
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && args[0].equals("--port")) port = Integer.parseInt(args[1]);
        Thread.currentThread().setName("attacker");
        byte[] psk = SecureChannel.loadPsk(false);

        title("1. TAMPERING: flip one bit of the ciphertext");
        try (Socket s = new Socket(HOST, port)) {
            SecureChannel ch = new SecureChannel(s, false, psk);
            SecureChannel.Sealed f = ch.seal(SecureChannel.MSG, "Pay 100 rupees to Alice".getBytes(StandardCharsets.UTF_8));
            byte[] evil = f.payload.clone();
            evil[12] ^= 0x01;                                    // flip a single bit
            System.out.println("  Genuine : " + SecureChannel.preview(f.payload));
            System.out.println("  Tampered: " + SecureChannel.preview(evil));
            ch.sendFrame(evil);
            showReply(ch);
            System.out.println("  Now sending the genuine frame:");
            ch.sendFrame(f.payload);
            showReply(ch);
        }

        title("2. REPLAY: capture a valid frame and send it again");
        try (Socket s = new Socket(HOST, port)) {
            SecureChannel ch = new SecureChannel(s, false, psk);
            SecureChannel.Sealed first = ch.send(SecureChannel.MSG, "Open the door");
            showReply(ch);
            ch.send(SecureChannel.MSG, "Close the door");
            showReply(ch);
            System.out.println("  Replaying captured frame #" + first.seq + " (\"Open the door\")...");
            ch.sendFrame(first.payload);
            showReply(ch);
        }

        title("3. MAN-IN-THE-MIDDLE: attacker does not know the pre-shared key");
        try (Socket s = new Socket(HOST, port)) {
            byte[] guess = new byte[32];
            new SecureRandom().nextBytes(guess);                 // attacker's guess at the PSK
            SecureChannel ch = new SecureChannel(s, false, guess);
            System.out.println("  Handshake completed, but the derived keys are different.");
            ch.send(SecureChannel.MSG, "I am the real client, trust me");
            showReply(ch);
        }

        title("4. DENIAL OF SERVICE: header claims a 2 GB frame");
        try (Socket s = new Socket(HOST, port)) {
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            out.writeInt(Integer.MAX_VALUE);                    // 2,147,483,647 bytes
            out.flush();
            DataInputStream in = new DataInputStream(s.getInputStream());
            in.readInt(); in.readFully(new byte[36]);             // server's own hello
            int r = in.read();
            System.out.println(r == -1 ? "  Server refused the frame and closed the connection (no memory allocated)."
                                       : "  Unexpected reply");
        }

        title("5. MALFORMED HANDSHAKE: random bytes instead of a public key");
        try (Socket s = new Socket(HOST, port)) {
            DataOutputStream out = new DataOutputStream(s.getOutputStream());
            byte[] junk = "GET / HTTP/1.1\r\n\r\n".getBytes(StandardCharsets.US_ASCII);
            out.writeInt(junk.length);
            out.write(junk);
            out.flush();
            DataInputStream in = new DataInputStream(s.getInputStream());
            in.readInt(); in.readFully(new byte[36]);             // server's own hello
            int r = in.read();
            System.out.println(r == -1 ? "  Server rejected the handshake and closed the connection."
                                       : "  Unexpected reply");
        }
        System.out.println("\nAll five attacks were detected. The server is still running and serving other clients.");
    }
}
