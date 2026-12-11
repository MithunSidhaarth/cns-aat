/*
 * SnifferProxy.java - A "wire-tap" that sits between client and server.
 *
 * It listens on --listen (default 5051) and forwards everything to the real
 * server (default 5050), printing every frame it sees. This shows what an
 * eavesdropper on the network actually captures: only ciphertext.
 * With --tamper it also flips one bit in the first message, to show the
 * server detecting modification in transit.
 *
 * Usage:  java SnifferProxy [--tamper] [--listen 5051] [--target 5050]
 *         java Client --port 5051 --demo
 */

import java.io.*;
import java.net.*;

public class SnifferProxy {
    static boolean tamper = false;

    public static void main(String[] args) throws IOException {
        int listen = 5051, target = 5050;
        for (int i = 0; i < args.length; i++) {
            if (args[i].equals("--tamper")) tamper = true;
            if (args[i].equals("--listen")) listen = Integer.parseInt(args[++i]);
            if (args[i].equals("--target")) target = Integer.parseInt(args[++i]);
        }
        ServerSocket ss = new ServerSocket(listen);
        System.out.println("Sniffer listening on " + listen + ", forwarding to " + target
                + (tamper ? "  [TAMPER MODE: will flip a bit in the first message]" : ""));
        while (true) {
            Socket client = ss.accept();
            Socket server = new Socket("127.0.0.1", target);
            new Thread(() -> pump(client, server, "CLIENT -> SERVER", true)).start();
            new Thread(() -> pump(server, client, "SERVER -> CLIENT", false)).start();
        }
    }

    /** Copies frames from one socket to the other, printing each one. */
    static void pump(Socket from, Socket to, String dir, boolean mayTamper) {
        try {
            DataInputStream in = new DataInputStream(from.getInputStream());
            DataOutputStream out = new DataOutputStream(to.getOutputStream());
            int n = 0;
            while (true) {
                int len = in.readInt();
                byte[] buf = new byte[len];
                in.readFully(buf);
                n++;
                String kind = n == 1 ? "handshake (public key, not secret)" : "encrypted frame";
                System.out.printf("%n[%s] frame %d, %d bytes, %s%n  hex  : %s%n  text : %s%n",
                        dir, n, len, kind, SecureChannel.preview(buf), printable(buf));
                if (tamper && mayTamper && n == 2) {
                    buf[buf.length - 20] ^= 0x01;
                    System.out.println("  >>> TAMPERED: flipped 1 bit before forwarding <<<");
                }
                out.writeInt(len);
                out.write(buf);
                out.flush();
            }
        } catch (IOException e) {
            try { from.close(); to.close(); } catch (IOException ignored) { /* closing */ }
        }
    }

    /** What a human reading the capture sees: unreadable characters. */
    static String printable(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(b.length, 48); i++) sb.append(b[i] >= 32 && b[i] < 127 ? (char) b[i] : '.');
        return sb.toString();
    }
}
