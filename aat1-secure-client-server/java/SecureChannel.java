/*
 * SecureChannel.java - Shared protocol and cryptography layer (CNS AAT 1).
 *
 * Every byte exchanged by the client and the server passes through this class.
 *
 * WIRE PROTOCOL (all integers big-endian)
 * ---------------------------------------
 * Each TCP message is a frame:   | length : uint32 | payload : length bytes |
 * TCP is a byte stream with no message boundaries, so the 4-byte length prefix
 * tells the receiver exactly where one message ends. Frames above 64 KiB are
 * refused before any memory is allocated (stops a memory-exhaustion DoS).
 *
 * 1. Handshake - first frame in each direction, sent in the clear:
 *        payload = "CNS1" (4 bytes) | X25519 public key (32 bytes)
 *    Each side combines its private key with the peer's public key (Elliptic-
 *    Curve Diffie-Hellman) and obtains the same 32-byte secret, which is never
 *    transmitted. HKDF-SHA256, salted with the pre-shared key (psk.txt), turns
 *    it into two AES-256 keys: client->server and server->client.
 *
 * 2. Secure message - every later frame:
 *        payload = type : uint8 | seq : uint64 | AES-256-GCM ciphertext | tag (16 B)
 *    type 1 = MSG, 2 = ACK, 3 = NACK. seq counts from 0 in each direction and
 *    is used as the GCM nonce. The 9-byte header is GCM "associated data", so
 *    changing the type or seq is detected exactly like changing the ciphertext.
 *
 * SECURITY PROPERTIES
 *   Confidentiality : AES-256-GCM
 *   Integrity       : 128-bit GCM tag - one flipped bit => AEADBadTagException
 *   Fresh keys      : new X25519 key pair per connection (forward secrecy)
 *   Anti-MITM       : without the PSK an attacker derives different keys, so
 *                     its first message fails the integrity check
 *   Anti-replay     : receiver accepts only seq == last+1 (new) or
 *                     seq == last (a retransmission it has already seen)
 */

import java.io.*;
import java.math.BigInteger;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.spec.X509EncodedKeySpec;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import javax.crypto.*;
import javax.crypto.spec.*;

public class SecureChannel {

    // ------------------------------------------------------------ constants
    public static final byte[] MAGIC = "CNS1".getBytes(StandardCharsets.US_ASCII);
    public static final int MAX_FRAME = 64 * 1024;   // largest accepted frame
    public static final int HEADER_LEN = 9;           // 1-byte type + 8-byte seq
    public static final int TAG_BITS = 128;           // GCM tag = 16 bytes
    public static final byte MSG = 1, ACK = 2, NACK = 3;
    public static final String PSK_FILE = "psk.txt";

    /** DER prefix that turns 32 raw X25519 bytes into an X.509 public key. */
    private static final byte[] X25519_PREFIX = hex("302a300506032b656e032100");

    /** Thrown when the peer breaks the protocol (bad length, magic, header). */
    public static class ProtocolException extends IOException {
        public ProtocolException(String m) { super(m); }
    }

    /** Thrown when a frame carries an old or out-of-order sequence number. */
    public static class ReplayException extends ProtocolException {
        public ReplayException(String m) { super(m); }
    }

    /** Result of opening (verifying + decrypting) a frame. */
    public static class Opened {
        public final byte type; public final long seq;
        public final byte[] plaintext; public final boolean duplicate;
        Opened(byte t, long s, byte[] p, boolean d) { type = t; seq = s; plaintext = p; duplicate = d; }
        public String text() { return new String(plaintext, StandardCharsets.UTF_8); }
    }

    /** A sealed frame: its sequence number and the bytes to put on the wire. */
    public static class Sealed {
        public final long seq; public final byte[] payload;
        Sealed(long s, byte[] p) { seq = s; payload = p; }
    }

    // ---------------------------------------------------------------- state
    private final Socket socket;
    private final DataInputStream in;
    private final DataOutputStream out;
    private final SecretKey sendKey, recvKey;
    private long sendSeq = 0;        // next sequence number to use
    private long lastRecvSeq = -1;   // highest sequence number accepted
    public final String sessionId;   // hash of public keys, safe to print

    /**
     * Wraps a connected socket and immediately performs the handshake.
     * @param isServer true on the server side (decides which key is which)
     * @param psk      32-byte pre-shared key
     */
    public SecureChannel(Socket socket, boolean isServer, byte[] psk) throws IOException {
        this.socket = socket;
        this.in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
        this.out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));
        try {
            // 1. Fresh ephemeral X25519 key pair for this connection only.
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
            KeyPair kp = kpg.generateKeyPair();
            byte[] enc = kp.getPublic().getEncoded();
            byte[] myPub = Arrays.copyOfRange(enc, enc.length - 32, enc.length);

            // 2. Exchange public keys (public keys are safe to send in clear).
            sendFrame(concat(MAGIC, myPub));
            byte[] hello = recvFrame();
            if (hello.length != 36 || !Arrays.equals(Arrays.copyOf(hello, 4), MAGIC))
                throw new ProtocolException("bad handshake from peer");
            byte[] peerPub = Arrays.copyOfRange(hello, 4, 36);

            // 3. ECDH: both sides compute the same 32-byte shared secret.
            PublicKey peerKey = KeyFactory.getInstance("X25519")
                    .generatePublic(new X509EncodedKeySpec(concat(X25519_PREFIX, peerPub)));
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(kp.getPrivate());
            ka.doPhase(peerKey, true);
            byte[] shared = ka.generateSecret();

            byte[] clientPub = isServer ? peerPub : myPub;
            byte[] serverPub = isServer ? myPub : peerPub;

            // 4. HKDF-SHA256 (RFC 5869): salt = PSK, info binds both public keys.
            byte[] okm = hkdf(psk, shared, concat(MAGIC, clientPub, serverPub), 64);
            SecretKey c2s = new SecretKeySpec(okm, 0, 32, "AES");
            SecretKey s2c = new SecretKeySpec(okm, 32, 32, "AES");
            Arrays.fill(okm, (byte) 0);                    // wipe key material
            this.sendKey = isServer ? s2c : c2s;
            this.recvKey = isServer ? c2s : s2c;

            this.sessionId = toHex(MessageDigest.getInstance("SHA-256")
                    .digest(concat(clientPub, serverPub))).substring(0, 8);
        } catch (GeneralSecurityException e) {
            throw new IOException("handshake crypto failure: " + e.getMessage(), e);
        }
    }

    // ----------------------------------------------------------- framing
    /** Sends one length-prefixed frame and flushes it. */
    public synchronized void sendFrame(byte[] payload) throws IOException {
        if (payload.length > MAX_FRAME) throw new ProtocolException("frame too large");
        out.writeInt(payload.length);
        out.write(payload);
        out.flush();
    }

    /** Reads exactly one frame. readFully() loops until every byte arrives. */
    public byte[] recvFrame() throws IOException {
        int len = in.readInt();                 // EOFException if peer closed
        if (len <= 0 || len > MAX_FRAME)
            throw new ProtocolException("illegal frame length " + Integer.toUnsignedString(len));
        byte[] buf = new byte[len];
        in.readFully(buf);
        return buf;
    }

    // ------------------------------------------------------- encryption
    /** 96-bit nonce = 4 zero bytes + 8-byte seq. Unique per key, never reused. */
    private static byte[] nonce(long seq) {
        return ByteBuffer.allocate(12).putInt(0).putLong(seq).array();
    }

    /** Encrypts plaintext into a frame payload; keep it to retransmit as-is. */
    public synchronized Sealed seal(byte type, byte[] plaintext) throws IOException {
        long seq = sendSeq++;
        byte[] header = ByteBuffer.allocate(HEADER_LEN).put(type).putLong(seq).array();
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, sendKey, new GCMParameterSpec(TAG_BITS, nonce(seq)));
            c.updateAAD(header);                       // header is authenticated
            return new Sealed(seq, concat(header, c.doFinal(plaintext)));  // ct || tag
        } catch (GeneralSecurityException e) {
            throw new IOException("encryption failed", e);
        }
    }

    /**
     * Verifies and decrypts a frame payload.
     * @throws AEADBadTagException tampered data or wrong key
     * @throws ReplayException     old or out-of-order sequence number
     */
    public Opened open(byte[] payload) throws IOException, AEADBadTagException {
        if (payload.length < HEADER_LEN + 16) throw new ProtocolException("frame too short");
        ByteBuffer bb = ByteBuffer.wrap(payload);
        byte type = bb.get();
        long seq = bb.getLong();
        byte[] plaintext;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, recvKey, new GCMParameterSpec(TAG_BITS, nonce(seq)));
            c.updateAAD(payload, 0, HEADER_LEN);
            // Decrypt BEFORE trusting seq: an unauthenticated number means nothing.
            plaintext = c.doFinal(payload, HEADER_LEN, payload.length - HEADER_LEN);
        } catch (AEADBadTagException e) {
            throw e;
        } catch (GeneralSecurityException e) {
            throw new IOException("decryption failed", e);
        }
        if (seq == lastRecvSeq + 1) { lastRecvSeq = seq; return new Opened(type, seq, plaintext, false); }
        if (seq == lastRecvSeq) return new Opened(type, seq, plaintext, true);
        throw new ReplayException("sequence " + seq + " rejected (expected " + (lastRecvSeq + 1) + ")");
    }

    /** Convenience: seal + send. Returns what was sent. */
    public Sealed send(byte type, String text) throws IOException {
        Sealed s = seal(type, text.getBytes(StandardCharsets.UTF_8));
        sendFrame(s.payload);
        return s;
    }

    public Socket socket() { return socket; }

    // ----------------------------------------------------------- helpers
    /** HKDF-SHA256 extract-and-expand (RFC 5869). */
    static byte[] hkdf(byte[] salt, byte[] ikm, byte[] info, int length) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);                       // extract
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        ByteArrayOutputStream okm = new ByteArrayOutputStream();
        byte[] t = new byte[0];
        for (int i = 1; okm.size() < length; i++) {          // expand
            mac.update(t); mac.update(info); mac.update((byte) i);
            t = mac.doFinal();
            okm.write(t, 0, t.length);
        }
        return Arrays.copyOf(okm.toByteArray(), length);
    }

    /** Loads the 32-byte PSK (hex) from psk.txt; the server creates it once. */
    public static byte[] loadPsk(boolean create) throws IOException {
        Path p = Paths.get(PSK_FILE);
        if (!Files.exists(p)) {
            if (!create) throw new FileNotFoundException(
                    "psk.txt not found - start the server once (it creates the key) "
                    + "and run the client from the same folder, or copy psk.txt over.");
            byte[] k = new byte[32];
            new SecureRandom().nextBytes(k);                 // cryptographically random
            Files.write(p, toHex(k).getBytes(StandardCharsets.US_ASCII));
        }
        return hex(new String(Files.readAllBytes(p), StandardCharsets.US_ASCII).trim());
    }

    public static byte[] concat(byte[]... parts) {
        int n = 0; for (byte[] p : parts) n += p.length;
        byte[] r = new byte[n]; int o = 0;
        for (byte[] p : parts) { System.arraycopy(p, 0, r, o, p.length); o += p.length; }
        return r;
    }

    public static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder();
        for (byte x : b) sb.append(String.format("%02x", x));
        return sb.toString();
    }

    public static byte[] hex(String s) {
        byte[] r = new byte[s.length() / 2];
        for (int i = 0; i < r.length; i++) r[i] = (byte) Integer.parseInt(s.substring(2 * i, 2 * i + 2), 16);
        return r;
    }

    /** Short hex preview for logs, e.g. "9f3a1c...(52 B)". */
    public static String preview(byte[] b) {
        String h = toHex(Arrays.copyOf(b, Math.min(b.length, 20)));
        return h + (b.length > 20 ? "..." : "") + " (" + b.length + " B)";
    }

    public static String sha256Short(byte[] data) {
        try { return toHex(MessageDigest.getInstance("SHA-256").digest(data)).substring(0, 16); }
        catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    // -------------------------------------------------------------- logging
    private static final SimpleDateFormat TS = new SimpleDateFormat("HH:mm:ss");

    /** Thread-safe log line: time, thread name, level, message. */
    public static synchronized void log(String level, String msg) {
        System.out.printf("%s [%-22s] %-5s %s%n", TS.format(new Date()),
                Thread.currentThread().getName(), level, msg);
        System.out.flush();
    }
}
