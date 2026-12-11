/*
 * CaesarDemo.java - Why a "simple" cipher is not enough.
 *
 * Encrypts a message with the Caesar cipher, then breaks it by trying all
 * 25 possible keys, and compares that with the key space of AES-256.
 *
 * Usage:  java CaesarDemo ["MESSAGE TO ENCRYPT"] [shift]
 */

public class CaesarDemo {

    /** Shifts each letter by k positions; other characters are unchanged. */
    static String caesar(String s, int k) {
        StringBuilder sb = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (Character.isUpperCase(c)) sb.append((char) ('A' + (c - 'A' + k + 26) % 26));
            else if (Character.isLowerCase(c)) sb.append((char) ('a' + (c - 'a' + k + 26) % 26));
            else sb.append(c);
        }
        return sb.toString();
    }

    /** Counts common English words: the right key gives the highest score. */
    static int englishScore(String s) {
        String[] words = {"THE", "AND", "AT", "TO", "OF", "IN", "IS", "SERVER", "MEET", "ROOM"};
        int score = 0;
        for (String w : s.toUpperCase().split("[^A-Z]+"))
            for (String c : words) if (w.equals(c)) score++;
        return score;
    }

    public static void main(String[] args) {
        String plain = args.length > 0 ? args[0] : "MEET AT THE SERVER ROOM AT NINE";
        int key = args.length > 1 ? Integer.parseInt(args[1]) : 7;
        String cipher = caesar(plain, key);
        System.out.println("Plaintext : " + plain);
        System.out.println("Key       : " + key + " (secret)");
        System.out.println("Ciphertext: " + cipher);
        System.out.println("\nAttacker tries every key:");

        long t0 = System.nanoTime();
        int bestKey = 0, bestScore = -1;
        for (int k = 1; k <= 25; k++) {
            String guess = caesar(cipher, -k);
            int score = englishScore(guess);
            System.out.printf("  key %2d -> %s%s%n", k, guess, score > 0 ? "   <-- readable English" : "");
            if (score > bestScore) { bestScore = score; bestKey = k; }
        }
        double us = (System.nanoTime() - t0) / 1000.0;
        System.out.printf("%nBROKEN: key = %d found in 25 tries, %.0f microseconds.%n", bestKey, us);
        System.out.println("\nAES-256 has 2^256 = 1.16e77 keys. At 1e12 guesses per second a brute force");
        System.out.println("would take about 3.7e57 years (the universe is 1.4e10 years old).");
        System.out.println("That is why this project uses AES-256-GCM, not Caesar or XOR.");
    }
}
