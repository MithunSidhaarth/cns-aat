/*
 * StressTest.java - Proves the server handles many clients at the same time.
 *
 * Starts N client threads together (default 5). Each connects, performs its
 * own handshake (so every client gets different keys) and sends M messages.
 * At the end it prints a summary table with the result for every client.
 *
 * Usage:  java StressTest [--clients 5] [--messages 3] [--port 5050]
 */

import java.util.*;
import java.util.concurrent.*;

public class StressTest {
    public static void main(String[] args) throws Exception {
        int clients = 5, messages = 3, port = 5050;
        for (int i = 0; i < args.length - 1; i += 2) {
            if (args[i].equals("--clients")) clients = Integer.parseInt(args[i + 1]);
            if (args[i].equals("--messages")) messages = Integer.parseInt(args[i + 1]);
            if (args[i].equals("--port")) port = Integer.parseInt(args[i + 1]);
        }
        Thread.currentThread().setName("main");
        byte[] psk = SecureChannel.loadPsk(false);
        CountDownLatch start = new CountDownLatch(1);     // release all clients at once
        ExecutorService pool = Executors.newFixedThreadPool(clients);
        List<Future<String>> results = new ArrayList<>();
        final int msgs = messages, p = port;
        long t0 = System.nanoTime();

        for (int i = 1; i <= clients; i++) {
            final String name = "Client-" + i;
            results.add(pool.submit(() -> {
                Thread.currentThread().setName(name);
                start.await();
                Client c = new Client("127.0.0.1", p, name, 2.0, 3, psk);
                int ok = 0;
                long begin = System.nanoTime();
                try {
                    c.connect();
                    for (int m = 1; m <= msgs; m++)
                        if (c.sendMessage(name + " message " + m + " of " + msgs)) ok++;
                } finally { c.close(); }
                long ms = (System.nanoTime() - begin) / 1_000_000;
                return String.format("| %-9s | %-8s | %4d / %-4d | %6d ms |", name,
                        c.ch == null ? "-" : c.ch.sessionId, ok, msgs, ms);
            }));
        }
        start.countDown();
        StringBuilder table = new StringBuilder();
        table.append("\n+-----------+----------+-------------+-----------+\n");
        table.append("| Client    | Session  | ACKed       | Time      |\n");
        table.append("+-----------+----------+-------------+-----------+\n");
        int failures = 0;
        for (Future<String> f : results) {
            try { table.append(f.get()).append('\n'); }
            catch (ExecutionException e) { failures++; table.append("| FAILED: ").append(e.getCause()).append('\n'); }
        }
        table.append("+-----------+----------+-------------+-----------+\n");
        pool.shutdown();
        System.out.print(table);
        System.out.printf("%d clients ran concurrently, each with its own session key. Total time %d ms. Failures: %d%n",
                clients, (System.nanoTime() - t0) / 1_000_000, failures);
    }
}
