/*
 * client.c - Encrypted TCP client in C (CNS AAT 1).
 *
 * Same behaviour as Client.java: connects with retry/back-off, performs the
 * X25519 + PSK handshake, encrypts each line with AES-256-GCM, waits for the
 * encrypted ACK and retransmits the identical frame on timeout or on a
 * "corrupted frame" NACK.
 *
 * Run:  ./client [port] [name]          interactive, type "quit" to exit
 *       ./client 5050 Dana --demo       sends three scripted messages
 */
#include "secure_channel.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static char who[32] = "C-client";

/* Connects to 127.0.0.1:port, retrying 3 times with 1/2/4 s back-off. */
static int connect_retry(int port) {
    for (int attempt = 1; attempt <= 3; attempt++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
        inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (connect(fd, (struct sockaddr *)&a, sizeof a) == 0) {
            logmsg(who, "INFO", "Connected to 127.0.0.1:%d", port);
            return fd;
        }
        close(fd);
        logmsg(who, "ERROR", "Connection failed (attempt %d/3)%s", attempt, attempt < 3 ? " - retrying" : "");
        if (attempt < 3) sleep(1u << (attempt - 1));
    }
    return -1;
}

/* Encrypts + sends one message and waits for its ACK. Returns 1 on success. */
static int send_message(secure_channel *ch, const char *text) {
    static uint8_t frame[MAX_FRAME], reply[MAX_FRAME], pt[MAX_FRAME + 1];
    char hex[80], want[40];
    uint64_t seq;
    int n = sc_seal(ch, T_MSG, (const uint8_t *)text, strlen(text), frame, &seq);
    preview(frame, (size_t)n, hex);
    logmsg(who, "INFO", "Plaintext  #%llu: \"%s\"", (unsigned long long)seq, text);
    logmsg(who, "INFO", "Ciphertext #%llu: %s", (unsigned long long)seq, hex);
    snprintf(want, sizeof want, "ACK seq=%llu ", (unsigned long long)seq);

    struct timeval tv = {2, 0};                         /* 2 s ACK timeout */
    setsockopt(ch->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    for (int attempt = 1; attempt <= 4; attempt++) {
        if (send_frame(ch->fd, frame, (uint32_t)n) < 0) { logmsg(who, "ERROR", "Connection lost"); return 0; }
        int m = recv_frame(ch->fd, reply, sizeof reply);
        if (m < 0 && m != -2) {
            if (attempt < 4) logmsg(who, "WARN", "No ACK within 2 s - retransmitting #%llu (retry %d/3)",
                                    (unsigned long long)seq, attempt);
            continue;
        }
        if (m <= 0) { logmsg(who, "ERROR", "Server closed the connection"); return 0; }
        uint8_t type; uint64_t rs; size_t len;
        int r = sc_open(ch, reply, (size_t)m, &type, &rs, pt, &len);
        if (r < 0) { logmsg(who, "ERROR", "Reply failed integrity check - discarded"); continue; }
        if (type == T_ACK && strncmp((char *)pt, want, strlen(want)) == 0) {
            logmsg(who, "INFO", "ACK decrypted: \"%s\"", pt);
            return 1;
        }
        if (type == T_NACK && strstr((char *)pt, "integrity")) {
            logmsg(who, "WARN", "Server reports corrupted frame - retransmitting #%llu", (unsigned long long)seq);
            continue;
        }
        logmsg(who, "ERROR", "Server rejected message: %s", pt);
        return 0;
    }
    logmsg(who, "ERROR", "Gave up on #%llu after 4 attempts", (unsigned long long)seq);
    return 0;
}

int main(int argc, char **argv) {
    int port = argc > 1 ? atoi(argv[1]) : 5050;
    if (argc > 2) snprintf(who, sizeof who, "%s", argv[2]);
    int demo = argc > 3 && strcmp(argv[3], "--demo") == 0;
    uint8_t psk[32];
    if (load_psk(psk, 0) != 0) {
        logmsg(who, "ERROR", "psk.txt not found - start the server first, run from the same folder");
        return 1;
    }
    int fd = connect_retry(port);
    if (fd < 0) { logmsg(who, "ERROR", "Server unreachable after 3 attempts"); return 1; }
    secure_channel ch;
    if (sc_handshake(&ch, fd, 0, psk) != 0) { logmsg(who, "ERROR", "Handshake failed"); return 1; }
    logmsg(who, "INFO", "Handshake complete | session %s | AES-256-GCM keys derived", ch.session_id);

    if (demo) {
        const char *msgs[] = {"Hello from the C client", "C and Java speak the same protocol", "Goodbye"};
        int ok = 0;
        for (int i = 0; i < 3; i++) { ok += send_message(&ch, msgs[i]); usleep(300000); }
        logmsg(who, "INFO", "Demo finished: %d/3 acknowledged", ok);
    } else {
        char line[1024];
        for (;;) {
            printf("%s> ", who);
            fflush(stdout);
            if (!fgets(line, sizeof line, stdin)) break;
            line[strcspn(line, "\r\n")] = 0;
            if (strcmp(line, "quit") == 0) break;
            if (line[0]) send_message(&ch, line);
        }
    }
    close(fd);
    logmsg(who, "INFO", "Disconnected");
    return 0;
}
