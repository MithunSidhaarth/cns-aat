/*
 * server.c - Multi-client encrypted TCP server in C (CNS AAT 1).
 *
 * One POSIX thread per client. Same protocol and behaviour as Server.java:
 * decrypts each message, displays it and replies with an encrypted ACK;
 * tampered / replayed / malformed frames get an encrypted NACK.
 *
 * Build:  make            (needs OpenSSL 3 development headers)
 * Run:    ./server [port] [drop_rate]        e.g.  ./server 5050 0.3
 */
#include "secure_channel.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static uint8_t PSK[32];
static double drop_rate = 0.0;
static int active = 0;
static pthread_mutex_t stats_lock = PTHREAD_MUTEX_INITIALIZER;

typedef struct { int fd; char peer[32]; } client_arg;

static void send_nack(secure_channel *ch, const char *reason) {
    uint8_t out[128];
    char text[64];
    snprintf(text, sizeof text, "NACK reason=%s", reason);
    int n = sc_seal(ch, T_NACK, (uint8_t *)text, strlen(text), out, NULL);
    send_frame(ch->fd, out, (uint32_t)n);
}

/* Serves one client until it disconnects. Runs in its own thread. */
static void *handle_client(void *p) {
    client_arg *a = p;
    char who[40];
    snprintf(who, sizeof who, "Client-%s", a->peer);
    struct timeval tv = {120, 0};                       /* idle timeout */
    setsockopt(a->fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    secure_channel ch;
    static __thread uint8_t frame[MAX_FRAME], pt[MAX_FRAME + 1];
    char hex[80];

    if (sc_handshake(&ch, a->fd, 1, PSK) != 0) {
        logmsg(who, "WARN", "Protocol violation: bad handshake - connection closed");
        goto done;
    }
    logmsg(who, "INFO", "Handshake complete | session %s | AES-256-GCM keys derived (X25519 + HKDF)", ch.session_id);

    for (;;) {
        int n = recv_frame(a->fd, frame, sizeof frame);
        if (n == 0) { logmsg(who, "INFO", "Client disconnected"); break; }
        if (n == -2) { logmsg(who, "WARN", "Protocol violation: illegal frame length - connection closed"); break; }
        if (n < 0)  { logmsg(who, "WARN", "Receive error or idle timeout - disconnecting"); break; }
        preview(frame, (size_t)n, hex);
        logmsg(who, "INFO", "Encrypted frame received: %s", hex);

        uint8_t type; uint64_t seq; size_t len;
        int r = sc_open(&ch, frame, (size_t)n, &type, &seq, pt, &len);
        if (r == SC_BAD_TAG) {
            logmsg(who, "WARN", "INTEGRITY CHECK FAILED - frame tampered or wrong key. Rejected.");
            send_nack(&ch, "integrity-check-failed");
            continue;
        }
        if (r == SC_REPLAY) {
            logmsg(who, "WARN", "REPLAY BLOCKED - sequence %llu rejected (expected %lld)",
                   (unsigned long long)seq, (long long)ch.last_recv_seq + 1);
            send_nack(&ch, "replay-detected");
            continue;
        }
        if (r == SC_MALFORMED || type != T_MSG) { send_nack(&ch, "malformed"); continue; }

        if (r == SC_OK) logmsg(who, "INFO", "Decrypted message #%llu: \"%s\"", (unsigned long long)seq, pt);
        else logmsg(who, "INFO", "Duplicate of message #%llu (client retransmission) - re-sending ACK",
                    (unsigned long long)seq);

        if ((double)rand() / RAND_MAX < drop_rate) {        /* simulated loss */
            logmsg(who, "WARN", "[SIMULATED LOSS] ACK for message #%llu dropped", (unsigned long long)seq);
            continue;
        }
        char digest[17], ts[16], ack[96];
        sha256_short(pt, len, digest);
        time_t now = time(NULL);
        strftime(ts, sizeof ts, "%H:%M:%S", localtime(&now));
        snprintf(ack, sizeof ack, "ACK seq=%llu sha256=%s at=%s", (unsigned long long)seq, digest, ts);
        uint8_t out[160];
        int m = sc_seal(&ch, T_ACK, (uint8_t *)ack, strlen(ack), out, NULL);
        if (send_frame(a->fd, out, (uint32_t)m) < 0) break;
        preview(out, (size_t)m, hex);
        logmsg(who, "INFO", "Encrypted ACK sent: %s", hex);
    }
done:
    close(a->fd);
    pthread_mutex_lock(&stats_lock);
    int now_active = --active;
    pthread_mutex_unlock(&stats_lock);
    logmsg(who, "INFO", "Connection closed | active clients: %d", now_active);
    free(a);
    return NULL;
}

int main(int argc, char **argv) {
    int port = argc > 1 ? atoi(argv[1]) : 5050;
    drop_rate = argc > 2 ? atof(argv[2]) : 0.0;
    srand((unsigned)time(NULL));
    signal(SIGPIPE, SIG_IGN);
    if (load_psk(PSK, 1) != 0) { fprintf(stderr, "cannot read or create psk.txt\n"); return 1; }

    int srv = socket(AF_INET, SOCK_STREAM, 0);
    int yes = 1;
    setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    if (bind(srv, (struct sockaddr *)&addr, sizeof addr) < 0) {
        logmsg("main", "ERROR", "Cannot bind 127.0.0.1:%d - is another server running?", port);
        return 1;
    }
    listen(srv, 16);
    logmsg("main", "INFO", "C server listening on 127.0.0.1:%d | ACK drop rate %.0f%%", port, drop_rate * 100);

    for (;;) {
        struct sockaddr_in ca;
        socklen_t cl = sizeof ca;
        int fd = accept(srv, (struct sockaddr *)&ca, &cl);
        if (fd < 0) continue;
        client_arg *a = malloc(sizeof *a);
        a->fd = fd;
        snprintf(a->peer, sizeof a->peer, "%s:%d", inet_ntoa(ca.sin_addr), ntohs(ca.sin_port));
        pthread_mutex_lock(&stats_lock);
        int now_active = ++active;
        pthread_mutex_unlock(&stats_lock);
        logmsg("main", "INFO", "Accepted connection from %s | active clients: %d", a->peer, now_active);
        pthread_t t;
        pthread_create(&t, NULL, handle_client, a);
        pthread_detach(t);
    }
}
