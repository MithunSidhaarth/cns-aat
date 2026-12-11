/*
 * secure_channel.c - Framing, X25519 handshake, HKDF and AES-256-GCM
 * using OpenSSL 3. See secure_channel.h for the wire format.
 */
#include "secure_channel.h"

#include <arpa/inet.h>
#include <errno.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static pthread_mutex_t log_lock = PTHREAD_MUTEX_INITIALIZER;

/* Thread-safe log line: time, who, level, message. */
void logmsg(const char *who, const char *level, const char *fmt, ...) {
    char ts[16];
    time_t now = time(NULL);
    strftime(ts, sizeof ts, "%H:%M:%S", localtime(&now));
    pthread_mutex_lock(&log_lock);
    printf("%s [%-22s] %-5s ", ts, who, level);
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
    pthread_mutex_unlock(&log_lock);
}

/* Hex preview for logs: first 20 bytes + total size. */
void preview(const uint8_t *b, size_t n, char *out) {
    size_t k = n < 20 ? n : 20;
    for (size_t i = 0; i < k; i++) sprintf(out + 2 * i, "%02x", b[i]);
    sprintf(out + 2 * k, "%s (%zu B)", n > 20 ? "..." : "", n);
}

void sha256_short(const uint8_t *data, size_t n, char out[17]) {
    uint8_t d[32];
    SHA256(data, n, d);
    for (int i = 0; i < 8; i++) sprintf(out + 2 * i, "%02x", d[i]);
}

/* Reads psk.txt (64 hex chars). The server creates it when create = 1. */
int load_psk(uint8_t psk[32], int create) {
    FILE *f = fopen("psk.txt", "r");
    if (!f) {
        if (!create) return -1;
        uint8_t k[32];
        if (RAND_bytes(k, 32) != 1) return -1;          /* cryptographic RNG */
        f = fopen("psk.txt", "w");
        if (!f) return -1;
        for (int i = 0; i < 32; i++) fprintf(f, "%02x", k[i]);
        fclose(f);
        f = fopen("psk.txt", "r");
        if (!f) return -1;
    }
    for (int i = 0; i < 32; i++) {
        unsigned v;
        if (fscanf(f, "%2x", &v) != 1) { fclose(f); return -1; }
        psk[i] = (uint8_t)v;
    }
    fclose(f);
    return 0;
}

/* ------------------------------------------------------------- framing */
static int write_all(int fd, const uint8_t *b, size_t n) {
    while (n > 0) {
        ssize_t w = send(fd, b, n, MSG_NOSIGNAL);       /* no SIGPIPE on reset */
        if (w < 0) { if (errno == EINTR) continue; return -1; }
        b += w; n -= (size_t)w;
    }
    return 0;
}

/* recv() may return fewer bytes than asked, so loop. 0 = peer closed. */
static int read_all(int fd, uint8_t *b, size_t n) {
    while (n > 0) {
        ssize_t r = recv(fd, b, n, 0);
        if (r == 0) return 0;
        if (r < 0) { if (errno == EINTR) continue; return -1; }
        b += r; n -= (size_t)r;
    }
    return 1;
}

int send_frame(int fd, const uint8_t *buf, uint32_t len) {
    if (len > MAX_FRAME) return -1;
    uint32_t be = htonl(len);
    if (write_all(fd, (uint8_t *)&be, 4) < 0) return -1;
    return write_all(fd, buf, len);
}

int recv_frame(int fd, uint8_t *buf, uint32_t cap) {
    uint32_t be;
    int r = read_all(fd, (uint8_t *)&be, 4);
    if (r <= 0) return r;
    uint32_t len = ntohl(be);
    if (len == 0 || len > MAX_FRAME || len > cap) return -2;   /* DoS guard */
    r = read_all(fd, buf, len);
    if (r <= 0) return r;
    return (int)len;
}

/* --------------------------------------------------------------- HKDF */
static void hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                        const uint8_t *info, size_t info_len, uint8_t *okm, size_t okm_len) {
    uint8_t prk[32], t[32], block[32 + 128 + 1];
    unsigned plen = 32, tlen = 0;
    HMAC(EVP_sha256(), salt, (int)salt_len, ikm, ikm_len, prk, &plen);          /* extract */
    size_t done = 0;
    for (uint8_t i = 1; done < okm_len; i++) {                                    /* expand  */
        size_t bl = 0;
        memcpy(block, t, tlen); bl += tlen;
        memcpy(block + bl, info, info_len); bl += info_len;
        block[bl++] = i;
        unsigned outl = 32;
        HMAC(EVP_sha256(), prk, 32, block, bl, t, &outl);
        tlen = 32;
        size_t take = okm_len - done < 32 ? okm_len - done : 32;
        memcpy(okm + done, t, take);
        done += take;
    }
    OPENSSL_cleanse(prk, sizeof prk);
}

/* ---------------------------------------------------------- handshake */
int sc_handshake(secure_channel *ch, int fd, int is_server, const uint8_t psk[32]) {
    memset(ch, 0, sizeof *ch);
    ch->fd = fd;
    ch->last_recv_seq = -1;

    /* 1. Fresh X25519 key pair for this connection. */
    EVP_PKEY *mine = EVP_PKEY_Q_keygen(NULL, NULL, "X25519");
    if (!mine) return -1;
    uint8_t hello[36] = {'C', 'N', 'S', '1'};
    size_t publen = 32;
    EVP_PKEY_get_raw_public_key(mine, hello + 4, &publen);

    /* 2. Swap public keys. */
    uint8_t peer[64];
    if (send_frame(fd, hello, 36) < 0 || recv_frame(fd, peer, sizeof peer) != 36 ||
        memcmp(peer, "CNS1", 4) != 0) {
        EVP_PKEY_free(mine);
        return -1;
    }

    /* 3. ECDH shared secret. */
    EVP_PKEY *theirs = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, peer + 4, 32);
    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new(mine, NULL);
    uint8_t shared[32];
    size_t slen = 32;
    int ok = theirs && dctx && EVP_PKEY_derive_init(dctx) == 1 &&
             EVP_PKEY_derive_set_peer(dctx, theirs) == 1 && EVP_PKEY_derive(dctx, shared, &slen) == 1;
    EVP_PKEY_CTX_free(dctx);
    EVP_PKEY_free(theirs);
    EVP_PKEY_free(mine);
    if (!ok) return -1;

    /* 4. HKDF: info = "CNS1" | client_pub | server_pub. */
    const uint8_t *cpub = is_server ? peer + 4 : hello + 4;
    const uint8_t *spub = is_server ? hello + 4 : peer + 4;
    uint8_t info[68], okm[64];
    memcpy(info, "CNS1", 4); memcpy(info + 4, cpub, 32); memcpy(info + 36, spub, 32);
    hkdf_sha256(psk, 32, shared, 32, info, sizeof info, okm, 64);
    memcpy(is_server ? ch->recv_key : ch->send_key, okm, 32);       /* c2s */
    memcpy(is_server ? ch->send_key : ch->recv_key, okm + 32, 32);  /* s2c */
    OPENSSL_cleanse(okm, sizeof okm);
    OPENSSL_cleanse(shared, sizeof shared);

    uint8_t d[32];
    SHA256(info + 4, 64, d);
    for (int i = 0; i < 4; i++) sprintf(ch->session_id + 2 * i, "%02x", d[i]);
    return 0;
}

/* ----------------------------------------------------------- AES-GCM */
static void make_nonce(uint64_t seq, uint8_t nonce[12]) {
    memset(nonce, 0, 4);
    for (int i = 0; i < 8; i++) nonce[4 + i] = (uint8_t)(seq >> (56 - 8 * i));
}

static void make_header(uint8_t type, uint64_t seq, uint8_t h[HEADER_LEN]) {
    h[0] = type;
    for (int i = 0; i < 8; i++) h[1 + i] = (uint8_t)(seq >> (56 - 8 * i));
}

int sc_seal(secure_channel *ch, uint8_t type, const uint8_t *pt, size_t len, uint8_t *out, uint64_t *seq_out) {
    uint64_t seq = ch->send_seq++;
    uint8_t nonce[12];
    int outl, fin;
    make_header(type, seq, out);
    make_nonce(seq, nonce);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, ch->send_key, nonce);
    EVP_EncryptUpdate(c, NULL, &outl, out, HEADER_LEN);                 /* AAD = header */
    EVP_EncryptUpdate(c, out + HEADER_LEN, &outl, pt, (int)len);
    EVP_EncryptFinal_ex(c, out + HEADER_LEN + outl, &fin);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, TAG_LEN, out + HEADER_LEN + len);
    EVP_CIPHER_CTX_free(c);
    if (seq_out) *seq_out = seq;
    return (int)(HEADER_LEN + len + TAG_LEN);
}

int sc_open(secure_channel *ch, const uint8_t *in, size_t len, uint8_t *type, uint64_t *seq,
            uint8_t *pt, size_t *pt_len) {
    if (len < HEADER_LEN + TAG_LEN) return SC_MALFORMED;
    uint64_t s = 0;
    for (int i = 0; i < 8; i++) s = (s << 8) | in[1 + i];
    size_t ct_len = len - HEADER_LEN - TAG_LEN;
    uint8_t nonce[12];
    int outl, fin;
    make_nonce(s, nonce);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, ch->recv_key, nonce);
    EVP_DecryptUpdate(c, NULL, &outl, in, HEADER_LEN);
    EVP_DecryptUpdate(c, pt, &outl, in + HEADER_LEN, (int)ct_len);
    EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, TAG_LEN, (void *)(in + HEADER_LEN + ct_len));
    int ok = EVP_DecryptFinal_ex(c, pt + outl, &fin);   /* verifies the tag */
    EVP_CIPHER_CTX_free(c);
    if (ok <= 0) return SC_BAD_TAG;                     /* never trust seq before this */
    pt[ct_len] = 0;
    *pt_len = ct_len;
    *type = in[0];
    *seq = s;
    if ((int64_t)s == ch->last_recv_seq + 1) { ch->last_recv_seq = (int64_t)s; return SC_OK; }
    if ((int64_t)s == ch->last_recv_seq) return SC_DUPLICATE;
    return SC_REPLAY;
}
