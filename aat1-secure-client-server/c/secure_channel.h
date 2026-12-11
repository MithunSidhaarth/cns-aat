/*
 * secure_channel.h - C implementation of the CNS AAT 1 secure protocol.
 *
 * Byte-for-byte compatible with the Java version (SecureChannel.java):
 * a C client can talk to the Java server and a Java client to the C server.
 *
 *   frame      = uint32 length | payload
 *   handshake  = "CNS1" | 32-byte X25519 public key
 *   secure msg = uint8 type | uint64 seq | AES-256-GCM ciphertext | 16-byte tag
 *   keys       = HKDF-SHA256(salt = PSK, ikm = X25519 secret,
 *                            info = "CNS1" | client_pub | server_pub) -> 64 bytes
 *                first 32 = client->server key, last 32 = server->client key
 *   nonce      = 4 zero bytes | uint64 seq
 */
#ifndef SECURE_CHANNEL_H
#define SECURE_CHANNEL_H

#include <stdint.h>
#include <stddef.h>

#define MAX_FRAME   (64 * 1024)
#define HEADER_LEN  9
#define TAG_LEN     16
#define T_MSG  1
#define T_ACK  2
#define T_NACK 3

/* Result codes returned by sc_open(). */
#define SC_OK         0
#define SC_DUPLICATE  1    /* retransmission of the last accepted frame */
#define SC_BAD_TAG   -1    /* tampered or wrong key                     */
#define SC_REPLAY    -2    /* old or out-of-order sequence number       */
#define SC_MALFORMED -3

typedef struct {
    int fd;
    uint8_t send_key[32], recv_key[32];
    uint64_t send_seq;          /* next sequence number to use   */
    int64_t last_recv_seq;      /* highest accepted, -1 if none  */
    char session_id[9];         /* hash of public keys, printable */
} secure_channel;

int  load_psk(uint8_t psk[32], int create);
int  send_frame(int fd, const uint8_t *buf, uint32_t len);
/* Returns payload length, 0 if the peer closed, -1 on error/illegal length. */
int  recv_frame(int fd, uint8_t *buf, uint32_t cap);
int  sc_handshake(secure_channel *ch, int fd, int is_server, const uint8_t psk[32]);
/* Encrypts into out (needs len + 25 bytes); returns payload length. */
int  sc_seal(secure_channel *ch, uint8_t type, const uint8_t *pt, size_t len,
             uint8_t *out, uint64_t *seq_out);
/* Verifies + decrypts; pt receives plaintext (NUL terminated). */
int  sc_open(secure_channel *ch, const uint8_t *in, size_t len,
             uint8_t *type, uint64_t *seq, uint8_t *pt, size_t *pt_len);
void preview(const uint8_t *b, size_t n, char *out);
void sha256_short(const uint8_t *data, size_t n, char out[17]);
void logmsg(const char *who, const char *level, const char *fmt, ...);

#endif
