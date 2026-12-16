/*
 * ryke_vpn.h — C ABI for the ryke-eval IKEv2/ESP client (reference implementation).
 *
 * Intended caller: a NEPacketTunnelProvider written in Swift, via a bridging header.
 * Link: libryke_eval.a plus the native libs printed by
 *       `cargo rustc --lib --crate-type staticlib -- --print native-static-libs`
 *       (Security and CoreFoundation frameworks on macOS).
 *
 * Threading: a RykeSession must not be used from more than one thread at a time.
 * Callers serialise access (e.g. one dispatch queue per session).
 *
 * All functions are panic-safe: a Rust panic is caught and reported as RYKE_ERR_PANIC.
 */
#ifndef RYKE_VPN_H
#define RYKE_VPN_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes. */
#define RYKE_OK            0
#define RYKE_ERR_ARG      (-1) /* NULL pointer, bad string/address, unparsable DER */
#define RYKE_ERR_IKE      (-2) /* network, IKE, peer authentication, ESP auth/replay failure */
#define RYKE_ERR_SIGNER   (-3) /* signing callback returned non-zero */
#define RYKE_ERR_BUFFER   (-4) /* output buffer too small; required length written to *out_len */
#define RYKE_ERR_TIMEOUT  (-5) /* no packet within timeout */
#define RYKE_ERR_PANIC    (-6) /* internal panic caught at the FFI boundary */

#define RYKE_MAX_DNS     4
#define RYKE_MAX_ROUTES 16

/*
 * Signing callback. Sign the 32-byte SHA-256 digest with the P-256 private key
 * (e.g. SecKeyCreateSignature with kSecKeyAlgorithmECDSASignatureDigestX962SHA256)
 * and write the X9.62 DER ECDSA signature to sig_out (capacity sig_cap), its length
 * to *sig_len. Return 0 on success, non-zero on failure.
 */
typedef int32_t (*ryke_sign_fn)(void *ctx, const uint8_t digest[32],
                                uint8_t *sig_out, size_t sig_cap, size_t *sig_len);

typedef struct RykeSession RykeSession; /* opaque */

typedef struct RykeConnectParams {
    const char *server;            /* NUL-terminated "a.b.c.d:port" */
    const char *client_id_dns;     /* our IKE identity (DNS name) */
    const uint8_t *client_chain_der; /* leaf certificate (DER) */
    size_t client_chain_len;
    const uint8_t *ca_der;         /* trusted CA certificate (DER) */
    size_t ca_len;
    const char *server_id_dns;     /* expected peer SAN, or NULL to skip the check */
    ryke_sign_fn sign;
    void *sign_ctx;
    uint64_t now_unix;             /* time used for certificate validity checks */
    uint32_t timeout_ms;           /* read timeout for each IKE round trip */
} RykeConnectParams;

typedef struct RykeRoute {
    uint8_t start[4];              /* IPv4, network byte order */
    uint8_t end[4];
} RykeRoute;

typedef struct RykeTunnelInfo {
    uint8_t has_ipv4;              /* 1 if the server assigned a virtual IPv4 */
    uint8_t ipv4[4];
    uint8_t dns_truncated;         /* 1 if the server sent more than RYKE_MAX_DNS */
    uint8_t routes_truncated;      /* 1 if the server sent more than RYKE_MAX_ROUTES */
    uint32_t dns_count;
    uint8_t dns[RYKE_MAX_DNS][4];
    uint32_t route_count;
    RykeRoute routes[RYKE_MAX_ROUTES];
} RykeTunnelInfo;

/*
 * Connect (IKE_SA_INIT + IKE_AUTH with certificate) and return a session that
 * carries ESP over the same UDP socket. On failure *out_session is set to NULL
 * (when out_session is non-NULL).
 */
int32_t ryke_vpn_connect(const RykeConnectParams *params,
                         RykeSession **out_session,
                         RykeTunnelInfo *out_info);

/* Send one inner IPv4 packet (ESP next header 4). */
int32_t ryke_vpn_send(RykeSession *session, const uint8_t *packet, size_t len);

/*
 * Receive and decrypt one inner packet. If cap is too small, returns RYKE_ERR_BUFFER,
 * writes the required length to *out_len and keeps the packet for the next call.
 */
int32_t ryke_vpn_recv(RykeSession *session, uint8_t *buf, size_t cap,
                      size_t *out_len, uint32_t timeout_ms);

/* Free a session. NULL is a no-op. */
void ryke_vpn_free(RykeSession *session);

/* 1 if the certificate should be rotated now (30 minutes before not_after), else 0. */
int32_t ryke_vpn_needs_rotation(uint64_t not_after, uint64_t now);

/*
 * Build a PKCS#10 CSR (DER, ecdsa-with-SHA256) signed through the callback.
 * pub_sec1: uncompressed SEC1 P-256 public key (65 bytes).
 * If cap is too small, returns RYKE_ERR_BUFFER with the required length in *out_len.
 */
int32_t ryke_vpn_build_csr(ryke_sign_fn sign, void *sign_ctx,
                           const uint8_t *pub_sec1, size_t pub_len,
                           const char *cn, const char *san_dns,
                           uint8_t *out, size_t cap, size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* RYKE_VPN_H */
