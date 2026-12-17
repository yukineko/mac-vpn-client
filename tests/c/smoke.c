/* R3 smoke: compiled by tests/c_header.rs against include/ryke_vpn.h and libryke_eval.a.
 * Prints key=value lines; the Rust test cross-checks them. Exits non-zero on any failure. */
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include "ryke_vpn.h"

#define T0 1800000000ULL
#define HOUR 3600ULL
#define MIN 60ULL

static int failures = 0;

#define CHECK(name, cond)                                         \
    do {                                                          \
        int ok_ = (cond) ? 1 : 0;                                 \
        printf("check.%s=%d\n", (name), ok_);                     \
        if (!ok_) {                                               \
            fprintf(stderr, "smoke: check failed: %s\n", (name)); \
            failures++;                                           \
        }                                                         \
    } while (0)

#define SZ(t) printf("sizeof.%s=%zu\n", #t, sizeof(t))
#define OFF(t, f) printf("offsetof.%s.%s=%zu\n", #t, #f, offsetof(t, f))

int main(void) {
    /* Every function assigned to a pointer typed exactly as declared in the header. */
    int32_t (*p_connect)(const RykeConnectParams *, RykeSession **, RykeTunnelInfo *) = ryke_vpn_connect;
    int32_t (*p_send)(RykeSession *, const uint8_t *, size_t) = ryke_vpn_send;
    int32_t (*p_recv)(RykeSession *, uint8_t *, size_t, size_t *, uint32_t) = ryke_vpn_recv;
    void (*p_free)(RykeSession *) = ryke_vpn_free;
    int32_t (*p_rot)(uint64_t, uint64_t) = ryke_vpn_needs_rotation;
    int32_t (*p_csr)(ryke_sign_fn, void *, const uint8_t *, size_t, const char *, const char *,
                     uint8_t *, size_t, size_t *) = ryke_vpn_build_csr;
    CHECK("fn_pointers_nonnull",
          p_connect && p_send && p_recv && p_free && p_rot && p_csr);
    int32_t (*p_eap)(const RykeEapTlsParams *, RykeSession **, RykeTunnelInfo *) = ryke_vpn_connect_eap_tls;
    int32_t (*p_disc)(RykeSession *) = ryke_vpn_disconnect;
    int32_t (*p_upd)(RykeSession *) = ryke_vpn_update_address;
    size_t (*p_err)(char *, size_t) = ryke_vpn_last_error;
    CHECK("eap_fn_pointers_nonnull", p_eap && p_disc && p_err && p_upd);
    printf("const.RYKE_ERR_CLOSED=%d\n", RYKE_ERR_CLOSED);
    printf("const.RYKE_EAP_TLS13=%u\n", RYKE_EAP_TLS13);
    printf("const.RYKE_EAP_NO_FORCE_NATT=%u\n", RYKE_EAP_NO_FORCE_NATT);
    printf("const.RYKE_EAP_MOBIKE=%u\n", RYKE_EAP_MOBIKE);
    SZ(RykeEapTlsParams);
    OFF(RykeEapTlsParams, server);
    OFF(RykeEapTlsParams, server_name);
    OFF(RykeEapTlsParams, eap_identity);
    OFF(RykeEapTlsParams, ca_der);
    OFF(RykeEapTlsParams, ca_len);
    OFF(RykeEapTlsParams, client_chain_der);
    OFF(RykeEapTlsParams, client_chain_len);
    OFF(RykeEapTlsParams, client_key_der);
    OFF(RykeEapTlsParams, client_key_len);
    OFF(RykeEapTlsParams, sign);
    OFF(RykeEapTlsParams, sign_ctx);
    OFF(RykeEapTlsParams, now_unix);
    OFF(RykeEapTlsParams, timeout_ms);
    OFF(RykeEapTlsParams, attempts);
    OFF(RykeEapTlsParams, flags);
    OFF(RykeEapTlsParams, rekey_child_after_s);
    OFF(RykeEapTlsParams, rekey_ike_after_s);
    {
        RykeSession *es = (RykeSession *)1;
        RykeTunnelInfo ei;
        int32_t rc = ryke_vpn_connect_eap_tls(NULL, &es, &ei);
        char msg[128];
        size_t n = ryke_vpn_last_error(msg, sizeof msg);
        printf("eap.null_params=%d\n", rc);
        CHECK("eap_null_session_cleared", es == NULL);
        CHECK("eap_last_error_set", n > 0 && msg[0] != 0);
        CHECK("disconnect_null_ok", ryke_vpn_disconnect(NULL) == RYKE_OK);
    }

    /* Constants. */
    printf("const.RYKE_OK=%d\n", RYKE_OK);
    printf("const.RYKE_ERR_ARG=%d\n", RYKE_ERR_ARG);
    printf("const.RYKE_ERR_IKE=%d\n", RYKE_ERR_IKE);
    printf("const.RYKE_ERR_SIGNER=%d\n", RYKE_ERR_SIGNER);
    printf("const.RYKE_ERR_BUFFER=%d\n", RYKE_ERR_BUFFER);
    printf("const.RYKE_ERR_TIMEOUT=%d\n", RYKE_ERR_TIMEOUT);
    printf("const.RYKE_ERR_PANIC=%d\n", RYKE_ERR_PANIC);
    printf("const.RYKE_MAX_DNS=%d\n", RYKE_MAX_DNS);
    printf("const.RYKE_MAX_ROUTES=%d\n", RYKE_MAX_ROUTES);

    /* Layout. */
    SZ(RykeConnectParams);
    SZ(RykeRoute);
    SZ(RykeTunnelInfo);
    OFF(RykeConnectParams, server);
    OFF(RykeConnectParams, client_id_dns);
    OFF(RykeConnectParams, client_chain_der);
    OFF(RykeConnectParams, client_chain_len);
    OFF(RykeConnectParams, ca_der);
    OFF(RykeConnectParams, ca_len);
    OFF(RykeConnectParams, server_id_dns);
    OFF(RykeConnectParams, sign);
    OFF(RykeConnectParams, sign_ctx);
    OFF(RykeConnectParams, now_unix);
    OFF(RykeConnectParams, timeout_ms);
    OFF(RykeRoute, start);
    OFF(RykeRoute, end);
    OFF(RykeTunnelInfo, has_ipv4);
    OFF(RykeTunnelInfo, ipv4);
    OFF(RykeTunnelInfo, dns_truncated);
    OFF(RykeTunnelInfo, routes_truncated);
    OFF(RykeTunnelInfo, dns_count);
    OFF(RykeTunnelInfo, dns);
    OFF(RykeTunnelInfo, route_count);
    OFF(RykeTunnelInfo, routes);

    /* needs_rotation boundary: not_after = T0 + 4h, threshold 30 minutes before. */
    uint64_t not_after = T0 + 4 * HOUR;
    int32_t r_before = p_rot(not_after, T0 + 3 * HOUR + 29 * MIN);
    int32_t r_at = p_rot(not_after, T0 + 3 * HOUR + 30 * MIN);
    int32_t r_expiry = p_rot(not_after, T0 + 4 * HOUR);
    int32_t r_after = p_rot(not_after, T0 + 5 * HOUR);
    int32_t r_early = p_rot(not_after, T0);
    printf("rot.t_3h29m=%d\n", r_before);
    printf("rot.t_3h30m=%d\n", r_at);
    printf("rot.t_4h=%d\n", r_expiry);
    printf("rot.t_5h=%d\n", r_after);
    printf("rot.t_0=%d\n", r_early);
    CHECK("rot_3h29m_is_0", r_before == 0);
    CHECK("rot_3h30m_is_1", r_at == 1);
    CHECK("rot_4h_is_1", r_expiry == 1);
    CHECK("rot_5h_is_1", r_after == 1);
    CHECK("rot_0_is_0", r_early == 0);

    /* connect with NULL params. */
    int32_t rc1 = p_connect(NULL, NULL, NULL);
    printf("connect.null_all=%d\n", rc1);
    CHECK("connect_null_all_is_err_arg", rc1 == RYKE_ERR_ARG);

    RykeSession *sentinel = (RykeSession *)(uintptr_t)0x1;
    RykeSession *sess = sentinel;
    RykeTunnelInfo info;
    int32_t rc2 = p_connect(NULL, &sess, &info);
    printf("connect.null_params=%d\n", rc2);
    CHECK("connect_null_params_is_err_arg", rc2 == RYKE_ERR_ARG);
    CHECK("connect_failure_sets_session_null", sess == NULL);

    /* free(NULL) must be harmless. */
    p_free(NULL);
    ryke_vpn_free(NULL);
    CHECK("free_null_survives", 1);

    printf("failures=%d\n", failures);
    fflush(stdout);
    return failures == 0 ? 0 : 1;
}
