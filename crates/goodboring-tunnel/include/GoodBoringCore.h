#ifndef GOODBORING_CORE_H
#define GOODBORING_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum GbvProtectionMode {
    GbvProtectionModeStrict = 0,
    GbvProtectionModeBalanced = 1,
    GbvProtectionModeCompatibility = 2,
} GbvProtectionMode;

typedef void *GbvTunnelHandle;
typedef void (*GbvPacketCallback)(void *context, const uint8_t *bytes, size_t length);

typedef struct GbvTunnelStats {
    uint64_t tcp_intercepts;
    uint64_t tcp_local_rejections;
    uint64_t tcp_upstream_failures;
    uint64_t tcp_passthroughs;
    uint64_t tcp_drops;
    uint64_t udp_passthrough_datagrams;
    uint64_t udp_quic_blocked;
    uint64_t udp_dtls_blocked;
} GbvTunnelStats;

GbvTunnelHandle gbv_tunnel_start(
    uint32_t mode,
    bool observe_only,
    GbvPacketCallback callback,
    void *context
);

int32_t gbv_tunnel_input(GbvTunnelHandle handle, const uint8_t *bytes, size_t length);
void gbv_tunnel_stop(GbvTunnelHandle handle);
int32_t gbv_tunnel_stats(GbvTunnelHandle handle, GbvTunnelStats *out);
size_t gbv_tunnel_last_error(char *buffer, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
