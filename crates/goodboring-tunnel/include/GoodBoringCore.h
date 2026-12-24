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

GbvTunnelHandle gbv_tunnel_start(
    uint32_t mode,
    bool observe_only,
    GbvPacketCallback callback,
    void *context
);

int32_t gbv_tunnel_input(GbvTunnelHandle handle, const uint8_t *bytes, size_t length);
void gbv_tunnel_stop(GbvTunnelHandle handle);
size_t gbv_tunnel_last_error(char *buffer, size_t capacity);

#ifdef __cplusplus
}
#endif
#endif
