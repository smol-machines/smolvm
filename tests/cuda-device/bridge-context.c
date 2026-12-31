// Exercise the patched libkrun ABI without opening a GPU or starting vCPUs.
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stddef.h>
#include "../../crates/smol-nvidia/native/queries.h"

extern int32_t krun_create_ctx(void);
extern int32_t krun_free_ctx(uint32_t);
extern int32_t krun_set_nvidia_bridge_v2(uint32_t, const char *, uint8_t);

int main(void) {
    assert(krun_set_nvidia_bridge_v2(0, NULL, SMOLNV_ABI - 1) == -EPROTO);
    assert(krun_set_nvidia_bridge_v2(0, NULL, SMOLNV_ABI) == -EINVAL);
    int32_t a = krun_create_ctx(), b = krun_create_ctx();
    assert(a >= 0 && b >= 0 && a != b);
    assert(krun_set_nvidia_bridge_v2(a, "/old", SMOLNV_ABI - 1) == -EPROTO);
    assert(krun_set_nvidia_bridge_v2(a, NULL, SMOLNV_ABI) == -EINVAL);
    assert(krun_set_nvidia_bridge_v2(a, "relative", SMOLNV_ABI) == -EINVAL);
    assert(krun_set_nvidia_bridge_v2(a, "/first", SMOLNV_ABI) == 0);
    assert(krun_set_nvidia_bridge_v2(a, "/second", SMOLNV_ABI) == -EALREADY);
    assert(krun_set_nvidia_bridge_v2(b, "/second", SMOLNV_ABI) == 0);
    assert(krun_free_ctx(a) == 0);
    assert(krun_set_nvidia_bridge_v2(a, "/first", SMOLNV_ABI) == -ENOENT);
    assert(krun_free_ctx(b) == 0);
}
