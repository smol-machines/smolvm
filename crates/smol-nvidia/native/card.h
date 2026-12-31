// Minimal Linux x86-64 discovery ABI from NVIDIA
// kernel-open/common/inc/nv-ioctl.h.
#include <stdint.h>
#include <sys/ioctl.h>
struct version {
  uint32_t cmd, reply;
  char str[64];
};
struct card {
  uint8_t valid;
  uint32_t domain;
  uint8_t bus, slot, function;
  uint16_t vendor, device;
  uint32_t id;
  uint16_t irq;
  uint64_t reg, size, fb, len;
  uint32_t minor;
  char name[10];
};
_Static_assert(sizeof(struct card) == 72, "unexpected card ABI");
#define DRIVER_VERSION _IOWR('F', 210, struct version)
#define CARDS _IOWR('F', 200, struct card[32])
