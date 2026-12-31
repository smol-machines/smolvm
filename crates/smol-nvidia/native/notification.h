// Private to the test VMM and broker. No guest mapping or guest pointers.
#include <stdatomic.h>
#include <stdint.h>
#include <time.h>
// Install and drop carry the same 16-bit lease index after the opcode.
#define BRIDGE_INSTALL 0xf9U
#define NOTIFY_MEMORY 0xfaU
#define NOTIFY_SETUP 0xfcU
#define NOTIFY_ARM 0xfdU
#define NOTIFY_DISARM 0xfeU
#define BRIDGE_DROP 0xffU
// Private broker-to-VMM mapping kind. The guest supplies only base and length.
#define MANAGED_BINDING 0xfbU
struct managed_request {
  uint64_t base, length, generation;
};
enum notify_state { ASLEEP, SPINNING, SUBMITTED, REJECTED };
// Only the broker and VMM map these slots. Each bit represents one
// synchronous MMIO write, with a private acknowledgement per vCPU.
enum { EXTRA_SLOTS = 31 };
#define EXTRA_MASK ((1U << EXTRA_SLOTS) - 1)
struct notify_slot {
  _Alignas(64) atomic_uint state;
  uint32_t token;
};
struct notification {
  atomic_uint state;
  uint32_t token;
  // Refuse mismatched lease ranges before interpreting any descriptors.
  atomic_uint lease_layout;
  uint32_t reserved;
  atomic_ullong pin_limit;
  atomic_uint waiting;
  struct notify_slot extra[EXTRA_SLOTS];
};
_Static_assert(sizeof(struct notification) <= 4096, "notification page");
_Static_assert(ATOMIC_INT_LOCK_FREE == 2,
               "cross-process notification requires lock-free atomics");
static inline uint64_t nanos(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}
