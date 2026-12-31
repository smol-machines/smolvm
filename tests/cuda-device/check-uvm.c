// Verify the driver ABI without submitting requests to a GPU.
#define main broker_main
#include "broker.c"
#undef main
#include <assert.h>
#include <stdarg.h>

int __wrap_ioctl(int fd, unsigned long op, ...) {
  va_list ap;
  va_start(ap, op);
  void *arg = va_arg(ap, void *);
  va_end(ap);
  assert(fd == 12);
  if (op == 34) {
    uint64_t addr, length;
    memcpy(&addr, arg, 8);
    assert(addr == 0x100000000ULL);
    if (hopper570) {
      memcpy(&length, (char *)arg + 8, 8);
      assert(length == 0x200000);
    }
    uint32_t status = 0x68;
    memcpy((char *)arg + (hopper570 ? 16 : 8), &status, 4);
  } else {
    assert(op == 28);
    uint32_t *pair = arg;
    if (hopper570) {
      assert(!memcmp(pair, gpu_uuid, 16));
      pair += 4;
    }
    assert(pair[0] == 17 && pair[1] == 21);
    pair[2] = 0x56;
  }
  return 0;
}

static void check_error_status(void) {
  uint32_t live[64] = {0};
  uint64_t shadow[7] = {0};
  const uint64_t seq = 0xff00000000000002ULL;
  const unsigned bit = 1U << 7;
  live[HOPPER_ERROR_OFFSET / 4] = UINT32_MAX;
  shadow[HOPPER_SHADOW_OFFSET / 8] = seq;
  shadow[HOPPER_SHADOW_OFFSET / 8 + 1] = ~0ULL;
  struct window windows[SHARED_INDEX + 1] = {
      [0] = {.user_ptr = live, .bytes = sizeof live, .unmap.object = 4},
      [SHARED_INDEX] = {.user_ptr = shadow, .bytes = sizeof shadow, .unmap.object = 5}};
  struct session *s = &sessions[0];
  *s = (struct session){.root = 1, .id = 7, .windows = windows,
                        .handles = {[SUBDEVICE_SLOT] = 3, [USER_SLOT] = 4,
                                    [SHARED_SLOT] = 5, [VA_SLOT] = 6},
                        .error_mask = bit, .paired_generation = 12};
  uint32_t reply[5] = {0};
  uint8_t request[] = {R570_QUERY, (uint8_t)R570_ERROR_STATUS};
  if (!hopper570) {
    assert(memory_call(s, request, reply) < 0);
    return;
  }
  assert(!memory_call(s, request, reply));
  assert(!reply[0] && reply[1] == bit && reply[4] == bit);
  assert(!memcmp(&reply[2], &seq, sizeof seq));
  shadow[5] = seq + 1;
  assert(!memory_call(s, request, reply) && reply[0]);
  shadow[5] = seq;
  windows[0].unmap.object = 0;
  assert(memory_call(s, request, reply) < 0);
  windows[0].unmap.object = 4;

  // A status read cannot consume a different client's pending request.
  static atomic_ullong page[512];
  counter = page;
  opened = 2;
  sessions[1] = (struct session){.uvm = 13, .binding = s->id, .generation = 12};
  unsigned lane = memory_lane(s->id);
  uint32_t *mask = (void *)((char *)page + MEMORY_MASK_OFFSET);
  struct memory_box *box = (void *)((char *)page + memory_offset(lane));
  *mask = 1U << lane;
  box->state = MEMORY_PEER;
  memcpy(box->request, request, sizeof request);
  bindings[lane] = (struct memory_binding){&sessions[1], 11, true};
  assert(pending_status(s) && *mask && box->state == MEMORY_PEER);
  bindings[lane].generation = 12;
  assert(!pending_status(s) && !*mask && box->state == MEMORY_IDLE);
  assert(!box->reply[0] && box->reply[1] == bit && box->reply[4] == bit);
}

static void check_checkpoint_ranges(void) {
  struct session uvm = {.uvm = 12, .binding = 7};
  uint32_t status;
  uint8_t req[33] = {RANGE_CREATE};
  uint64_t base = checkpoint_base(CP_COMMAND);
  uint64_t size = checkpoint_bytes(CP_COMMAND) + 4096;
  memcpy(req + 1, &base, 8);
  memcpy(req + 9, &size, 8);
  assert(memory_call(&uvm, req, &status) < 0);
  size -= 4096;
  memcpy(req + 9, &size, 8);
  if (hopper570)
    assert(memory_call(&uvm, req, &status) < 0);
  base += 4096;
  memcpy(req + 1, &base, 8);
  assert(memory_call(&uvm, req, &status) < 0);
  req[0] = DYNAMIC_RANGE;
  base = checkpoint_base(CP_SIGNAL);
  size = 4096;
  memcpy(req + 1, &base, 8);
  memcpy(req + 9, &size, 8);
  memcpy(req + 17, gpu_uuid, 16);
  assert(memory_call(&uvm, req, &status) < 0);
  assert(!uvm.ranges.count && !uvm.reserved_bytes);
}

int main(void) {
  check_checkpoint_ranges();
  check_error_status();
  memset(gpu_uuid, 42, sizeof gpu_uuid);
  assert(free_uvm(12, 0x100000000ULL, 0x200000) == 0x68);
  assert(unregister_channel(12, 17, 21) == 0x56);
  struct card cards[32] = {{.valid = 1, .vendor = 0x10de, .device = 0x2330, .id = 5}};
  assert(!bind_card(cards, 5, 0, 0));
  cards[0].device = 0x1234;
  assert((bind_card(cards, 5, 0, 0) != 0) == hopper570);
  return 0;
}
