// The broker dispatches these operations from a single byte. An alias
// can make an unrelated release hang waiting for a query payload.
#include "queries.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>

// Independent offsets from the NVIDIA 550+ UVM mapping ABI. The guest
// reads the first attribute and the target through separate user copies.
_Static_assert(offsetof(struct gpu_mapping, attributes[1]) == 60, "mapping prefix");
_Static_assert(offsetof(struct gpu_mapping, target) == 9240, "mapping target");
_Static_assert(offsetof(struct gpu_mapping, target.status) == 9260, "mapping status");
_Static_assert(sizeof(struct gpu_mapping) == 9264, "mapping size");

_Static_assert(sizeof(struct share_request) == 12, "descriptor request");
_Static_assert(offsetof(struct share_request, count) == 2, "descriptor count");
_Static_assert(offsetof(struct share_request, index) == 10, "descriptor offset");
_Static_assert(sizeof(struct share_reply) == 16, "descriptor reply");
_Static_assert(sizeof(struct share_info) == 80, "descriptor metadata");
_Static_assert(sizeof(struct share_import) == 652, "descriptor import");
_Static_assert(sizeof(struct share_export) == 2128, "descriptor export");

static const char *assigned[512];

static int claim(unsigned tag, const char *name) {
  if (tag >= sizeof assigned / sizeof *assigned) return 1;
  if (assigned[tag]) {
    fprintf(stderr, "duplicate CUDA broker tag 0x%02x for %s and %s\n", tag,
            assigned[tag], name);
    return 1;
  }
  assigned[tag] = name;
  return 0;
}

#define CHECK_TABLE(table)                                                     \
  for (size_t i = 0; i < sizeof(table) / sizeof((table)[0]); ++i)              \
    if (claim((table)[i].tag, #table)) {                                       \
      return 1;                                                                \
    }

int main(void) {
  _Static_assert(offsetof(struct channel_params, hopper.cid) == 132, "R570 channel ID");
  _Static_assert(offsetof(struct channel_params, cid) == 140, "R620 channel ID");
  if (claim(R570(23), "create range group") || claim(R570(24), "destroy range group") ||
      class_bytes(CHANNEL_SLOT, 1) != 368 || class_bytes(CHANNEL_SLOT, 0) != 376 ||
      class_bytes(VA_SLOT, 1) != 48 || class_bytes(VA_SLOT, 0) != 56 ||
      group_for(19) != COPY_GROUP_C || group_engine(COPY_GROUP_C, 1) != 13 ||
      copy_engine(19, 1) != 4 || copy_engine(15, 0) != 5 ||
      gpu_class(COMPUTE_SLOT, 1) != 0xcbc0 || gpu_class(COMPUTE_SLOT, 0) != 0xcec0 ||
      map_request_bytes(SHARED_INDEX, 1) != 464 || map_request_bytes(SHARED_INDEX, 0) != 3184 ||
      map_request_bytes(AUX_INDEX + 3, 1) != 0x5ea410 ||
      device_window_size(AUX_INDEX + 3, 1) != 0x5eb000 ||
      device_window_size(SYSTEM_INDEX, 1) != 0x3800000 ||
      device_window_size(SYSTEM_INDEX, 0) != 0x2900000)
    return 1;
  for (unsigned slot = CP_NOTIFY; slot < CP_END; ++slot) {
    unsigned profile[32] = {0};
    checkpoint_params(profile, 123, slot);
    unsigned index = memory_window(slot);
    if (profile[0] != 123 || profile[16] != window_size(index) ||
        profile[7] != (slot == CP_SIGNAL ? 4U : 8U) ||
        charged_slot(slot) != (slot == CP_FIFO || slot == CP_USERD) ||
        window_flags(index) != (slot == CP_SIGNAL ? 0xc8000U : LOCAL_CPU_FLAGS))
      return 1;
    // CUDA's usual first address, and where a program at 0x400000 moves it.
    if (slot != CP_NOTIFY &&
        (!checkpoint_address(slot, 0x200000) || !checkpoint_address(slot, 0xa00000) ||
         !checkpoint_range(0xa00000, profile[16]) ||
         checkpoint_range(0xa00000, profile[16] + 4096) ||
         checkpoint_address(slot, 0) || checkpoint_address(slot, 0xa00001) ||
         checkpoint_address(slot, 0x100000000ULL) ||
         checkpoint_address(slot, 0x201000) == (profile[16] == LOCAL_BYTES)))
      return 1;
  }
  if (checkpoint_mapped(CP_NOTIFY) || checkpoint_mapped(CP_END) ||
      checkpoint_range(0, 4096) || checkpoint_range(0x100200000ULL, LOCAL_BYTES))
    return 1;
  _Static_assert(PIN_RUN_BYTES == 13 &&
                 PIN_RUN_BYTES <= sizeof(((struct memory_box *)0)->request),
                 "compact pin frame");
  unsigned char run[] = {PIN_REQUEST, 0, 0, 0, 0, 2, 0, 0, 0,
                         255, 0, 0, 0, 0, 1, 0, 0};
  if (claim(PIN_REQUEST, "pin descriptor") || memory_size(PIN_REQUEST) ||
      memory_reply_size(PIN_REQUEST) != 4 ||
      !contiguous_pin(run, sizeof run) || contiguous_pin(run, sizeof run - 1) ||
      contiguous_pin(run, 12) || valid_pin_run(0, 0) ||
      !valid_pin_run(~0U - 255, 256) || valid_pin_run(0, 257) ||
      valid_pin_run(~0U, 2))
    return 1;
  run[13]++;
  if (contiguous_pin(run, sizeof run))
    return 1;
  run[5] = 1;
  if (!contiguous_pin(run, 13) || contiguous_pin(run, sizeof run))
    return 1;
  // A high slot number must not overlap the GPU selector or pin flags.
  const struct pin_header header = {
      .index = 0x312, .gpu = 7, .options = PIN_OPT_READ_ONLY, .count = 0x10203};
  const unsigned char wire[] = {0x12, 3, 7, 2, 3, 2, 1, 0};
  if (sizeof header != sizeof wire || memcmp(&header, wire, sizeof wire))
    return 1;
  _Static_assert(PIN_OPT_READ_ONLY == 2 && PIN_OPT_CACHEABLE == 1,
                 "pin registration options");
  for (unsigned options = 0; options <= 255; ++options)
    if (valid_pin_options(options) != (options < 4))
      return 1;
  if (valid_pin_options(0x100) || valid_pin_options(0x80000000U))
    return 1;
  if (claim(R570_MASTER_MASKS, "Hopper masks") || claim(R570_ERROR_STATUS, "Hopper error status"))
    return 1;
  if (claim(R570_QUERY, "R570 query") || claim(SYSTEM_CHECK, "system check") ||
      claim(CHANNEL_ID_TAG, "channel id") || claim(SHARED_TYPE_TAG, "shared type") ||
      claim(ACK_EVENT, "event acknowledgement") || claim(CUDA_LIMIT_TAG, "CUDA limit"))
    return 1;
  if (claim(CLOSE_GPU, "device close"))
    return 1;
  for (int tag = 0; tag < 256; tag++)
    if (context_op(tag) && channel_op(tag))
      return 1;
  for (int c = 0; c < GPU_CONTEXTS; c++) {
    unsigned handles[SLOT_COUNT];
    for (int i = 0; i < SLOT_COUNT; i++)
      handles[i] = i + 1;
    release_slots(handles, context_slot(c, GROUP_SLOT));
    for (int i = 0; i < GPU_CONTEXTS; i++) {
      int live = i != c;
      if (!!handles[context_slot(i, COMPUTE_SLOT)] != live ||
          !!handles[context_slot(i, EVENT_COMPUTE_3)] != live ||
          !handles[context_slot(i, COPY_GROUP_B)] ||
          !handles[channel_slot(i * CONTEXT_CHANNELS + 15)])
        return 1;
    }
  }
  for (int i = 0; i < CHANNEL_COUNT; i++) {
    int slot = channel_slot(i);
    if (slot >= SLOT_COUNT || slot_kind(slot) != CHANNEL_SLOT ||
        slot_channel(slot) != i || slot_parent(slot) != group_for(i) ||
        slot_parent(slot + 1) != slot || slot_parent(slot + 2) != slot ||
        slot_context(slot) != i / CONTEXT_CHANNELS ||
        (i % CONTEXT_CHANNELS == CHECKPOINT_CHANNEL
             ? (group_for(i) != DEVICE_SLOT || notifier_buffer(i) != CP_NOTIFY)
             : slot_context(group_for(i)) != slot_context(slot)) ||
        !notifier_slot(notifier_buffer(i)))
      return 1;
  }
  for (unsigned i = SYSTEM_SLOT; i < LOCAL_SLOTS; i++) {
    unsigned index = memory_window(i);
    if (index >= WINDOW_COUNT || window_buffer(index) != i ||
        window_kind(index) < SYSTEM_INDEX ||
        window_size(index) != window_size(memory_window(system_kind(i))))
      return 1;
  }
  if (claim(SELF_DEVICE, "self device") ||
      claim('s', "shared device") || claim(TIMER_SAMPLE_TAG, "timer sample") ||
      claim(SHARE_FD, "shareable control file") ||
      claim(MEMORY_PAIR, "memory pair") ||
      claim(MEMORY_KICK, "memory burst") ||
      claim(SMOLNV_HELLO, "handshake") ||
      claim(END_SESSION, "session close") || claim(MONITOR_TAG, "monitor") ||
      claim(MAP_MANAGED, "map managed") || claim(DROP_MANAGED, "drop managed") ||
      claim(DROP_MANAGED_HIGH, "drop high managed"))
    return 1;
  // Both transports use these frame sizes. Keep this vector independent
  // of the switch used by the guest and broker.
  static const struct {
    unsigned char tag, request, reply;
  } memory[] = {
      {ALLOC_LOCAL, 11, 28}, {ALLOC_HUGE, 11, 28}, {ALLOC_POOL, 11, 28}, {LOCAL_TYPE, 3, 8},
      {FREE_LOCAL, 3, 4}, {RANGE_FREE, 9, 4}, {RANGE_CREATE, 17, 4},
      {RANGE_MAP, 31, 4}, {RANGE_MAP_READ_ONLY, 31, 4}, {PIN_MAP_PART, 47, 4},
      {UNMAP_POOL, 33, 4}, {DYNAMIC_RANGE, 33, 4}, {IPC_LOCAL, 11, 12},
      {UVM_RANGE_OP, 58, 4},
  };
  unsigned diagnostics = 0;
  for (size_t i = 0; i < sizeof monitoring / sizeof *monitoring; i++) {
    const struct monitor_query *q = monitoring + i;
    if (monitor_slot(q) == DIAG_SLOT) {
      if (q->cmd != 0x208f1105 || q->size != 8)
        return 1;
      diagnostics++;
    }
  }
  if (diagnostics != 1)
    return 1;
  struct memory_box box;
  unsigned count = 0;
  for (unsigned tag = 0; tag < 256; ++tag)
    count += memory_size(tag) != 0;
  if (count != sizeof memory / sizeof memory[0])
    return 1;
  for (unsigned i = 0; i < count; ++i) {
    unsigned char op = memory[i].tag;
    if (claim(op, "memory operation") ||
        memory_size(op) != memory[i].request ||
        memory_reply_size(op) != memory[i].reply ||
        memory[i].request > sizeof box.request ||
        memory[i].reply > sizeof box.reply)
      return 1;
  }
  for (int i = ROOT_SLOT + 1; i < CLASS_COUNT; ++i)
    if (claim(rm_classes[i].alloc, "allocate") ||
        claim(rm_classes[i].release, "release"))
      return 1;
  CHECK_TABLE(info_queries);
  CHECK_TABLE(device_queries);
  CHECK_TABLE(queries);
  return 0;
}
