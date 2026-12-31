/* Private protocol over virtio-vsock. Byte fields avoid native struct padding.
 * Bump the version for any incompatible tag, payload or memory layout. */
#define SMOLNV_PORT 7001
#define SMOLNV_ABI 31
#define GPU_CONTEXTS 24
#define SELF_DEVICE 0x8cU
#define SMOLNV_HELLO 0xff
#define SMOLNV_WINDOWS 1
#define SMOLNV_EVENTS 2
#define SMOLNV_REQUIRED (SMOLNV_WINDOWS | SMOLNV_EVENTS)
static const unsigned char smolnv_hello[] = {
    SMOLNV_HELLO, 'S', 'N', 'V', SMOLNV_ABI, SMOLNV_REQUIRED, 0, 0
};

#define DOORBELL_GPA (SYSTEM_GPA + 0x6000000ULL)
#define COUNTER_GPA (DOORBELL_GPA + 0x40000ULL)
// Upper word: channel token. Lower word: armed bit and pending count.
#define COUNTER_ARMED (1U << 31)
#define COUNTER_LIMIT 32U
// A pair uses bit 30 instead of bit 31. The upper word is a unique
// generation, and the payload is a leading one followed by channel bits.
#define PAIR_ARMED (1U << 30)
#define PAIR_BITS (PAIR_ARMED - 1)
static inline unsigned long long append_channel(unsigned long long word,
                                               unsigned long long pair,
                                               unsigned int token) {
  unsigned int bits = word & PAIR_BITS;
  if ((word & (COUNTER_ARMED | PAIR_ARMED)) != PAIR_ARMED ||
      !bits || bits >= (PAIR_ARMED >> 1))
    return 0;
  unsigned int second = token != (unsigned int)pair;
  if (second && token != (unsigned int)(pair >> 32))
    return 0;
  return (word & ~(unsigned long long)PAIR_BITS) | (bits << 1) | second;
}
static inline unsigned long long armed_channel(unsigned int token) {
  return ((unsigned long long)token << 32) | COUNTER_ARMED;
}
#define CHANNEL_NOTIFY_OFFSET 0x90
#define SYSTEM_GPA (64ULL << 30)
#define SYSTEM_CHECK 12
#define GET_CHANNEL_ID 0x80170dU
#define CHANNEL_ID_TAG 15
#define ENGINE_ID_CMD 0x906f0101U
#define COMPUTE_ID_TAG 0xe4U
#define COPY_ID_TAG 0xe5U
#define WORK_TOKEN_CMD 0xc36f0108U
#define WORK_TOKEN_TAG 0xe6U
#define CTX_BYTES_CMD 0x20801218U
#define CTX_BYTES_TAG 0xe7U
#define CHECKPOINT_SCHEDULE_CMD 0xa06f0103U
#define SCHEDULE_CMD 0xa06c0101U
#define EXCEPTION_MASK_CMD 0x83de0309U
#define EXCEPTION_MASK_TAG 0xfeU
#define CUDA_BOOST_CMD 0x2080200aU
#define CUDA_BOOST_TAG 0xafU
#define CUDA_BOOST_ON 0x12U
#define CUDA_BOOST_OFF 0x10U
#define CUDA_LIMIT_CMD 0x801909U
#define CUDA_LIMIT_TAG 0x1eU
#define MODE_CMD 0x20801210U
#define SLICE_CMD 0xa06c0103U
#define GROUP_CONFIG_TAG 0xfdU
#define PREEMPT_TAG 0xfcU
#define PREEMPT_CMD 0xa06c0105U
#define SCHEDULE_ON 0xeaU
#define SCHEDULE_OFF 0xebU
#define UVM_BIND_CHANNEL 0xe8U
#define UVM_DROP_CHANNEL 0xe9U
struct bind_request {
  unsigned char uuid[16];
  unsigned long long base, length;
  unsigned int client, ordinal;
};
struct channel_binding {
  unsigned char uuid[16];
  int fd;
  unsigned int client, channel, pad;
  unsigned long long base, length;
  unsigned int status, reserved;
};
struct channel_list {
  unsigned int count, pad;
  unsigned long long handles, ids;
};
// NVIDIA 620 NV_CHANNEL_ALLOC_PARAMS, eight subdevices.
struct channel_params {
  unsigned int error, buffer;
  unsigned long long fifo;
  unsigned int entries, flags, context, va;
  union {
    struct {
      unsigned int handle_va, userd[8], pad;
      unsigned long long offsets[8];
      unsigned int engine, cid, subdevice, ecc, reserved[56];
    };
    struct {
      unsigned int userd[8];
      unsigned long long offsets[8];
      unsigned int engine, cid, subdevice, ecc, reserved[56];
    } hopper;
  };
};
#define LOCAL_TYPE 10
#define LOCAL_CPU_FLAGS 0xc0000U
#define TIMER_SAMPLE_TAG 0x7dU
#define TIMER_SAMPLE_CMD 0x20800406U
#define TIMER_SAMPLE_BYTES 264
static inline int valid_timer_request(unsigned char clock,
                                      unsigned char count) {
  return (clock == 1 || clock == 2 || clock == 3 || clock == 0x14) && count &&
         count <= 16;
}
#define OPEN_COMPLETE_TAG 0x7eU
#define ASYNC_ATTACH_TAG 0x7cU
#define WAIT_ATTACH_TAG 0x5eU
#define END_SESSION 0U
#define WATCH_EVENT 0xffU
#define ACK_EVENT 0x1fU
#define DEFAULT_DEVICE_BYTES (6ULL << 30)
#define MAX_DEVICE_GIB 256
#define MAX_DEVICE_BYTES (MAX_DEVICE_GIB * (1ULL << 30))
// The allocation size spans two 32-bit words even on x86-64.
static inline unsigned long long allocation_bytes(const unsigned int *words) {
  return words[0] | ((unsigned long long)words[1] << 32);
}
// CUDA pools reserve GPU addresses before allocating any physical memory.
#define GPU_WORKERS 24
#define WORKER_LOW_STRIDE (40ULL << 30)
#if (8ULL << 30) + GPU_WORKERS * WORKER_LOW_STRIDE > (1ULL << 40)
#error "Worker pools must fit below the high steering range"
#endif
#define MAX_RESERVATION_BYTES (256ULL << 30)
// Leave room for concurrent driver pools without raising any one address
// space's limit. These PROT_NONE reservations do not grant physical VRAM.
#define MAX_RESERVED_BYTES (GPU_WORKERS * WORKER_LOW_STRIDE)
// NVIDIA RM NV_ERR_NO_MEMORY, translated to CUDA_ERROR_OUT_OF_MEMORY.
#define RM_NO_MEMORY 0x51U
#define RANGE_CREATE 3
#define RANGE_FREE 4
#define RANGE_MAP 5
#define RANGE_MAP_READ_ONLY '='
#define UVM_MAPPING_READ_ONLY 3U
#define PIN_MAP_PART '>'
#define DYNAMIC_RANGE 0xf9U
struct dynamic_range {
  unsigned long long base, length;
  unsigned char uuid[16];
  unsigned int status, pad;
};
#define SEMAPHORE_ALLOC 0xf6U
#define UVM_RANGE_OP 0xf7U
#define SELF_P2P_TAG 0x22U
#define P2P_CAPS_V2 0x12bU
#define P2P_CAPS_MATRIX 0x13aU
// NVIDIA 620 root controls. Both carry inline arrays without pointers.
struct p2p_caps {
  unsigned int ids[32], count, caps, read, write;
  unsigned char status[9], pad[3];
  unsigned int peers[1024], egm[1024];
};
struct p2p_matrix {
  unsigned int count_a, count_b, a[8], b[8], results[5][8][8];
};
_Static_assert(sizeof(struct p2p_caps) == 8348, "P2P V2 ABI");
_Static_assert(sizeof(struct p2p_matrix) == 1352, "P2P matrix ABI");
struct managed_migration {
  unsigned long long base, length;
  unsigned char uuid[16];
  unsigned int flags, pad;
  unsigned long long semaphore;
  unsigned int payload;
  int numa;
  unsigned long long user_start, user_length;
  unsigned int status, reserved;
};
_Static_assert(sizeof(struct managed_migration) == 80, "UVM_MIGRATE ABI");
struct gpu_attributes {
  unsigned char uuid[16];
  unsigned int mapping, caching, format, bits, compression;
};
struct semaphore_pool {
  unsigned long long base, length;
  struct gpu_attributes attributes[256];
  unsigned long long count;
  unsigned int status, pad;
};
struct gpu_mapping_target {
  unsigned long long count;
  int fd;
  unsigned int client, memory, status;
};
struct gpu_mapping {
  unsigned long long base, length, offset;
  struct gpu_attributes attributes[256];
  struct gpu_mapping_target target;
};
// Bounded pool for NV01_MEMORY_LOCAL_USER. The guest selects a slot,
// while the host constructs the driver parameters from this profile.
#define ALLOC_LOCAL 1
#define ALLOC_HUGE 0x7bU
#define HUGE_ATTR 0x19800000U
#define IPC_LOCAL 0xbfU
#define ALLOC_POOL 11
#define UNMAP_POOL 0x17U
#define POOL_ATTR 0x38000000U
#define FREE_LOCAL 2
#define LOCAL_BYTES 0x200000
// Keep the live handle count independent of the byte budget. A 2 MiB
// segmented heap can cover 16 GiB. Larger blocks can use the full budget.
#define PIN_FIRST 8192
#define CLOSE_GPU 0x80
#define GPU_FDS (4 + 8 * GPU_CONTEXTS)
_Static_assert(GPU_FDS <= 255, "one-based device selector");
// Small mapped tensors consume one descriptor each, independent of bytes.
#define PIN_COUNT 4096
struct pin_header {
  unsigned short index;
  unsigned char gpu, options;
  unsigned int count;
};
_Static_assert(sizeof(struct pin_header) == 8, "pin request layout");
#define PIN_PAGE_BYTES 4096ULL
#define MAX_PIN_BYTES (8ULL << 30)
#define MAX_PIN_PAGES (MAX_PIN_BYTES / PIN_PAGE_BYTES)
static inline unsigned long long pin_budget(unsigned long long ram) {
  // Keep the original small-VM limits. For model offload, allow a quarter
  // of each additional GiB beyond 8 GiB to be pinned. Above 20 GiB,
  // allow headroom for driver buffers alongside a 4 GiB tensor while
  // keeping the VM-wide limit at one fifth of RAM or less.
  const unsigned long long gib = 1ULL << 30;
  if (ram < 8 * gib)
    return ram < 4 * gib ? ram / 8 : gib / 2;
  unsigned long long limit = gib + (ram - 8 * gib) / 4;
  if (limit > ram / 5)
    limit = ram / 5;
  return limit < MAX_PIN_BYTES ? limit : MAX_PIN_BYTES;
}
static inline unsigned pin_page_limit(unsigned long long budget) {
  // Keep the per-buffer guard on small VMs. Larger VMs can offload a
  // single tensor up to the remaining budget, including page rounding.
  return budget < (1ULL << 30) ? (256U << 20) / PIN_PAGE_BYTES
                               : budget / PIN_PAGE_BYTES;
}
#define PIN_REQUEST 0xf8U
// A memory lane carries the first PFN of a short contiguous run. The
// socket always carries the entire list, including on lane contention.
#define PIN_RUN_PAGES 256U
#define PIN_RUN_BYTES (1 + sizeof(struct pin_header) + 4)
static inline int valid_pin_run(unsigned int first, unsigned int count) {
  return count && count <= PIN_RUN_PAGES && first <= ~0U - (count - 1);
}
static inline int contiguous_pin(const unsigned char *request, unsigned long size) {
  struct pin_header header;
  unsigned int first, page;
  if (size < PIN_RUN_BYTES || request[0] != PIN_REQUEST)
    return 0;
  __builtin_memcpy(&header, request + 1, sizeof header);
  const unsigned char *list = request + 1 + sizeof header;
  __builtin_memcpy(&first, list, 4);
  if (!valid_pin_run(first, header.count) ||
      size != 1 + sizeof header + 4 * header.count)
    return 0;
  for (unsigned int i = 1; i < header.count; ++i) {
    __builtin_memcpy(&page, list + 4 * i, 4);
    if (page != first + i)
      return 0;
  }
  return 1;
}
#define PIN_FLAGS 0x40001010U
#define PIN_GPU_CACHEABLE 0x40000U
#define PIN_USER_READ_ONLY 0x200000U
#define PIN_OPT_CACHEABLE 1U
#define PIN_OPT_READ_ONLY 2U
static inline int valid_pin_options(unsigned options) {
  return !(options & ~(PIN_OPT_CACHEABLE | PIN_OPT_READ_ONLY));
}
#define SYSTEM_SLOT (PIN_FIRST + PIN_COUNT)
struct os_descriptor {
  unsigned int client, parent, handle, cls, flags, pad;
  unsigned long long address, limit;
  unsigned int status, reserved;
  int fd;
  unsigned int tail;
};
struct pin_request {
  unsigned int client, parent, handle, options, count;
  unsigned int pages[MAX_PIN_PAGES];
};
static inline int pinned_slot(unsigned int slot) {
  return slot >= PIN_FIRST && slot < SYSTEM_SLOT;
}
// The CUDA driver may reserve the first and last pages separately for
// cudaHostRegister. Each reservation still maps whole descriptor pages.
struct pin_span {
  unsigned long long offset, length;
};
// Device close uses a separate selector byte after CLOSE_GPU.
#define MEMORY_PAIR 0x8eU
#define SHARE_FD 0x8dU
enum { SHARE_ATTACH, SHARE_PUBLISH, SHARE_RECEIVE, SHARE_SURFACE, SHARE_COMPARE };
#define OBJECTS_ARE_DUPLICATES 0xd07U
#define SHARE_SURFACE_INFO 0x410110U
#define SHARE_EXPORT 0x3d0bU
#define SHARE_IMPORT 0x3d0cU
#define SHARE_INFO 0x3d08U
#define SHARE_EXPORT_MAX 512U
#define SHARE_IMPORT_MAX 128U
/* Only synthetic IDs and local slot indices cross the VM boundary. */
struct share_request {
  unsigned char tag, op;
  union { unsigned short slot, count; }; // Surface slot or trailing slot count.
  unsigned int id;
  unsigned short capacity, index;
};
struct share_reply {
  unsigned int status, value;
  unsigned long long bytes;
};
/* NVIDIA 620 UNIX controls. Metadata stays in the guest. */
struct share_export {
  int fd;
  unsigned int device;
  unsigned short capacity;
  unsigned char metadata[64], pad[2];
  unsigned int objects[SHARE_EXPORT_MAX];
  unsigned short count, index;
};
struct share_info {
  int fd;
  unsigned int device, instance;
  unsigned short capacity;
  unsigned char metadata[64], pad[2];
};
struct share_import {
  int fd;
  unsigned int parent, objects[SHARE_IMPORT_MAX];
  unsigned char types[SHARE_IMPORT_MAX];
  unsigned short count, index;
};
#define MEMORY_KICK 0x8fU
#define MEMORY_NOTIFY_OFFSET 0x98
#define MEMORY_MASK_OFFSET 64
#define MEMORY_ENABLED_OFFSET 68
#define MEMORY_STRIDE 128
#define MEMORY_LANES (4096 / MEMORY_STRIDE - 1)
// The first line holds the submission counter. A control stream and its
// UVM binding always select the same slot, even across hash collisions.
static inline unsigned memory_lane(unsigned id) { return id % MEMORY_LANES; }
static inline unsigned memory_offset(unsigned lane) {
  return (1 + lane) * MEMORY_STRIDE;
}
enum memory_state { MEMORY_IDLE, MEMORY_POSTED, MEMORY_READY, MEMORY_FAILED, MEMORY_PEER };
struct memory_box {
  unsigned int state, reply[7];
  unsigned char request[58];
};
static inline unsigned memory_size(unsigned char op) {
  switch (op) {
  case IPC_LOCAL:
  case ALLOC_LOCAL:
  case ALLOC_HUGE:
  case ALLOC_POOL: return 11;
  case LOCAL_TYPE:
  case FREE_LOCAL: return 3;
  case RANGE_FREE: return 9;
  case RANGE_CREATE: return 17;
  // Only the fixed-size migration request uses a lane. Shorter UVM
  // range operations continue over their session socket.
  case UVM_RANGE_OP: return 58;
  case RANGE_MAP:
  case RANGE_MAP_READ_ONLY: return 31;
  case PIN_MAP_PART: return 31 + sizeof(struct pin_span);
  case UNMAP_POOL:
  case DYNAMIC_RANGE: return 33;
  default: return 0;
  }
}
static inline unsigned memory_reply_size(unsigned char op) {
  if (op == IPC_LOCAL)
    return 12;
  if (op == ALLOC_LOCAL || op == ALLOC_HUGE || op == ALLOC_POOL)
    return 28;
  return op == LOCAL_TYPE ? 8 : 4;
}
static inline int valid_pin_span(unsigned int slot, unsigned long long bytes,
                                 const struct pin_span *span) {
  return pinned_slot(slot) && span->length && span->offset <= bytes &&
         span->length <= bytes - span->offset &&
         !((span->offset | span->length) % PIN_PAGE_BYTES);
}
#define NOTIFY_SLOT (SYSTEM_SLOT + 1)
#define AUX_SLOT (NOTIFY_SLOT + 20)
#define CACHED_SLOT (AUX_SLOT + 4)
// Each CUDA context gets its own channel groups, FIFO and system buffers.
// All contexts in a process share the RM client, VA space and device budget.
// R620 checkpointing uses a dedicated device-parented copy channel.
// Keep its scratch buffers disjoint from ordinary CUDA and IPC allocations.
#define CP_NOTIFY (AUX_SLOT + 8)
#define CP_USERD (CP_NOTIFY + 1)
#define CP_FIFO (CP_NOTIFY + 2)
#define CP_COMMAND (CP_NOTIFY + 3)
#define CP_SIGNAL (CP_NOTIFY + 4)
#define CP_STAGING (CP_NOTIFY + 5)
#define CP_METADATA (CP_NOTIFY + 7)
#define CP_END (CP_NOTIFY + 9)
#define CONTEXT_BUFFERS (CP_END - SYSTEM_SLOT)
static inline int checkpoint_vram(unsigned slot) {
  return slot == CP_USERD || slot == CP_FIFO;
}
static inline int charged_slot(unsigned slot) {
  return slot < PIN_FIRST || checkpoint_vram(slot);
}
static inline unsigned checkpoint_bytes(unsigned slot) {
  if (slot == CP_NOTIFY || slot == CP_SIGNAL) return 4096;
  if (slot == CP_COMMAND) return 0x9000;
  if (slot >= CP_METADATA) return 65536;
  return LOCAL_BYTES;
}
#define LOCAL_SLOTS (SYSTEM_SLOT + GPU_CONTEXTS * CONTEXT_BUFFERS)
static inline unsigned system_kind(unsigned slot) {
  return slot < SYSTEM_SLOT ? slot : SYSTEM_SLOT + (slot - SYSTEM_SLOT) % CONTEXT_BUFFERS;
}
#if LOCAL_SLOTS > 65535
#error "The guest uses two bytes for a buffer slot and the end sentinel"
#endif
static inline int notifier_slot(unsigned int slot) {
  slot = system_kind(slot);
  return (slot >= NOTIFY_SLOT && slot < AUX_SLOT) || slot == CP_NOTIFY;
}
#define EXCEPTION_MEMORY (AUX_SLOT + 3)
#define EXCEPTION_BYTES 0x5eb010U
#define EXCEPTION_PAGES ((EXCEPTION_BYTES + 4095U) & ~4095U)
#define SYSTEM_BYTES 0x2900000U
#define R570_SYSTEM_BYTES 0x3800000U
#define R570_EXCEPTION_BYTES 0x5ea410U
static inline void system_params(unsigned int *p, unsigned int owner,
                                 unsigned int slot, int r570) {
  slot = system_kind(slot);
  p[0] = owner;
  p[2] = 0xc001;
  p[1] = notifier_slot(slot) ? 13 : 0;
  p[7] = slot == AUX_SLOT ? 4 : 0;
  p[6] = (slot == SYSTEM_SLOT || slot >= CACHED_SLOT) ? 0x5a000000 : 0x3a000000;
  p[16] = slot == EXCEPTION_MEMORY ? (r570 ? R570_EXCEPTION_BYTES : EXCEPTION_BYTES)
          : slot == SYSTEM_SLOT    ? (r570 ? R570_SYSTEM_BYTES : SYSTEM_BYTES)
          : notifier_slot(slot)    ? 4096
                                   : LOCAL_BYTES;
}
static inline void local_params(unsigned int *p, unsigned int owner) {
  p[0] = owner;
  p[2] = 0x1c101;
  p[6] = 0x18000000;
  p[16] = LOCAL_BYTES;
  p[18] = LOCAL_BYTES;
}
// The R620 checkpoint copy engine takes its scratch ranges from the first
// free addresses of the process, usually from 0x200000 up. A program linked
// at a fixed address, such as 0x400000, moves them. Accept any low address
// for these buffers only, with their exact size and alignment.
static inline int checkpoint_mapped(unsigned slot) {
  return slot >= CP_USERD && slot < CP_END;
}
static inline int checkpoint_address(unsigned slot, unsigned long long base) {
  unsigned bytes = checkpoint_bytes(slot);
  unsigned align = bytes == LOCAL_BYTES ? LOCAL_BYTES : 4096;
  return checkpoint_mapped(slot) && base && !(base & (align - 1)) &&
         base <= (1ULL << 32) - bytes;
}
static inline int checkpoint_range(unsigned long long base, unsigned long long bytes) {
  for (unsigned slot = CP_USERD; slot < CP_END; slot++)
    if (bytes == checkpoint_bytes(slot) && checkpoint_address(slot, base))
      return 1;
  return 0;
}
static inline void checkpoint_params(unsigned *p, unsigned device, unsigned slot) {
  if (checkpoint_vram(slot)) {
    local_params(p, device);
  } else {
    p[0] = device;
    p[1] = slot == CP_NOTIFY ? 13 : 0;
    p[2] = 0xc001;
    p[6] = slot == CP_COMMAND ? 0x5a000000 :
           slot >= CP_METADATA ? 0x1a000000 : 0x3a000000;
    p[16] = checkpoint_bytes(slot);
  }
  p[7] = slot == CP_SIGNAL ? 4 : 8;
}
#define REGISTER_VA_TAG 0x30U
#define UNREGISTER_VA_TAG 0x3aU
#define ACQUIRE_COMPUTE 0x20800145U
#define RELEASE_COMPUTE 0x20800146U
#define ACQUIRE_TAG 0x2eU
#define RELEASE_TAG 0x2fU
#define REGISTER_GPU_TAG 0x28U
#define UNREGISTER_GPU_TAG 0x29U
// Stock 620 discovery only. nvproxy's rmControlSimple treats legacy GSS
// arguments as flat buffers. Never select a command by the GSS bit alone.
#define DISCOVERY_GSS 0x20808159U
#define DISCOVERY_GSS_BYTES 332
#define DISCOVERY_GSS_TAG 0x27U
#define SHARED_TYPE_TAG 0x12U
#define SHARED_FLAGS 0x80001U
// The guest selects windows by 16-bit index. The VMM only needs the role.
#define UPDATE_USER_WINDOW 0xbeU
#define CONTEXT_WINDOWS (1 + CONTEXT_BUFFERS)
#define WINDOW_COUNT (LOCAL_INDEX + GPU_CONTEXTS * CONTEXT_WINDOWS)
#define SYSTEM_INDEX 4
#define LOCAL_INDEX 3
#define SEMAPHORE_INDEX (LOCAL_INDEX + CONTEXT_WINDOWS)
#define SEMAPHORE_WINDOW WINDOW_COUNT
#define MAP_MANAGED 0x7fU
#define DROP_MANAGED 0x18U
#define DROP_MANAGED_HIGH 0x3cU
#define R570_SYSTEM (SEMAPHORE_INDEX + 1)
#define R570_EXCEPTION (SEMAPHORE_INDEX + 2)
#define MANAGED_FIRST (SEMAPHORE_INDEX + 3)
#define MANAGED_SLOTS 512
#define MANAGED_WINDOW (1ULL << 30)
#define MANAGED_BASE_LIMIT (512ULL << 20)
#define BRIDGE_GPA_START (65ULL << 30)
#define BRIDGE_GPA_END (128ULL << 30)
struct mapping_reply {
  unsigned long long gpa;
  unsigned int index, mapping_error;
};
struct window_result {
  unsigned long long gpa;
  unsigned int status, reserved;
};
static inline int valid_window(unsigned long long gpa, unsigned long long len) {
  return len && !(len % 4096) && !(gpa % 4096) &&
         gpa >= BRIDGE_GPA_START && gpa < BRIDGE_GPA_END &&
         len <= BRIDGE_GPA_END - gpa;
}
// Transport leases are independent of per-context and managed object IDs.
// Address placement tracks processes, including a CUDA IPC producer.
// The mapping pool is shared. Keep its existing capacity and KVM layout
// even when more workers use a subset of the possible windows. The
// original per-set budget is 27 leases, independent of GPU model.
#define FULL_WINDOW_SETS 8
#define BRIDGE_SLOTS (FULL_WINDOW_SETS * 27 + MANAGED_SLOTS)
#define PIN_BRIDGE (LOCAL_INDEX + BRIDGE_SLOTS)
// Pin leases follow mapping leases and never consume KVM slots.
#define BRIDGE_PINS PIN_COUNT
_Static_assert(PIN_BRIDGE < 4096 && BRIDGE_PINS <= 65535, "lease layout fields");
#define LEASE_LAYOUT (0xc0000000U | (PIN_BRIDGE << 16) | BRIDGE_PINS)
static inline int valid_managed(unsigned long long base, unsigned long long len) {
  return len && len <= MANAGED_WINDOW && !(len % 4096) && !(base % 4096) &&
         base >= (1ULL << 32) && base <= (1ULL << 47) - len;
}
#define AUX_INDEX (SYSTEM_INDEX + AUX_SLOT - SYSTEM_SLOT)
#define SHARED_INDEX 2
#define SHARED_BYTES 3184U
#define R570_SHARED_BYTES 464U
static inline unsigned window_kind(unsigned index) {
  return index < LOCAL_INDEX ? index : LOCAL_INDEX + (index - LOCAL_INDEX) % CONTEXT_WINDOWS;
}
static inline unsigned local_index(unsigned ctx) {
  return LOCAL_INDEX + ctx * CONTEXT_WINDOWS;
}
static inline unsigned memory_window(unsigned slot) {
  if (slot < SYSTEM_SLOT)
    return LOCAL_INDEX;
  return SYSTEM_INDEX + slot - SYSTEM_SLOT + (slot - SYSTEM_SLOT) / CONTEXT_BUFFERS;
}
static inline unsigned window_buffer(unsigned index) {
  return SYSTEM_SLOT + index - SYSTEM_INDEX - (index - LOCAL_INDEX) / CONTEXT_WINDOWS;
}
static inline int control_window(unsigned index) {
  return index == SHARED_INDEX || (window_kind(index) >= SYSTEM_INDEX &&
                                   !checkpoint_vram(window_buffer(index)));
}
#define USER_WINDOW_BYTES 65536U
#define MMAP_USER_WINDOW 0xb7U
#define UNMAP_USER_WINDOW 0xbaU
#define MAP_USER_SUBDEVICE 0xb8U
#define CLOSE_USER_WINDOW 0xb9U
// NVOS33 write-only, reserve on unmap.
#define USER_TYPE_FLAGS 0x80002U
static inline unsigned int window_size(int i) {
  i = window_kind(i);
  if (i >= AUX_INDEX + 8)
    return checkpoint_bytes(window_buffer(i));
  if (i == AUX_INDEX + 3)
    return EXCEPTION_PAGES;
  if (i >= AUX_INDEX)
    return LOCAL_BYTES;
  if (i > SYSTEM_INDEX)
    return 4096;
  if (i == SYSTEM_INDEX)
    return SYSTEM_BYTES;
  if (i == LOCAL_INDEX)
    return LOCAL_BYTES;
  return i == SHARED_INDEX ? SHARED_BYTES : USER_WINDOW_BYTES;
}
static inline unsigned int device_window_size(int index, int r570) {
  if (r570 && window_kind(index) == SYSTEM_INDEX) return R570_SYSTEM_BYTES;
  if (r570 && window_kind(index) == AUX_INDEX + 3)
    return (R570_EXCEPTION_BYTES + 4095U) & ~4095U;
  return window_size(index);
}
static inline unsigned int map_request_bytes(int index, int r570) {
  if (r570 && index == SHARED_INDEX) return R570_SHARED_BYTES;
  if (r570 && window_kind(index) == AUX_INDEX + 3) return R570_EXCEPTION_BYTES;
  return device_window_size(index, r570);
}
static inline unsigned int window_flags(int i) {
  i = window_kind(i);
  if (i == AUX_INDEX || i == AUX_INDEX + 12)
    return 0xc8000U;
  if (i >= LOCAL_INDEX)
    return LOCAL_CPU_FLAGS;
  return i == SHARED_INDEX ? SHARED_FLAGS : USER_TYPE_FLAGS;
}
// Shared RM objects precede the repeated per-context groups and channels.
enum rm_slot {
  ROOT_SLOT,
  DEVICE_SLOT,
  SUBDEVICE_SLOT,
  BINARY_SLOT,
  USER_SLOT,
  BAR1_SLOT,
  SHARED_SLOT,
  VA_SLOT,
  LOCAL_VA_SLOT,
  RESERVE_SLOT,
  DIAG_SLOT,
  GROUP_SLOT,
  COPY_GROUP_A,
  COPY_GROUP_B,
  COPY_GROUP_C,
  CONTEXT_SLOT,
  EVENT_SLOT,
  EVENT_A,
  EVENT_B,
  EVENT_C,
  EVENT_COMPUTE_0,
  EVENT_COMPUTE_1,
  EVENT_COMPUTE_2,
  EVENT_COMPUTE_3,
  EXCEPTION_SLOT,
  CHANNEL_SLOT,
  COMPUTE_SLOT,
  COPY_SLOT,
  CLASS_COUNT,
  CHECKPOINT_CHANNEL = 20,
  CONTEXT_CHANNELS = 21,
  CHANNEL_COUNT = GPU_CONTEXTS * CONTEXT_CHANNELS,
  CHANNEL_STRIDE = CLASS_COUNT - CHANNEL_SLOT,
  CONTEXT_STRIDE = CHANNEL_SLOT - GROUP_SLOT + CONTEXT_CHANNELS * CHANNEL_STRIDE,
  SLOT_COUNT = GROUP_SLOT + GPU_CONTEXTS * CONTEXT_STRIDE
};
static const struct {
  unsigned int cls, parent, size;
  unsigned char alloc, release;
} rm_classes[CLASS_COUNT] = {
    [COPY_GROUP_A] = {0xa06c, DEVICE_SLOT, 32, 0xee, 0xef},
    [COPY_GROUP_B] = {0xa06c, DEVICE_SLOT, 32, 0xf0, 0xf1},
    [COPY_GROUP_C] = {0xa06c, DEVICE_SLOT, 32, 0x2a, 0x5c},
    [EVENT_A] = {0x79, SUBDEVICE_SLOT, 24, 0xf2, 0xf3},
    [EXCEPTION_SLOT] = {0x83de, DEVICE_SLOT, 12, 0xfa, 0xfb},
    [EVENT_COMPUTE_0] = {0x79, COMPUTE_SLOT, 24, 152, 153},
    [EVENT_COMPUTE_1] = {0x79, COMPUTE_SLOT, 24, 154, 155},
    [EVENT_COMPUTE_2] = {0x79, COMPUTE_SLOT, 24, 156, 157},
    [EVENT_COMPUTE_3] = {0x79, COMPUTE_SLOT, 24, 158, 159},
    [EVENT_B] = {0x79, SUBDEVICE_SLOT, 24, 0xf4, 0xf5},
    [EVENT_C] = {0x79, SUBDEVICE_SLOT, 24, 0x5f, 0x60},
    [EVENT_SLOT] = {0x79, SUBDEVICE_SLOT, 24, 0xec, 0xed},
    [COMPUTE_SLOT] = {0xcec0, CHANNEL_SLOT, 16, 0xe0, 0xe1},
    [COPY_SLOT] = {0xcab5, CHANNEL_SLOT, 8, 0xe2, 0xe3},
    [CHANNEL_SLOT] = {0xc96f, GROUP_SLOT, sizeof(struct channel_params), 13,
                      14},
    [CONTEXT_SLOT] = {0x9067, GROUP_SLOT, 16, 8, 9},
    [GROUP_SLOT] = {0xa06c, DEVICE_SLOT, 32, 6, 7},
    [RESERVE_SLOT] = {0x50a0, DEVICE_SLOT, 128, 0x2c, 0x2d},
    [LOCAL_VA_SLOT] = {0x90f1, DEVICE_SLOT, 56, 0x15, 0x16},
    [VA_SLOT] = {0x90f1, DEVICE_SLOT, 56, 0x13, 0x14},
    [DEVICE_SLOT] = {0x80, ROOT_SLOT, 56, 'a', 'd'},
    [SUBDEVICE_SLOT] = {0x2080, DEVICE_SLOT, 4, 'b', 'e'},
    [BINARY_SLOT] = {0x2081, SUBDEVICE_SLOT, 4, 'l', 'm'},
    [DIAG_SLOT] = {0x208f, SUBDEVICE_SLOT, 0, 0x5b, 0x5d},
    [SHARED_SLOT] = {0xde, SUBDEVICE_SLOT, 8, 0x10, 0x11},
    [BAR1_SLOT] = {0xc661, SUBDEVICE_SLOT, 2, 0xbb, 0xbc},
    [USER_SLOT] = {0xc661, SUBDEVICE_SLOT, 0, 0xb4, 0xb5},
};
// R570 Hopper and R620 Blackwell allocation layouts.
static inline unsigned int class_bytes(unsigned idx, int r570) {
  if (r570 && idx == CONTEXT_SLOT) return 12;
  if (r570 && idx == CHANNEL_SLOT) return 368;
  if (r570 && idx >= GROUP_SLOT && idx <= COPY_GROUP_C) return 20;
  if (r570 && (idx == VA_SLOT || idx == LOCAL_VA_SLOT))
    return 48; // R570 VA parameters end at vaBase.
  return rm_classes[idx].size;
}
static inline unsigned int gpu_class(unsigned idx, int r570) {
  if (r570) {
    if (idx == CHANNEL_SLOT) return 0xc86f;
    if (idx == COMPUTE_SLOT) return 0xcbc0;
    if (idx == COPY_SLOT) return 0xc8b5;
  }
  return rm_classes[idx].cls;
}
#define VA_FLAGS 0x48U
#define LOCAL_VA_BASE 0x5000000U
#define VA_BASE 4096U
// CUDA reserves the rest of the low 4 GiB virtual address range.
// NVOS32 VIRTUAL | MAP_NOT_REQUIRED | MEMORY_HANDLE_PROVIDED | LAZY |
// FIXED_ADDRESS_ALLOCATE | FORCE_MEM_GROWS_DOWN | IGNORE_BANK_PLACEMENT.
#define RESERVE_FLAGS 0x8c415U
#define RESERVE_SIZE (0U - LOCAL_VA_BASE)
static inline void reserve_params(unsigned int *params, unsigned int owner,
                                  unsigned int va) {
  params[0] = owner;
  params[2] = RESERVE_FLAGS;
  params[16] = RESERVE_SIZE;
  params[20] = LOCAL_VA_BASE;
  params[27] = va;
}
_Static_assert(sizeof(struct channel_params) == 376,
               "NV_CHANNEL_ALLOC_PARAMS ABI");
static inline int channel_op(unsigned char tag) {
  return tag == CHANNEL_ID_TAG ||
         (tag >= COMPUTE_ID_TAG && tag <= CTX_BYTES_TAG) ||
         tag == rm_classes[CHANNEL_SLOT].alloc ||
         tag == rm_classes[CHANNEL_SLOT].release ||
         tag == rm_classes[COMPUTE_SLOT].alloc ||
         tag == rm_classes[COMPUTE_SLOT].release ||
         tag == rm_classes[COPY_SLOT].alloc ||
         tag == rm_classes[COPY_SLOT].release;
}
_Static_assert(SLOT_COUNT <= 65535 && WINDOW_COUNT <= 65535, "16-bit selectors");
_Static_assert(CHANNEL_COUNT <= 65535 && GPU_CONTEXTS <= 255, "channel range");
static inline int context_op(unsigned char tag) {
  if (tag == GROUP_CONFIG_TAG || tag == EXCEPTION_MASK_TAG || tag == SYSTEM_CHECK)
    return 1;
  for (int i = GROUP_SLOT; i < CHANNEL_SLOT; i++)
    if (tag == rm_classes[i].alloc || tag == rm_classes[i].release)
      return 1;
  return 0;
}
static inline int context_slot(int ctx, int kind) {
  return ctx * CONTEXT_STRIDE + kind;
}
static inline int slot_context(int slot) {
  return slot < GROUP_SLOT ? 0 : (slot - GROUP_SLOT) / CONTEXT_STRIDE;
}
static inline int slot_kind(int slot) {
  slot -= slot_context(slot) * CONTEXT_STRIDE;
  return slot < CHANNEL_SLOT ? slot : CHANNEL_SLOT + (slot - CHANNEL_SLOT) % CHANNEL_STRIDE;
}
static inline int channel_slot(int ordinal) {
  return context_slot(ordinal / CONTEXT_CHANNELS, CHANNEL_SLOT) +
         ordinal % CONTEXT_CHANNELS * CHANNEL_STRIDE;
}
static inline int slot_channel(int slot) {
  int ctx = slot_context(slot);
  return ctx * CONTEXT_CHANNELS + (slot - context_slot(ctx, CHANNEL_SLOT)) / CHANNEL_STRIDE;
}
static inline unsigned notifier_buffer(unsigned ordinal) {
  if (ordinal % CONTEXT_CHANNELS == CHECKPOINT_CHANNEL)
    return CP_NOTIFY;
  return NOTIFY_SLOT + ordinal / CONTEXT_CHANNELS * CONTEXT_BUFFERS +
         ordinal % CONTEXT_CHANNELS;
}
static inline unsigned int event_index(int slot, int r570) {
  if (slot >= EVENT_COMPUTE_0 && slot <= EVENT_COMPUTE_3) {
    const unsigned int ids[] = {1, 3, 4, 2};
    return 0x30000000U | ids[slot - EVENT_COMPUTE_0];
  }
  if (r570 && slot >= EVENT_A && slot <= EVENT_C)
    return 0x38000019U + slot - EVENT_A;
  return slot == EVENT_SLOT ? 0x3800000cU
         : slot == EVENT_A  ? 0x3800001bU
                            : 0x3800001cU;
}
static inline int group_for(unsigned ordinal) {
  unsigned n = ordinal % CONTEXT_CHANNELS;
  if (n == CHECKPOINT_CHANNEL) return DEVICE_SLOT;
  return context_slot(ordinal / CONTEXT_CHANNELS,
                      n < 8 ? GROUP_SLOT : n < 12 ? COPY_GROUP_A : n < 16 ? COPY_GROUP_B : COPY_GROUP_C);
}
static inline unsigned int group_engine(int slot, int r570) {
  return slot == GROUP_SLOT ? 1 : (r570 ? 0xb : 0xd) + slot - COPY_GROUP_A;
}
static inline unsigned int copy_engine(unsigned int ordinal, int r570) {
  ordinal %= CONTEXT_CHANNELS;
  if (ordinal == CHECKPOINT_CHANNEL) return 4;
  return ordinal < 8 ? (unsigned)r570 : (r570 ? 2 : 4) + (ordinal - 8) / 4;
}
static inline int slot_parent(int slot) {
  if (slot_kind(slot) == CHANNEL_SLOT)
    return group_for(slot_channel(slot));
  int p = rm_classes[slot_kind(slot)].parent;
  if (p == CHANNEL_SLOT)
    return channel_slot(slot_channel(slot));
  return p < GROUP_SLOT ? p : context_slot(slot_context(slot), p);
}
static inline void checkpoint_channel(struct channel_params *p, unsigned notifier,
                                      unsigned userd, unsigned va, unsigned long long fifo) {
  p->error = notifier;
  p->userd[0] = userd;
  p->entries = 1024;
  p->engine = 0xd;
  p->va = va;
  p->fifo = fifo;
}
static inline void channel_profile(struct channel_params *p,
                                   unsigned int notifier, unsigned int buffer,
                                   unsigned int context,
                                   unsigned long long base,
                                   unsigned int ordinal, int r570) {
  ordinal %= CONTEXT_CHANNELS;
  p->error = notifier;
  p->buffer = buffer;
  p->fifo = base + ordinal * 12288;
  // Stock driver alternates NVOS04_FLAGS_GROUP_CHANNEL_RUNQUEUE.
  p->flags = ordinal < 8 && (ordinal & 1) ? 0x10 : 0;
  p->entries = 1024;
  p->context = ordinal < 8 ? context : 0;
  (r570 ? p->hopper.userd : p->userd)[0] = buffer;
  (r570 ? p->hopper.offsets : p->offsets)[0] = ordinal * 12288 + 8192;
}
static inline void release_slots(unsigned int *handles, unsigned int slot) {
  handles[slot] = 0;
  for (unsigned int i = slot + 1; i < SLOT_COUNT; i++) {
    if (!handles[slot_parent(i)])
      handles[i] = 0;
  }
  for (int ctx = 0; ctx < GPU_CONTEXTS; ctx++)
    if (!handles[context_slot(ctx, COMPUTE_SLOT)])
      for (int i = EVENT_COMPUTE_0; i <= EVENT_COMPUTE_3; i++)
        handles[context_slot(ctx, i)] = 0;
}

#define GR_FS_INFO 0x20803801U
#define FS_TAG 0xb3U
#define FS_MAX 96
#define FS_BYTES (8 + FS_MAX * 20)
// The test GPU has no partitions.
static inline int fs_kind(unsigned int k) {
  return k == 1 || k == 6 || k == 11
             ? 1
             : (k == 2 || k == 3 || k == 4 || k == 10 ? 2 : 0);
}
#define CE_PCE_MASK 0x20802a02U
#define CE_SHIM_INFO 0x20802a0cU
#define CE_PCE_TAG 0xb1U
#define CE_SHIM_TAG 0xb2U

// Route zero only. One tag per possible GPC in the 32-bit mask.
#define GR_GPC_MASK 0x2080122aU
#define GR_TPC_MASK 0x2080122bU
#define GPC_TAG 0xb0U
#define TPC_BASE 0xc0U

#define MAX_QUERY_BYTES 10264
// The extension prefix selects only explicitly listed R570 requests.
#define R570_QUERY 0x20U
/* Profile 2 requires masked error status and a synthetic RUSD shadow. */
#define HOPPER_ECC_PROFILE 2U
#define HOPPER_ERROR_OFFSET 0x94U
#define HOPPER_SHADOW_OFFSET 40U
#define MASTER_CLASS 0x90e6U
#define MASTER_MASK_CMD 0x90e60102U
#define R570_MASTER_MASKS R570(0x4d)
#define R570_ERROR_STATUS R570(0x53)
#define R570(tag) (0x100U | (tag))
#define BIOS_VERSION_TAG '?'
// Pointer-free, output-only RM queries. The tag selects both command and size.
// No untrusted lengths or control numbers reach the host driver.
static const struct {
  unsigned int cmd, size;
  unsigned short tag;
} device_queries[] = {
    {0x20809009, 8, 0x1c},
    {0x800288, 4, 0x1b},      // GPU_QUERY_SW_STATE_PERSISTENCE
    {0x20809001, 8, 0x1a},
    {0x2080a084, 4, 0x19},
    {0x20802209, 4, 0x1d},    // RC_GET_WATCHDOG_INFO
    {0x2080182b, 28, '+'},    // BUS_GET_C2C_INFO
    {0x2080012f, 1464, R570('E')}, // R570 ECC status
    {0x20800131, 4, '&'},     // GPU_QUERY_COMPUTE_MODE_RULES
    {0x20803601, 72, '%'},    // GSP_GET_FEATURES
    {0x2080019f, 688, '@'},   // GPU_GET_SKYLINE_INFO
    {0x2080121b, 10264, '#'}, // GR_GET_GLOBAL_SM_ORDER
    {0x2080121b, 6168, R570('#')}, // R570 SM order
    {0x20800195, 260, R570('p')}, // read-only compute policy
    {0x20800110, 132, R570('3')},  // R570 GPU name
    {0x20802a0a, 136, '!'},   // CE_GET_ALL_CAPS
    {0x20801227, 48, '7'},    // GR_GET_CAPS_V2
    {0x20801230, 32, '8'},    // GR_GET_SM_ISSUE_RATE_MODIFIER
    {0x20801239, 24, '9'},    // GR_GET_GFX_GPC_AND_TPC_INFO
    {0x801402, 3, 'h'},       // NV0080_CTRL_CMD_HOST_GET_CAPS_V2
    {0x801307, 3, 'f'},       // NV0080_CTRL_CMD_FB_GET_CAPS_V2
    {0x801713, 2, 'i'},       // NV0080_CTRL_CMD_FIFO_GET_CAPS_V2
    {0x800289, 8, 'y'},       // NV0080_CTRL_CMD_GPU_GET_VIRTUALIZATION_MODE
    {0x800280, 4, 't'},       // NV0080_CTRL_CMD_GPU_GET_NUM_SUBDEVICES
    {0x800292, 804, 'c'},     // NV0080_CTRL_CMD_GPU_GET_CLASSLIST_V2
    {0x800292, 404, R570('c')},    // R570 class list holds 100 entries
    {0x20801701, 16, 'z'},    // NV2080_CTRL_CMD_MC_GET_ARCH_INFO
    {0x208001a4, 16, 'p'},    // NV2080_CTRL_CMD_GPU_GET_CHIP_DETAILS
    {0x20801803, 200, '4'},   // NV2080_CTRL_CMD_BUS_GET_PCI_BAR_INFO, offsets
                              // redacted
    {0x20801801, 16, '1'},    // NV2080_CTRL_CMD_BUS_GET_PCI_INFO
    {0x20800119, 4, '2'},     // NV2080_CTRL_CMD_GPU_GET_SIMULATION_INFO
    {0x20800110, 68, '3'},    // NV2080_CTRL_CMD_GPU_GET_NAME_STRING (ASCII)
    {0x20800111, 64, 'n'},    // NV2080_CTRL_CMD_GPU_GET_SHORT_NAME_STRING
    {0x20800142, 4, 'j'},     // NV2080_CTRL_CMD_GPU_GET_ID
    {0x20800170, 340, 'k'},   // NV2080_CTRL_CMD_GPU_GET_ENGINES_V2
};
static const struct {
  unsigned int cmd, capacity;
  unsigned short tag;
} info_queries[] = {
    {0x20800802, 2, BIOS_VERSION_TAG}, // version and OEM revision only
    {0x20801201, 63, '6'},  // graphics engine, indirect list with default route
    {0x20801303, 128, 'r'}, // framebuffer
    {0x20801303, 57, R570('r')}, // R570 framebuffer
    {0x20800102, 65, R570('u')}, // R570 GPU
    {0x20800102, 73, 'u'},  // GPU
    {0x20801823, 52, 'v'},  // bus
};
static const struct {
  unsigned int cmd, size;
  unsigned short tag;
} queries[] = {{0x3d0f, 4, 0x24}, {0x1f0, 4, 'S'},   {0x201, 128, 'A'},
               {0x204, 4, 'D'},   {0x214, 384, 'I'}, {0x203, 8, 'H'},
               {0x214, 256, R570('I')}, // R570 probed IDs omit the flags array
               {0x205, 32, 'G'},  {0x21b, 12, 'L'},  {0x27b, 4, '5'},
               {0x279, 12, 'O'}}; // GPU_QUERY_DRAIN_STATE
static inline int query_uses_gpu_id(unsigned short tag) {
  return tag == 'G' || tag == 'L' || tag == 'H' || tag == 'O';
}

// The 620 NVML client falls back to these reads without a mapped telemetry
// page. Only a template number crosses the socket. Never forward arbitrary
// thermal instructions, query masks or uninitialized NVML output fields.
#define MONITOR_TAG 0x3bU
#define CUDA_CLOCK_RATES_CMD 0x2080a026U
#define UTILIZATION_BYTES 1168
#define PSTATE_CMD 0x20802068U
#define UTILIZATION_CMD 0x2080a097U
#define PCI_INFO_V2_CMD 0x2080183cU
#define OEM_BOARD_INFO_CMD 0x2080013fU
#define VERIFY_INFOROM_CMD 0x208f1105U
struct monitor_query {
  unsigned int cmd, size;
  unsigned int input[10];
};
static const struct monitor_query monitoring[] = {
    {PSTATE_CMD, 4, {0}}, // current performance state
    {0x2080a61d, 12, {0xfe01}}, // power limit
    {0x2080a61f, 8, {1}}, // enforced limit
    {0x2080853a, 17392, {0}}, // temperature field descriptors and samples
    {0x2080853b, 76540, {0, 0x7ffff}},
    {0x2080a618, 20512, {0}},
    {0x2080a612, 54352, {0}},
    {0x2080a637, 96024, {0, 0, 0, 0, 0, 1}}, // average power
    {0x2080852e, 1432, {0}}, // fan information and status
    {0x2080852f, 844, {0, 3}},
    // One thermal GET per request. Enumerate targets, read target type
    // and read sensor zero. No caller-selected instruction list.
    {0x20800513, 1432, {1, 0, 44, 3, 0, 1, 0, 0, 0x100}},
    {0x20800513, 1432, {1, 0, 44, 3, 0, 1, 0, 0, 0x101}},
    {0x20800513, 1432, {1, 0, 44, 3, 0, 1, 0, 0, 0x1500}},
    // Clock domains. CUDA discovery requests two domains together.
    {0x20809064, 520, {0, 2, 1, 0, 0, 0, 4}},
    {0x20809064, 520, {0, 1, 1}},
    {0x20809064, 520, {0, 1, 4}},
    {0x20809064, 520, {0, 1, 8}},
    {0x20809004, 1544, {0, 1, 0, 1}},
    {0x20809004, 1544, {0, 1, 0, 0x10}},
    {0x2080a097, 1168, {2, 1, 0, 0, 0, 1}},
    {UTILIZATION_CMD, UTILIZATION_BYTES, {2, 1, 0, 0, 0, 0x10}},
    {0x2080a0a7, 17676, {0}}, // maximum clocks
    {0x2080a060, 28, {0}},
    {0x20809019, 12336, {0}},
    {0x2080a0a8, 32908, {0, 0x6b}},
    {0x2080a06e, 12, {0}},
    {0x2080a613, 79936, {0, 0x7abf}}, // energy counters on the test GPU
    {0x2080a054, 8, {0}}, // adaptive clock status
    {0x20800156, 16, {0}}, // InfoROM image version
    {0x20808546, 24, {11}}, // thermal shutdown and slowdown thresholds
    {0x20808546, 24, {12}},
    // CUDA 620 requests two clock domains, SM and memory, in that order.
    {CUDA_CLOCK_RATES_CMD, 532, {0x400, 0, 0, 0, 2, 1, 0, 0, 0, 0x10}},
    {PCI_INFO_V2_CMD, 28, {0}}, // NV2080_CTRL_BUS_GET_PCI_INFO_V2_PARAMS
    {0x20809004, 1544, {0, 1, 0, 0x100000}}, // video clock domain
    {0x2080a080, 52, {0}}, // supported clock event reasons
    {0x2080a081, 1872, {0, 0, 0, 0x3f}}, // current clock event samples
    {0x2080a014, 12, {0}}, // current clock limit state
    {0x20808542, 504, {0}}, // performance limit counters
    {0x2080852a, 1784, {0}}, // thermal channel descriptors
    {0x2080852b, 3324, {0, 0, 0x13}}, // temperature margin on the test GPU
    // PERF_GET_VID_ENG_PERFMON_SAMPLE, one engine per read.
    {0x20802087, 12, {1}}, // NVENC
    {0x20802087, 12, {2}}, // NVDEC
    {0x20802087, 12, {3}}, // JPEG
    {0x20802087, 12, {4}}, // optical flow
    {0x2080014b, 5, {0x44424f}}, // InfoROM OBD object version
    {OEM_BOARD_INFO_CMD, 136, {0}}, // NV2080_CTRL_GPU_GET_OEM_BOARD_INFO_PARAMS
    {VERIFY_INFOROM_CMD, 8, {0}}, // NV208F_CTRL_GPU_VERIFY_INFOROM_PARAMS
};
_Static_assert(sizeof monitoring / sizeof *monitoring <= 256, "monitor index");
static inline int monitor_slot(const struct monitor_query *q) {
  return q->cmd == VERIFY_INFOROM_CMD ? DIAG_SLOT : SUBDEVICE_SLOT;
}
static inline int utilization_sample(const struct monitor_query *q) {
  return q->cmd == UTILIZATION_CMD && q->size == UTILIZATION_BYTES &&
         q->input[5] == 0x10;
}

// Some BUS_GET_INFO indices clear hardware counters. Neither the legacy
// indirect list nor the inline V2 list may request those operations.
static inline int bus_read_index(unsigned int i) {
  return i < 52 && !(i >= 0x20 && i <= 0x23) && !(i >= 0x28 && i <= 0x2b);
}
// A zero base selects a free slot. A live allocation is keyed by its
// exact base in this UVM session, independent of channel creation order.
static inline unsigned semaphore_slot(const unsigned long long *bases,
                                      unsigned long long base) {
  for (unsigned i = 0; i < GPU_CONTEXTS; i++)
    if (bases[i] == base)
      return i;
  return GPU_CONTEXTS;
}
