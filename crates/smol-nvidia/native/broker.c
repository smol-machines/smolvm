// Trusted probe only. The broker selects the host driver commands and ABI.
#define _GNU_SOURCE
#include "card.h"
#include "broker-policy.h"
#include "notification.h"
#include "queries.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>
#ifdef CHECK_KVM_MEMORY
#include "kvm-memory.h"
#endif

#include <stdbool.h>
#include <stdlib.h>
static int bridge_listener = -1, bridge_fd = -1, notify_fd = -1;
static int start_bridge(const char *path) {
  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  if (strlen(path) >= sizeof addr.sun_path)
    return -1;
  strcpy(addr.sun_path, path);
  bridge_listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  return bridge_listener < 0 ||
                 bind(bridge_listener, (void *)&addr, sizeof addr) ||
                 listen(bridge_listener, 2)
             ? -1
             : 0;
}
static int bridge_send_fd(int fd, uint8_t cmd, uint16_t lease) {
  uint8_t header[3] = {cmd, lease, lease >> 8};
  struct iovec io = {header, cmd == BRIDGE_INSTALL ? sizeof header : 1};
  union {
    struct cmsghdr align;
    char data[CMSG_SPACE(sizeof(int))];
  } control = {};
  struct msghdr msg = {.msg_iov = &io,
                       .msg_iovlen = 1,
                       .msg_control = control.data,
                       .msg_controllen = sizeof control.data};
  struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
  c->cmsg_level = SOL_SOCKET;
  c->cmsg_type = SCM_RIGHTS;
  c->cmsg_len = CMSG_LEN(sizeof fd);
  memcpy(CMSG_DATA(c), &fd, sizeof fd);

  return sendmsg(bridge_fd, &msg, MSG_NOSIGNAL) == (ssize_t)io.iov_len ? 0 : -1;
}
static struct notification *mailbox;
static atomic_ullong *counter;
static int memoryfd = -1;
_Static_assert(ATOMIC_LLONG_LOCK_FREE == 2 && sizeof(*counter) == 8,
               "guest submissions require atomic 64-bit stores");
static int setup_notification(void) {
  int fd = memfd_create("smolnv-notify", MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (fd < 0)
    return -1;
  uint8_t reply;
  int rc = -1;
  if (ftruncate(fd, 8192) ||
      fcntl(fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL))
    goto out;
  mailbox = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (mailbox == MAP_FAILED)
    goto out;
  atomic_init(&mailbox->state, ASLEEP);
  atomic_init(&mailbox->lease_layout, LEASE_LAYOUT);
  atomic_init(&mailbox->pin_limit, 0);
  atomic_init(&mailbox->waiting, 0);
  for (unsigned i = 0; i < EXTRA_SLOTS; i++)
    atomic_init(&mailbox->extra[i].state, ASLEEP);
  counter = (atomic_ullong *)((char *)mailbox + 4096);
  atomic_init(counter, 0);
  if (!bridge_send_fd(fd, NOTIFY_SETUP, 0) && recv(bridge_fd, &reply, 1, 0) == 1 &&
      reply == NOTIFY_SETUP && atomic_load(&mailbox->lease_layout) == ~LEASE_LAYOUT) {
    memoryfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (memoryfd >= 0) {
      if (bridge_send_fd(memoryfd, NOTIFY_MEMORY, 0) ||
          recv(bridge_fd, &reply, 1, 0) != 1 ||
          (reply && reply != NOTIFY_MEMORY))
        goto out;
      if (reply) {
        unsigned *enabled = (void *)((char *)counter + MEMORY_ENABLED_OFFSET);
        __atomic_store_n(enabled, 1, __ATOMIC_RELEASE);
      } else {
        close(memoryfd);
        memoryfd = -1;
      }
    }
    rc = 0;
  }
out:
  close(fd);
  return rc;
}
// Driver indices are local to a CUDA context. The broker assigns a distinct
// VMM slot until that mapping has been revoked and acknowledged.
static bool installed[PIN_BRIDGE + BRIDGE_PINS];
static unsigned available(unsigned first, unsigned count) {
  for (unsigned i = first; i < first + count; i++)
    if (!installed[i])
      return i;
  return 0;
}
// A freshly resumed guest can pin RAM before publishing a device window.
// Initialize the bridge at root creation so both paths have a mailbox.
static int connect_bridge(void) {
  if (bridge_fd < 0) {
    struct pollfd p = {.fd = bridge_listener, .events = POLLIN};
    if (poll(&p, 1, 500) != 1)
      return -1;
    bridge_fd = accept(bridge_listener, NULL, NULL);
    if (bridge_fd < 0 || poll(&p, 1, 500) != 1)
      return -1;
    notify_fd = accept(bridge_listener, NULL, NULL);
    close(bridge_listener);
    bridge_listener = -1;
    struct timeval timeout = {.tv_sec = 1};
    if (notify_fd < 0 ||
        setsockopt(notify_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                   sizeof timeout) ||
        setsockopt(bridge_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                   sizeof timeout))
      return -1;
    if (setup_notification())
      return -1;
  }
  return 0;
}
static int publish_buffer(int fd, void *ptr, unsigned index,
                          struct window_result *result, bool r570) {
  if (index < LOCAL_INDEX || index > SEMAPHORE_WINDOW || bridge_fd < 0)
    return -1;
  uint16_t lease = available(LOCAL_INDEX, BRIDGE_SLOTS);
  uint8_t kind = index == SEMAPHORE_WINDOW ? SEMAPHORE_INDEX : window_kind(index);
  if (r570 && kind == SYSTEM_INDEX) kind = R570_SYSTEM;
  if (r570 && kind == AUX_INDEX + 3) kind = R570_EXCEPTION;
  if (!lease)
    return -1;
  uint64_t base = (uintptr_t)ptr;
  struct mapping_reply reply;
  if (bridge_send_fd(fd, BRIDGE_INSTALL, lease) ||
      send(bridge_fd, &kind, 1, MSG_NOSIGNAL) != 1 ||
      (kind == SEMAPHORE_INDEX &&
       send(bridge_fd, &base, sizeof base, MSG_NOSIGNAL) != sizeof base) ||
      recv(bridge_fd, &reply, sizeof reply, MSG_WAITALL) != sizeof reply)
    return -1;
  if (reply.mapping_error) {
    fprintf(stderr, "window %u mapping failed: %s\n", index,
            strerror(reply.mapping_error));
    return -1;
  }
  if (reply.index != lease || !valid_window(reply.gpa, device_window_size(index, r570)))
    return -1;
  installed[lease] = true;
  result->gpa = reply.gpa;
  fprintf(stderr, "shared allocation window %u installed gpa=%llu bytes=%u\n",
          lease, reply.gpa, device_window_size(index, r570));
  return lease;
}
// The VMM holds its end of the bridge until it exits, and its mappings go with
// it. A VMM that is alive and does not answer times out instead.
static bool vmm_exited(ssize_t n) {
  return !n || (n < 0 && (errno == EPIPE || errno == ECONNRESET));
}
static void revoke_buffer(unsigned index) {
  if (index >= PIN_BRIDGE + BRIDGE_PINS || !installed[index])
    abort();
  uint8_t cmd[3] = {BRIDGE_DROP, index, index >> 8};
  uint16_t reply = ~index;
  ssize_t n = send(bridge_fd, cmd, sizeof cmd, MSG_NOSIGNAL);
  if (n == sizeof cmd)
    n = recv(bridge_fd, &reply, sizeof reply, MSG_WAITALL);
  // A CUDA process can outlive the workload, so its session can still hold
  // windows here once the VM has gone.
  if (!vmm_exited(n) && (n != sizeof reply || reply != index))
    abort();
  installed[index] = false;
  fprintf(stderr, "shared allocation window %u removed\n", index);
}
static uint32_t object_status(int fd, uint32_t root, uint32_t object,
                              uint32_t cmd, void *data, uint32_t size) {
  struct {
    uint32_t client, object, cmd, flags;
    uint64_t params;
    uint32_t size, status;
  } query = {.client = root,
             .object = object,
             .cmd = cmd,
             .params = (uintptr_t)data,
             .size = size};
  return ioctl(fd, _IOWR('F', 0x2a, uint32_t[8]), &query) < 0 ? 0x56
                                                              : query.status;
}

static int object_control(int fd, uint32_t root, uint32_t object, uint32_t cmd,
                          void *data, uint32_t size) {
  return object_status(fd, root, object, cmd, data, size) ? -1 : 0;
}

static int control(int fd, uint32_t root, uint32_t cmd, void *data,
                   uint32_t size) {
  return object_control(fd, root, root, cmd, data, size);
}

/* Each broker owns a single physical GPU. The kernel minor, RM device
 * instance and index in NV_ESC_CARD_INFO are independent. Only the
 * supervisor supplies a UUID. The guest always sees one device at zero. */
static uint8_t gpu_uuid[16];
// The broker is built alongside the matching host driver libraries.
// A guest request must never switch the host driver ABI or GPU class.
#ifndef SMOLNV_DRIVER_MAJOR
#define SMOLNV_DRIVER_MAJOR 0
#endif
static const bool hopper570 = SMOLNV_DRIVER_MAJOR == 570;
static struct {
  uint32_t id, instance, minor;
  uint16_t device;
  char node[32];
} assigned;

static int bind_card(const struct card cards[32], uint32_t id,
                     uint32_t instance, uint32_t subdevice) {
  if (instance >= 32 || subdevice || id == UINT32_MAX)
    return -1;
  const struct card *match = NULL;
  for (unsigned i = 0; i < 32; i++) {
    if (!cards[i].valid || cards[i].id != id)
      continue;
    if (match || cards[i].vendor != 0x10de || cards[i].minor >= 32)
      return -1;
    match = &cards[i];
  }
  if (!match)
    return -1;
  for (unsigned i = 0; i < 32; i++)
    if (cards[i].valid && cards + i != match && cards[i].minor == match->minor)
      return -1;
  assigned.id = id;
  assigned.instance = instance;
  assigned.minor = match->minor;
  assigned.device = match->device;
  if (hopper570 && assigned.device != 0x2330) {
    fprintf(stderr, "R570 support requires an H100 SXM GPU\n");
    return -1;
  }
  snprintf(assigned.node, sizeof assigned.node, "/dev/nvidia%u", match->minor);
  return 0;
}

static int lookup_gpu(int fd, uint32_t root, uint32_t info[68]) {
  memcpy(info, gpu_uuid, 16);
  info[64] = 2; // NV0000_CTRL_GPU_GET_UUID_INFO, binary UUID
  return control(fd, root, 0x274, info, 68 * sizeof(*info));
}

static int select_gpu(void) {
  int fd = open("/dev/nvidiactl", O_RDWR | O_CLOEXEC);
  if (fd < 0)
    return -1;
  struct card cards[32] = {0};
  uint32_t request[12] = {0}, info[68] = {0};
  int rc = -1;
  if (!ioctl(fd, CARDS, cards) &&
      !ioctl(fd, _IOWR('F', 0x2b, uint32_t[12]), request) &&
      !request[10] && request[2] && !lookup_gpu(fd, request[2], info))
    rc = bind_card(cards, info[65], info[66], info[67]);
  close(fd);
  return rc;
}

// Compact the selected entry, clearing all unrelated IDs and flags.
static void filter_ids(uint32_t data[96], bool probed) {
  unsigned pos = 0;
  while (pos < 32 && data[pos] != assigned.id)
    pos++;
  uint32_t flags = probed && pos < 32 ? data[64 + pos] : 0;
  memset(data, 0xff, 64 * sizeof(*data));
  memset(data + 64, 0, 32 * sizeof(*data));
  if (pos < 32) {
    data[0] = assigned.id;
    data[64] = flags;
  }
}

static int active_device(const uint32_t data[769], uint32_t reply[4]) {
  if (data[0] > 256)
    return -1;
  for (unsigned i = 0; i < data[0]; i++) {
    const uint32_t *row = data + 1 + 3 * i;
    if (row[0] != assigned.id)
      continue;
    if (reply[0] || row[1] != UINT32_MAX || row[2] != UINT32_MAX)
      return -1; // No MIG assignments.
    reply[0] = 1;
    memcpy(reply + 1, row, 3 * sizeof(*row));
  }
  return 0;
}

static int guest_instances(uint32_t *info, uint32_t *instance) {
  if (info[0] != assigned.id || info[2] != assigned.instance || info[3])
    return -1;
  info[2] = 0;
  *instance = 0;
  return 0;
}
// Each open owns its descriptors. A single bounded event loop serializes
// registration, release and disconnects within this one VM.
struct window {
  int user_fd, index, installed;
  size_t bytes;
  uint8_t saved_byte;
  void *user_ptr;
  struct {
    uint32_t client, device, object, pad;
    uint64_t address;
    uint32_t status, flags;
  } unmap;
};
enum { MAX_SESSIONS = 48 * GPU_WORKERS };
enum { LISTENER, NOTIFY, FAST, CLIENTS, WAKE, WATCHES };
// UVM reservations and mappings are sorted, disjoint half-open intervals
// within each table. The broker event loop is the sole writer.
struct interval {
  uint64_t base, length;
  union {
    uint32_t object;  // non-pool reservation
    uint32_t binding; // pool mapping
  };
  bool dynamic;
};
struct intervals {
  struct interval *items;
  unsigned count, capacity;
};

struct device_objects {
  unsigned pin_end;
  uint16_t pin_lease[PIN_COUNT];
  bool pin_read_only[PIN_COUNT];
  bool pooled[PIN_FIRST];
  bool imported[PIN_FIRST];
  struct allocation *backing[LOCAL_SLOTS];
  uint32_t exports[PIN_FIRST];
  uint32_t local[LOCAL_SLOTS];
  uint64_t bytes[LOCAL_SLOTS];
};
struct session {
  uint64_t range_groups[64];
  uint32_t share_id;
  struct share_table *share;
  unsigned int notifications;
  uint32_t binding, watch_id;
  struct session *watch_owner;
  uint64_t generation, paired_generation, pending_generation, close_deadline;
  int watch_device;
  bool pending, started, checkpoint_scheduled;
  unsigned char hello_bytes;
  unsigned long long semaphore[GPU_CONTEXTS];
  unsigned semaphore_lease[GPU_CONTEXTS];
  unsigned migrations, lane_migrations, lane_pins;
  bool multiprocess;
  uint32_t tokens[CHANNEL_COUNT];
  bool issued[CHANNEL_COUNT], scheduled[SLOT_COUNT];
  // Bound notification scans by channels that have requested work tokens.
  int issued_end;
  struct {
    uint64_t base, length;
    uint32_t channel, root;
  } registrations[CHANNEL_COUNT];
  struct intervals ranges, pool_maps;
  uint64_t reserved_bytes;
  struct device_objects *objects;
  bool events[GPU_FDS];
  int ctl, devices[GPU_FDS], active, uvm, secondary, gpu_session, discovery_seen;
  uint32_t error_mask;
  uint32_t id, root, handles[SLOT_COUNT], engines[85];
  struct window *windows;
};
// Virtual aliases do not consume allocation handles. Preserve the ABI 10
// metadata bound (384 sessions x 1,241 intervals) as handle counts grow.
enum { MAX_INTERVALS = 476544 };
static unsigned reserved_intervals;

static unsigned position(const struct intervals *t, uint64_t base) {
  unsigned lo = 0, hi = t->count;
  while (lo < hi) {
    unsigned mid = lo + (hi - lo) / 2;
    if (t->items[mid].base < base)
      lo = mid + 1;
    else
      hi = mid;
  }
  return lo;
}

static bool overlaps(const struct intervals *t, unsigned pos, uint64_t base,
                     uint64_t length) {
  return (pos && base - t->items[pos - 1].base < t->items[pos - 1].length) ||
         (pos < t->count && t->items[pos].base - base < length);
}

static bool reserve_interval(struct intervals *t) {
  if (t->count < t->capacity)
    return true;
  // Bound the work a single insertion can impose on the event loop.
  const unsigned limit = 16384;
  unsigned extra = t->capacity ? t->capacity : 32;
  if (extra > limit - t->capacity)
    extra = limit - t->capacity;
  if (extra > MAX_INTERVALS - reserved_intervals)
    extra = MAX_INTERVALS - reserved_intervals;
  if (!extra)
    return false;
  struct interval *items = malloc((t->capacity + extra) * sizeof(*items));
  if (!items)
    return false;
  if (t->count)
    memcpy(items, t->items, t->count * sizeof(*items));
  free(t->items);
  t->items = items;
  t->capacity += extra;
  reserved_intervals += extra;
  return true;
}

static void insert_interval(struct intervals *t, unsigned i, struct interval item) {
  memmove(t->items + i + 1, t->items + i, (t->count - i) * sizeof(item));
  t->items[i] = item;
  t->count++;
}

static void clear_intervals(struct intervals *t) {
  reserved_intervals -= t->capacity;
  free(t->items);
  *t = (struct intervals){0};
}

static void remove_intervals(struct intervals *t, unsigned first, unsigned end) {
  if (first == end)
    return;
  memmove(t->items + first, t->items + end, (t->count - end) * sizeof(*t->items));
  t->count -= end - first;
  if (!t->count)
    clear_intervals(t);
}

static struct session sessions[MAX_SESSIONS];
static int opened; // High-water mark for the broker event loop and lookups.
static int unmap_window(int ctl, struct window *w) {
  if (w->user_ptr != MAP_FAILED) {
    if (w->installed) {
      revoke_buffer(w->installed);
      w->installed = 0;
    }
    if (munmap(w->user_ptr, w->bytes))
      return -1;
    w->user_ptr = MAP_FAILED;
    fprintf(stderr, "host munmap complete\n");
  }
  if (!w->unmap.object)
    return 0;
  if (ioctl(ctl, _IOWR('F', 0x4f, uint32_t[8]), &w->unmap) < 0 ||
      w->unmap.status)
    return -1;
  w->unmap.object = 0;
  fprintf(stderr, "register object unmapped\n");
  return 0;
}
static void close_window(int ctl, struct window *w) {
  if (w->user_fd < 0)
    return;
  if (unmap_window(ctl, w))
    perror("release window");
  close(w->user_fd);
  w->user_fd = -1;
  fprintf(stderr, "register window closed\n");
}
static int prepare_window(struct window *windows, int ctl, int client,
                          const uint32_t *handles, int index,
                          const uint32_t *local, size_t bytes) {
  uint32_t object;
  if (window_kind(index) >= SYSTEM_INDEX)
    object = local[window_buffer(index)];
  else if (window_kind(index) == LOCAL_INDEX) {
    uint16_t slot;
    if (recv(client, &slot, 2, MSG_WAITALL) != 2 || slot >= PIN_FIRST)
      return -1;
    object = local[slot];
  } else
    object = handles[USER_SLOT + index];
  struct window *w = &windows[index];
  uint32_t reply[2] = {0x56, 0};
  if (w->user_fd >= 0 || w->unmap.object || !object || !handles[SUBDEVICE_SLOT])
    return -1;
  int gpu =
      open(control_window(index) ? "/dev/nvidiactl" : assigned.node,
           O_RDWR | O_CLOEXEC);
  if (gpu < 0)
    return -1;
  struct {
    uint32_t client, device, object, pad;
    uint64_t offset, length, address;
    uint32_t status, flags;
    int32_t fd;
    uint32_t reserved;
  } req = {.client = handles[ROOT_SLOT],
           .device =
               handles[window_kind(index) >= SYSTEM_INDEX ? DEVICE_SLOT : SUBDEVICE_SLOT],
           .object = object,
           .length = bytes,
           .flags = window_flags(index),
           .fd = gpu};
  _Static_assert(sizeof req == 56, "unexpected NVOS33 ABI");
  int rc = ioctl(ctl, _IOWR('F', 0x4e, uint32_t[14]), &req);
  fprintf(stderr, "register window rc=%d status=%x length=%llu flags=%x\n", rc,
          req.status, (unsigned long long)req.length, req.flags);
  if (!rc && !req.status && req.length == bytes) {
    w->user_fd = gpu;
    w->bytes = (bytes + 4095U) & ~4095U;
    w->unmap.client = req.client;
    w->unmap.device = req.device;
    w->unmap.object = req.object;
    w->unmap.address = req.address;
    w->unmap.status = 0;
    w->unmap.flags = window_flags(index);
    reply[0] = 0;
    reply[1] = req.flags;
  } else
    close(gpu);
  return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply ? 0
                                                                         : -1;
}
static int window_request(struct window *windows, int fd, int client,
                          uint32_t root, const uint32_t *handles, uint8_t tag,
                          int index, const uint32_t *local, bool r570) {
  struct window *w = &windows[index];
  if (root && tag == MAP_USER_SUBDEVICE)
    return prepare_window(windows, fd, client, handles, index, local, map_request_bytes(index, r570));
  if (root && w->user_fd >= 0 && w->unmap.object && tag == MMAP_USER_WINDOW) {
    struct window_result result = {0};
    if (w->user_ptr != MAP_FAILED) {
      return send(client, &result, sizeof result, MSG_NOSIGNAL) == sizeof result
                 ? 0 : -1;
    }
    w->user_ptr = mmap(NULL, w->bytes,
                       index >= LOCAL_INDEX    ? PROT_READ | PROT_WRITE
                       : index == SHARED_INDEX ? PROT_READ
                                               : PROT_WRITE,
                       MAP_SHARED, w->user_fd, 0);
    uint8_t ok = w->user_ptr != MAP_FAILED;
#ifdef CHECK_KVM_MEMORY
    if (ok && window_kind(index) == SYSTEM_INDEX) {
      if (check_kvm_page(w->user_ptr))
        return -1;
      fprintf(stderr, "KVM system page read, write and removal passed\n");
    }
#endif
    // Only private driver allocations are eligible. No register descriptors.
    if (ok && index >= LOCAL_INDEX &&
        (bridge_listener >= 0 || bridge_fd >= 0)) {
      int lease = publish_buffer(w->user_fd, w->user_ptr, index, &result, r570);
      if (lease < 0)
        return -1;
      w->installed = lease;
      if (window_kind(index) == SYSTEM_INDEX) {
        volatile uint8_t *page = w->user_ptr;
        w->saved_byte = *page;
        *page = 0x35;
      }
      ok = 2;
    }
    if (ok && index == 1 && (bridge_listener >= 0 || notify_fd >= 0))
      ok = 3;
    if (!ok)
      perror("host register mmap");
    else
      fprintf(stderr, "host mmap complete\n");
    result.status = ok;
    return send(client, &result, sizeof result, MSG_NOSIGNAL) == sizeof result
               ? 0 : -1;
  }
  if (root && tag == UPDATE_USER_WINDOW && w->user_ptr != MAP_FAILED &&
      w->unmap.object) {
    struct {
      uint32_t client, device, object, pad;
      uint64_t old_addr, new_addr;
      uint32_t status, reserved;
    } req = {.client = w->unmap.client,
             .device = w->unmap.device,
             .object = w->unmap.object,
             .old_addr = w->unmap.address,
             .new_addr = (uintptr_t)w->user_ptr};
    int rc = ioctl(fd, _IOWR('F', 0x5e, uint32_t[10]), &req);
    uint8_t ok = !rc && !req.status;
    if (ok)
      w->unmap.address = req.new_addr;
    fprintf(stderr, "register mapping update %d ok=%d\n", index, ok);
    return send(client, &ok, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }
  if (root && w->user_fd >= 0 && tag == UNMAP_USER_WINDOW) {
    uint8_t ok = unmap_window(fd, w) == 0;
    return send(client, &ok, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }
  if (tag == CLOSE_USER_WINDOW) {
    close_window(fd, w);
    uint8_t ok = 1;
    return send(client, &ok, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }

  return -1;
}
static int release_windows(struct window *windows, int fd, int slot) {
  if (!windows)
    return 0;
  for (int i = 0; i < WINDOW_COUNT; i++)
    if ((slot == ROOT_SLOT || slot == DEVICE_SLOT || slot == SUBDEVICE_SLOT ||
         (i < LOCAL_INDEX && slot == USER_SLOT + i)) &&
        unmap_window(fd, &windows[i]))
      return -1;
  return 0;
}
// UVM may carve several channels' resources out of the same VA interval.
// Reserve each distinct interval once and hold it through the final unregister.
static void unbind_range(struct session *s, unsigned i) {
  uint64_t base = s->registrations[i].base, length = s->registrations[i].length;
  memset(&s->registrations[i], 0, sizeof s->registrations[i]);
  if (!base)
    return;
  for (int j = 0; j < CHANNEL_COUNT; j++)
    if (s->registrations[j].base == base)
      return;
  munmap((void *)base, length);
}
static uint32_t unregister_channel(int fd, uint32_t root, uint32_t channel) {
  // Only R570 includes the UUID before the two RM handles.
  uint32_t req[7] = {0};
  memcpy(req, gpu_uuid, 16);
  req[4] = root;
  req[5] = channel;
  return ioctl(fd, 28, hopper570 ? req : req + 4) ? 0x56 : req[6];
}
static int bind_channel(struct session *s, int client, int add) {
  struct bind_request r;
  if (s->uvm < 0 || !s->binding ||
      recv(client, &r, sizeof r, MSG_WAITALL) != sizeof r ||
      r.client != s->binding || r.ordinal >= CHANNEL_COUNT)
    return -1;
  unsigned i = r.ordinal;

  uint32_t status = 0x56;
  if (!add) {
    if (!s->registrations[i].channel)
      return -1;
    status = unregister_channel(s->uvm, s->registrations[i].root,
                                s->registrations[i].channel);
    if (!status)
      unbind_range(s, i);
  } else {
    // Copy-only channels have no context resources for UVM to map.
    bool copy_only = slot_kind(group_for(i)) != GROUP_SLOT;
    if (memcmp(r.uuid, gpu_uuid, 16) || s->registrations[i].channel)
      return -1;
    if (copy_only) {
      if (r.base || r.length)
        return -1;
    } else if (!r.length || r.length > (128ULL << 20) || r.length % 4096 ||
               r.base % 4096 || r.base < (1ULL << 32) ||
               r.base > (1ULL << 47) - r.length)
      return -1;
    struct session *owner = NULL;
    for (int j = 0; j < opened; j++)
      if (sessions[j].id == r.client)
        owner = &sessions[j];
    if (!owner || !owner->root || !owner->handles[VA_SLOT])
      return -1;
    uint32_t channel = owner->handles[channel_slot(i)];
    if (!channel)
      return -1;
    int shared = copy_only;
    for (int j = 0; j < CHANNEL_COUNT; j++)
      if (s->registrations[j].base == r.base &&
          s->registrations[j].length == r.length)
        shared = 1;
    if (!shared) {
      void *guard = mmap((void *)r.base, r.length, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (guard != (void *)r.base) {
        if (guard != MAP_FAILED)
          munmap(guard, r.length);
        goto reply;
      }
    }
    struct channel_binding b = {.client = owner->root,
                                .fd = owner->ctl,
                                .channel = channel,
                                .base = r.base,
                                .length = r.length};
    memcpy(b.uuid, gpu_uuid, 16);
    if (!ioctl(s->uvm, 27, &b))
      status = b.status;
    if (!status) {
      s->registrations[i].base = r.base;
      s->registrations[i].length = r.length;
      s->registrations[i].root = b.client;
      s->registrations[i].channel = b.channel;
    } else if (!shared)
      munmap((void *)r.base, r.length);
  }
reply:
  fprintf(stderr, "UVM channel %s %u status=%x\n", add ? "bind" : "drop", i,
          status);
  return send(client, &status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
}
static void release_pins(struct session *s) {
  for (unsigned i = 0; i < s->objects->pin_end; i++)
    if (s->objects->local[PIN_FIRST + i]) {
      revoke_buffer(s->objects->pin_lease[i]);
      s->objects->local[PIN_FIRST + i] = 0;
    }
}
// Slots are stable but reusable. Recheck the nonrecycled client ID and
// current device registration when building watches and before delivery.
static int event_fd(const struct session *s) {
  const struct session *owner = s->watch_owner;
  if (!owner || s->pending || !s->watch_id || owner->id != s->watch_id ||
      !owner->events[s->watch_device])
    return -1;
  return owner->devices[s->watch_device] - 1;
}

// Only a fraction of sessions watch driver events. Keep the poll array
// dense while retaining slot order for dispatch alongside client sockets.
static int collect_watches(struct pollfd *events, struct pollfd **by_slot) {
  int count = 0;
  for (int i = 0; i < opened; i++) {
    int fd = event_fd(&sessions[i]);
    by_slot[i] = NULL;
    if (fd < 0)
      continue;
    events[count] = (struct pollfd){.fd = fd, .events = POLLIN | POLLPRI};
    by_slot[i] = &events[count++];
  }
  return count;
}
enum { CLOSE_AND_ACK = 1, QUEUE_MEMORY };
// Session slots can be recycled. Address-space generations cannot.
static uint64_t last_generation;
static struct {
  struct session *owner;
  uint64_t base, length;
  unsigned lease;
} managed[MANAGED_SLOTS];

// Preserve the independent managed allowance on small machines. On larger
// ones, every byte above it also consumes the ordinary device budget.
static uint64_t live_bytes, managed_bytes;
static uint64_t device_limit = DEFAULT_DEVICE_BYTES;

static uint64_t device_free(void) {
  uint64_t used = live_bytes;
  if (managed_bytes > MANAGED_BASE_LIMIT)
    used += managed_bytes - MANAGED_BASE_LIMIT;
  return used < device_limit ? device_limit - used : 0;
}

static uint64_t managed_free(void) {
  uint64_t limit = MANAGED_BASE_LIMIT;
  // The VMM reports a pin budget of at least 1 GiB for >=8 GiB guest RAM.
  if (device_limit >= (8ULL << 30) && live_bytes < device_limit &&
      atomic_load(&mailbox->pin_limit) >= (1ULL << 30)) {
    uint64_t spare = device_limit - live_bytes;
    limit += spare < MANAGED_WINDOW - limit ? spare : MANAGED_WINDOW - limit;
  }
  return limit > managed_bytes ? limit - managed_bytes : 0;
}

static void drop_managed(unsigned slot) {
  revoke_buffer(managed[slot].lease);
  managed_bytes -= managed[slot].length;
  memset(&managed[slot], 0, sizeof managed[slot]);
}

static int map_managed(struct session *s, int client) {
  uint64_t bounds[2];
  struct mapping_reply reply = {0};
  unsigned slot = MANAGED_SLOTS;
  if (recv(client, bounds, sizeof bounds, MSG_WAITALL) != sizeof bounds ||
      !valid_managed(bounds[0], bounds[1]))
    return -1;
  for (unsigned i = 0; i < MANAGED_SLOTS; ++i) {
    if (!managed[i].owner) {
      slot = i;
      break;
    }
  }
  uint16_t lease = available(LOCAL_INDEX, BRIDGE_SLOTS);
  if (lease && slot < MANAGED_SLOTS && bounds[1] <= managed_free()) {
    uint8_t kind = MANAGED_BINDING;
    struct managed_request request = {bounds[0], bounds[1], s->generation};
    size_t size = sizeof request;
    if (bridge_send_fd(s->uvm, BRIDGE_INSTALL, lease) ||
        send(bridge_fd, &kind, 1, MSG_NOSIGNAL) != 1 ||
        send(bridge_fd, &request, size, MSG_NOSIGNAL) != (ssize_t)size ||
        recv(bridge_fd, &reply, sizeof reply, MSG_WAITALL) != sizeof reply ||
        (reply.index && reply.index != lease))
      return -1;
    if (reply.mapping_error) {
      fprintf(stderr, "UVM managed mapping failed: %s\n",
              strerror(reply.mapping_error));
      reply = (struct mapping_reply){0};
    } else if (reply.index) {
      installed[lease] = true;
      managed[slot].lease = lease;
      managed[slot].owner = s;
      managed[slot].base = bounds[0];
      managed[slot].length = bounds[1];
      managed_bytes += bounds[1];
      fprintf(stderr, "shared allocation window %u installed gpa=%llu bytes=%zu "
                      "generation=%llu\n",
              reply.index, reply.gpa, (size_t)bounds[1],
              (unsigned long long)s->generation);
      reply.index = MANAGED_FIRST + slot;
    }
  } else {
    fprintf(stderr,
            "managed allocation refused bytes=%llu free=%llu slot=%u lease=%u\n",
            (unsigned long long)bounds[1], (unsigned long long)managed_free(),
            slot, (unsigned)lease);
  }
  fprintf(stderr, "managed bytes=%zu window=%u\n", (size_t)bounds[1],
          reply.index);
  return send(client, &reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply ? 0
                                                                          : -1;
}

static int range_op(struct session *s, const uint8_t *msg, uint32_t *result) {
  // NV_PROCESSOR_UUID_CPU_DEFAULT in NVIDIA's nvCpuUuid.c.
  static const uint8_t cpu[16] = {0xa6, 0x5e, 0x0f, 0x4e, 0xd7, 0xd4,
                                  0x7b, 0xa2, 0x50, 0x47, 0x41, 0x2c,
                                  0x14, 0x2a, 0x77, 0x73};
  if (s->uvm < 0 || !s->binding)
    return -1;
  unsigned op = msg[0];
  if (op != 72 && op != 51 && (op < 42 || op > 47))
    return -1;
  unsigned size = op == 42 ? 36 : (op == 46 || op == 47 || op == 51) ? 32 : 16;
  uint64_t req[5] = {0};
  memcpy(req, msg + 1, size);
  uint64_t base = req[0], length = req[1];
  bool allowed =
      op == 72 && base && semaphore_slot(s->semaphore, base) < GPU_CONTEXTS &&
      length == LOCAL_BYTES;
  for (unsigned i = 0; i < MANAGED_SLOTS; ++i)
    if (managed[i].owner == s && base >= managed[i].base && length &&
        length <= managed[i].length &&
        base - managed[i].base <= managed[i].length - length)
      allowed = true;
  if (size >= 32 && memcmp(&req[2], gpu_uuid, 16) && memcmp(&req[2], cpu, 16))
    allowed = false;
  if (op == 42)
    req[4] = UINT32_MAX; // No guest NUMA placement on the host.
  uint32_t status = 0x56;
  if (op == 51) {
    struct managed_migration move = {0};
    memcpy(&move, msg + 1, 56);
    move.pad = 0;
    move.numa = -1;
    bool valid_signal = !move.semaphore;
    for (int c = 0; c < GPU_CONTEXTS; c++)
      if (move.flags && !(move.semaphore % 4) && s->semaphore[c] &&
          move.semaphore >= s->semaphore[c] &&
          move.semaphore - s->semaphore[c] <= LOCAL_BYTES - 4)
        valid_signal = true;
    if (move.flags > 1 || !valid_signal)
      allowed = false;
    if (allowed && !ioctl(s->uvm, op, &move)) {
      status = move.status;
      if (!status)
        s->migrations++;
    }
  } else if (allowed && !ioctl(s->uvm, op, req))
    memcpy(&status, (uint8_t *)req + size, 4);
  if (status || op != 51)
    fprintf(stderr, "UVM range op=%u bytes=%zu status=%x\n", op, (size_t)length,
            status);
  *result = status;
  return 0;
}

// Broker operations run on one event loop. Charge a physical allocation once
// until its last RM reference closes. Bound aliases separately from bytes.
struct allocation {
  uint64_t bytes;
  unsigned refs, source_slot;
};
static struct allocation allocations[PIN_FIRST];
static unsigned live_handles;
static bool device_capacity(uint64_t bytes) {
  return live_handles < PIN_FIRST && bytes <= device_free();
}

// NV2080_CTRL_FB_INFO values are in KiB for these indices. CUDA uses
// the heap pair, NVML also uses total RAM to derive its reserved bytes.
// Never advertise more space than either the driver or the VM can supply.
static uint32_t framebuffer_value(uint32_t index, uint32_t physical) {
  uint64_t limit = device_limit;
  switch (index) {
  case 0x07: // RAM_SIZE
  case 0x08: // TOTAL_RAM_SIZE
  case 0x09: // HEAP_SIZE
  case 0x0a: // MAPPABLE_HEAP_SIZE
  case 0x20: // USABLE_RAM_SIZE
    break;
  case 0x12: // LARGEST_FREE_REGION_SIZE_KB
  case 0x16: // HEAP_FREE
    limit = device_free();
    break;
  default:
    return physical;
  }
  return physical < (limit >> 10) ? physical : (uint32_t)(limit >> 10);
}

static void hold_allocation(struct allocation *a) {
  if (!a || live_handles >= PIN_FIRST)
    abort();
  a->refs++;
  live_handles++;
}

static void retain_allocation(struct session *s, unsigned slot,
                              struct allocation *allocation) {
  if (!allocation) {
    for (int i = 0; i < PIN_FIRST; i++)
      if (!allocations[i].refs) {
        allocation = &allocations[i];
        allocation->source_slot = slot;
        allocation->bytes = s->objects->bytes[slot];
        live_bytes += allocation->bytes;
        break;
      }
  }
  if (s->objects->backing[slot])
    abort();
  hold_allocation(allocation);
  s->objects->backing[slot] = allocation;
}

static void release_allocation(struct allocation *a) {
  if (!--a->refs)
    live_bytes -= a->bytes;
  live_handles--;
}

static void drop_allocation(struct session *s, unsigned slot) {
  struct allocation *a = s->objects->backing[slot];
  if (a)
    release_allocation(a);
  s->objects->backing[slot] = NULL;
  if (slot >= PIN_FIRST) return;
  s->objects->exports[slot] = 0;
  s->objects->imported[slot] = false;
}

static void clear_local(struct session *s) {
  if (!s->objects)
    return;
  s->checkpoint_scheduled = false;
  // Pin leases are indexed by local handles. Revoke before clearing them.
  release_pins(s);
  for (int i = 0; i < LOCAL_SLOTS; i++)
    if (s->objects->backing[i])
      drop_allocation(s, i);
  free(s->objects);
  s->objects = NULL;
}


// Exports live only in this VM's broker. Never grant a global RM share or
// let the caller select any host client, object, rights, or destination.
static int ipc_local(struct session *s, const uint8_t *data, uint32_t *reply) {
  uint16_t slot;
  uint32_t key[2];
  memcpy(&slot, data, sizeof slot);
  memcpy(key, data + sizeof slot, sizeof key);
  if (!s->root || !s->handles[DEVICE_SLOT] || slot >= PIN_FIRST ||
      !key[0] || !key[1])
    return -1;
  reply[0] = 0x56;
  if (key[0] == s->id) {
    if (!s->objects->local[slot] || s->objects->pooled[slot] || s->objects->imported[slot])
      goto done;
    for (int j = 0; j < PIN_FIRST; j++)
      if (s->objects->exports[j] == key[1] && j != slot)
        goto done;
    if (s->objects->exports[slot] && s->objects->exports[slot] != key[1])
      goto done;
    s->objects->exports[slot] = key[1];
    reply[0] = 0;
    goto done;
  }
  if (s->objects->local[slot])
    goto done;
  for (int i = 0; i < opened; i++) {
    struct session *src = &sessions[i];
    if (src->id != key[0] || !src->root || !src->objects)
      continue;
    for (int j = 0; j < PIN_FIRST; j++) {
      if (!src->objects->backing[j] || !src->objects->local[j] || src->objects->exports[j] != key[1])
        continue;
      if (!device_capacity(0)) {
        reply[0] = RM_NO_MEMORY;
        goto done;
      }
      uint32_t dup[7] = {s->root, s->handles[DEVICE_SLOT], 0, src->root,
                         src->objects->local[j], 0, 0};
      if (ioctl(s->ctl, _IOWR('F', 0x34, uint32_t[7]), dup) < 0)
        return -1;
      reply[0] = dup[6];
      if (!reply[0]) {
        if (!dup[2])
          return -1;
        s->objects->local[slot] = dup[2];
        s->objects->pooled[slot] = false;
        s->objects->imported[slot] = true;
        s->objects->bytes[slot] = src->objects->bytes[j];
        retain_allocation(s, slot, src->objects->backing[j]);
        memcpy(reply + 1, &s->objects->bytes[slot], 8);
      }
      goto done;
    }
    break;
  }
done:
  fprintf(stderr, "IPC %s status=%x\n", key[0] == s->id ? "export" : "import", reply[0]);
  return 0;
}
static unsigned utilization_reads, state_reads;
// A small allocation can cause CUDA to reserve twice the device budget
// in each UVM address space. Enforce the per-space and VM ceilings separately.
static bool reservation_fits(const struct session *s, uint64_t length) {
  if (!length || length > MAX_RESERVATION_BYTES ||
      s->reserved_bytes > MAX_RESERVATION_BYTES - length)
    return false;
  uint64_t left = MAX_RESERVED_BYTES - length;
  for (int i = 0; i < opened; i++) {
    if (sessions[i].reserved_bytes > left)
      return false;
    left -= sessions[i].reserved_bytes;
  }
  return true;
}

// Both transports install the same page list through the VMM. A lane
// supplies a private copy of the compact header and first page.
static int register_pin(struct session *s, int client, const uint8_t *run,
                        uint32_t *next_id, uint32_t *result) {
  struct pin_header header;
  // The broker serializes requests. Only send the freshly received prefix.
  static struct pin_request p;
  p.client = s->root;
  p.parent = s->handles[DEVICE_SLOT];
  if (!p.client || !p.parent || bridge_fd < 0)
    return -1;
  if (run)
    memcpy(&header, run, sizeof header);
  else if (recv(client, &header, sizeof header, MSG_WAITALL) != sizeof header)
    return -1;
  if (!valid_pin_options(header.options) || header.index >= PIN_COUNT ||
      header.gpu >= GPU_FDS || !s->devices[header.gpu] || !s->objects ||
      !header.count || header.count > MAX_PIN_PAGES)
    return -1;
  p.count = header.count;
  p.options = header.options;
  if (run) {
    uint32_t first;
    memcpy(&first, run + sizeof header, sizeof first);
    if (!valid_pin_run(first, p.count))
      return -1;
    for (unsigned i = 0; i < p.count; i++)
      p.pages[i] = first + i;
  } else if (recv(client, p.pages, p.count * 4, MSG_WAITALL) != p.count * 4)
    return -1;
  unsigned slot = PIN_FIRST + header.index;
  uint64_t pinned = p.count * PIN_PAGE_BYTES;
  if (s->objects->local[slot])
    return -1;
  unsigned lease = available(PIN_BRIDGE, BRIDGE_PINS);
  for (int j = 0; j < opened; j++) {
    if (!sessions[j].objects)
      continue;
    struct device_objects *o = sessions[j].objects;
    for (unsigned k = PIN_FIRST; k < PIN_FIRST + o->pin_end; k++)
      if (o->local[k])
        pinned += o->bytes[k];
  }
  uint64_t limit = atomic_load(&mailbox->pin_limit);
  if (!lease || !limit || limit > MAX_PIN_BYTES || pinned > limit ||
      p.count > pin_page_limit(limit)) {
    *result = RM_NO_MEMORY;
    return 0;
  }
  if (*next_id >= 0x80000000U)
    return -1;
  p.handle = (*next_id)++;
  size_t length = sizeof p - sizeof p.pages + p.count * sizeof p.pages[0];
  uint32_t status;
  if (bridge_send_fd(s->devices[header.gpu] - 1, BRIDGE_INSTALL, lease) ||
      send(bridge_fd, &p, length, MSG_NOSIGNAL) != (ssize_t)length ||
      recv(bridge_fd, &status, 4, MSG_WAITALL) != 4)
    return -1;
  if (status & 0x80000000U) {
    fprintf(stderr, "VMM pin failure stage=%u errno=%u\n",
            (status >> 24) & 127, status & 65535);
    status = 0x56;
  }
  if (!status) {
    installed[lease] = true;
    if (header.index >= s->objects->pin_end)
      s->objects->pin_end = header.index + 1;
    s->objects->pin_lease[header.index] = lease;
    s->objects->pin_read_only[header.index] = p.options & PIN_OPT_READ_ONLY;
    s->objects->local[slot] = p.handle;
    s->objects->bytes[slot] = p.count * PIN_PAGE_BYTES;
  }
  fprintf(stderr, "OS descriptor %u status=%x pages=%u window=%u\n",
          header.index, status, p.count, lease);
  *result = status;
  return 0;
}

// R570 requires a length and writes status at byte 16. Always derive the
// length from the live allocation, never from an untrusted ioctl buffer.
static uint32_t free_uvm(int fd, uint64_t base, uint64_t length) {
  if (hopper570) {
    struct { uint64_t base, length; uint32_t status, pad; } req = {base, length, 0, 0};
    return ioctl(fd, 34, &req) ? 0x56 : req.status;
  }
  struct { uint64_t base; uint32_t status, pad; } req = {base, 0, 0};
  return ioctl(fd, 34, &req) ? 0x56 : req.status;
}

// R570 checks live error bits and a timestamped RM shadow at synchronization.
// Both addresses and the mask come from the host. Never forward a register
// address or expose the rest of the shared telemetry page.
static int error_status(struct session *s, uint32_t *reply) {
  struct window *w = s->windows;
  if (!hopper570 || !s->root || !s->handles[SUBDEVICE_SLOT] ||
      !s->handles[USER_SLOT] || !s->error_mask || !w ||
      w->unmap.object != s->handles[USER_SLOT] || w->user_fd < 0 ||
      !w->user_ptr || w->user_ptr == MAP_FAILED ||
      w->bytes < HOPPER_ERROR_OFFSET + 4)
    return -1;
  reply[1] =
      *(volatile uint32_t *)((uint8_t *)w->user_ptr + HOPPER_ERROR_OFFSET) &
      s->error_mask;
  w += SHARED_INDEX;
  if (!s->handles[SHARED_SLOT] || w->unmap.object != s->handles[SHARED_SLOT] ||
      w->user_fd < 0 || !w->user_ptr || w->user_ptr == MAP_FAILED ||
      w->bytes < HOPPER_SHADOW_OFFSET + 16)
    return -1;
  volatile const uint64_t *stamp =
      (uint64_t *)((uint8_t *)w->user_ptr + HOPPER_SHADOW_OFFSET);
  for (int j = 0; j < 16; j++) {
    uint64_t seq = *stamp;
    if (!seq || (seq >= 0xff00000000000000ULL && (seq & 1)))
      continue;
    reply[4] = *(volatile uint32_t *)(stamp + 1) & s->error_mask;
    if (seq != *stamp)
      continue;
    memcpy(reply + 2, &seq, 8);
    return 0;
  }
  reply[0] = 0x56;
  return 0;
}

// Both transports pass a private, fixed-size copy to the same validators.
static int memory_call(struct session *s, const uint8_t *request_bytes,
                       uint32_t *result) {
  uint8_t tag = request_bytes[0];
  if (tag == R570_QUERY && R570(request_bytes[1]) == R570_ERROR_STATUS)
    return error_status(s, result);
  const uint8_t *data = request_bytes + 1;
  if (tag == UVM_RANGE_OP)
    return data[0] == 51 ? range_op(s, data, result) : -1;
  if (tag == IPC_LOCAL)
    return ipc_local(s, data, result);
  if (tag == ALLOC_LOCAL || tag == ALLOC_HUGE || tag == ALLOC_POOL ||
      tag == FREE_LOCAL || tag == LOCAL_TYPE) {
    uint16_t slot;
    int fd = s->ctl;
    uint32_t device = s->handles[DEVICE_SLOT];
    memcpy(&slot, data, 2);
    if (!device || !s->root || slot >= LOCAL_SLOTS)
      return -1;
    if (pinned_slot(slot) && tag != FREE_LOCAL)
      return -1;
    if (tag == LOCAL_TYPE) {
      if (!s->objects->local[slot])
        return -1;
      uint32_t query[3] = {s->objects->local[slot], window_flags(memory_window(slot)),
                           0};
      int rc = control(fd, s->root, 0xd01, query, sizeof query);
      uint32_t reply[2] = {rc ? 0x56 : 0, query[2]};
      fprintf(stderr, "local address type=%u status=%x\n", reply[1], reply[0]);
      memcpy(result, reply, sizeof reply);
      return 0;
    }
    if (tag == FREE_LOCAL) {
      uint32_t req[4] = {s->root, 0, s->objects->local[slot], 0};
      for (int c = 0; c < (slot < SYSTEM_SLOT ? GPU_CONTEXTS : 1); c++) {
        unsigned index = slot < SYSTEM_SLOT ? local_index(c) : memory_window(slot);
        if (req[2] && s->windows[index].unmap.object == req[2] &&
            unmap_window(fd, &s->windows[index]))
          return -1;
      }
      if (!req[2] || ioctl(fd, _IOWR('F', 0x29, uint32_t[4]), req) < 0)
        return -1;
      if (!req[3] && pinned_slot(slot))
        revoke_buffer(s->objects->pin_lease[slot - PIN_FIRST]);
      if (!req[3])
        s->objects->local[slot] = 0;
      if (!req[3] && charged_slot(slot))
        drop_allocation(s, slot);
      fprintf(stderr, "local release slot=%u status=%x\n", slot, req[3]);
      *result = req[3];
      return 0;
    }
    // Bound device memory across all control connections from this VM.
    uint64_t bytes;
    memcpy(&bytes, data + 2, sizeof bytes);
    if (tag == ALLOC_HUGE && (!hopper570 || slot >= PIN_FIRST || bytes != LOCAL_BYTES))
      return -1;
    if (!bytes || bytes > MAX_DEVICE_BYTES)
      return -1;
    if (charged_slot(slot) &&
        !device_capacity((bytes + LOCAL_BYTES - 1) & ~(LOCAL_BYTES - 1ULL))) {
      // Quota exhaustion is recoverable. Keep the session and all existing
      // allocations alive so the framework can release cached blocks.
      uint32_t reply[7] = {RM_NO_MEMORY};
      memcpy(result, reply, sizeof reply);
      return 0;
    }
    if (s->objects->local[slot] || !s->handles[RESERVE_SLOT])
      return -1;
    uint32_t params[32] = {0};
    if (system_kind(slot) >= CP_NOTIFY) {
      if (tag != ALLOC_LOCAL || hopper570 || slot >= CP_END)
        return -1;
      checkpoint_params(params, device, slot);
    } else if (tag == ALLOC_POOL && slot >= SYSTEM_SLOT) {
      if (system_kind(slot) < CACHED_SLOT)
        return -1;
      system_params(params, s->root, AUX_SLOT + 1, hopper570);
    } else if (slot >= SYSTEM_SLOT)
      system_params(params, notifier_slot(slot) ? device : s->root, slot, hopper570);
    else {
      local_params(params, s->root);
      if (tag == ALLOC_POOL)
        params[6] = POOL_ATTR;
      if (tag == ALLOC_HUGE)
        params[6] = HUGE_ATTR;
      params[16] = bytes;
      params[17] = bytes >> 32;
    }
    if (allocation_bytes(params + 16) != bytes)
      return -1;
    struct {
      uint32_t client, parent, object, cls;
      uint64_t args, rights;
      uint32_t size, flags, status, pad;
    } req = {.client = s->root,
             .parent = device,
             .cls = charged_slot(slot) ? 0x40 : 0x3e,
             .args = (uintptr_t)params,
             .size = sizeof params};
    if (ioctl(fd, _IOWR('F', 0x2b, uint32_t[12]), &req) < 0)
      return -1;
    uint64_t actual = allocation_bytes(params + 16);
    if (!req.status) {
      if (!actual || (charged_slot(slot) && !device_capacity(actual)))
        return -1;
      s->objects->local[slot] = req.object;
      s->objects->bytes[slot] = actual;
      if (charged_slot(slot)) {
        if (slot < PIN_FIRST)
          s->objects->pooled[slot] = tag == ALLOC_POOL;
        retain_allocation(s, slot, NULL);
      }
    }
    uint32_t reply[7] = {req.status, params[6], params[7], params[22],
                         params[23], params[16], params[17]};
    fprintf(stderr, "local allocation slot=%u bytes=%zu status=%x\n", slot,
            (size_t)actual, req.status);
    memcpy(result, reply, sizeof reply);
    return 0;
  }
  if (tag == UNMAP_POOL && s->uvm >= 0 && s->binding) {
    struct dynamic_range req = {0};
    memcpy(&req, data, 32);
    if (!req.base || memcmp(req.uuid, gpu_uuid, sizeof req.uuid))
      return -1;
    req.status = 0x56;
    unsigned i = position(&s->pool_maps, req.base);
    if (i < s->pool_maps.count && s->pool_maps.items[i].binding == s->binding &&
        s->pool_maps.items[i].base == req.base && s->pool_maps.items[i].length == req.length) {
      if (ioctl(s->uvm, 66, &req) < 0)
        return -1;
      if (!req.status)
        remove_intervals(&s->pool_maps, i, i + 1);
    }
    fprintf(stderr, "pool unmap bytes=%zu status=%x\n", (size_t)req.length, req.status);
    *result = req.status;
    return 0;
  }
  if ((tag == RANGE_MAP || tag == RANGE_MAP_READ_ONLY || tag == PIN_MAP_PART) &&
      s->uvm >= 0 && s->binding) {
    const uint8_t *request = data;
    uint64_t base;
    uint32_t id;
    memcpy(&base, request, 8);
    memcpy(&id, request + 8, 4);
    unsigned slot = request[12] | ((unsigned)request[13] << 8);
    if (slot >= LOCAL_SLOTS || notifier_slot(slot) ||
        (tag == RANGE_MAP_READ_ONLY && slot >= PIN_FIRST) ||
        memcmp(request + 14, gpu_uuid, 16) || s->binding != id || !base)
      return -1;
    for (int i = 0; i < opened; i++) {
      struct session *owner = &sessions[i];
      if (owner->id != id || !owner->root || !owner->objects || !owner->objects->local[slot])
        continue;
      uint64_t length = owner->objects->bytes[slot];
      struct pin_span span = {0};
      if (tag == PIN_MAP_PART) {
        memcpy(&span, data + 30, sizeof span);
        if (!valid_pin_span(slot, length, &span))
          return -1;
        length = span.length;
      }
      bool checkpoint = checkpoint_mapped(slot);
      if (checkpoint ? (tag != RANGE_MAP || !checkpoint_address(slot, base) ||
                        length != checkpoint_bytes(slot))
                     : base < (1ULL << 32))
        return -1;
      bool pool = slot < PIN_FIRST && owner->objects->pooled[slot];
      unsigned next = position(&s->ranges, base + 1);
      if (!next || !length || base % 4096)
        return -1;
      struct interval *range = &s->ranges.items[next - 1];
      if (range->dynamic || range->object || length > range->length ||
          base - range->base > range->length - length ||
          (!pool && length != range->length))
        return -1;
      unsigned entry = position(&s->pool_maps, base);
      if (overlaps(&s->pool_maps, entry, base, length))
        return -1;
      if (pool && !reserve_interval(&s->pool_maps)) {
        *result = RM_NO_MEMORY;
        return 0;
      }
      struct gpu_mapping req = {.base = base,
                                .length = length,
                                .offset = span.offset,
                                .target.count = 1,
                                .target.fd = owner->ctl,
                                .target.client = owner->root,
                                .target.memory = owner->objects->local[slot]};
      _Static_assert(sizeof req == 9264, "UVM 550+ mapping ABI");
      memcpy(req.attributes[0].uuid, gpu_uuid, 16);
      // The pin limits every mapping, including partial page spans. Never
      // rely on a later request to repeat the registration permission.
      bool read_only = tag == RANGE_MAP_READ_ONLY ||
                       (pinned_slot(slot) && owner->objects->pin_read_only[slot - PIN_FIRST]);
      if (checkpoint) {
        req.attributes[0].mapping = 2;
        req.attributes[0].caching = slot == CP_SIGNAL ? 2 : 1;
      } else {
        req.attributes[0].mapping = read_only ? UVM_MAPPING_READ_ONLY : 1;
      }
      if (system_kind(slot) == SYSTEM_SLOT && owner->windows[memory_window(slot)].installed)
        *(volatile uint8_t *)owner->windows[memory_window(slot)].user_ptr =
            owner->windows[memory_window(slot)].saved_byte;
      if (ioctl(s->uvm, 33, &req) < 0)
        return -1;
      if (!req.target.status && pool) {
        insert_interval(&s->pool_maps, entry, (struct interval){
            .base = base, .length = length, .binding = s->binding});
      } else if (!req.target.status)
        range->object = req.target.memory;
      fprintf(stderr, "range map slot=%u status=%x\n", slot, req.target.status);
      *result = req.target.status;
      return 0;
    }
    return -1;
  }
  if ((tag == DYNAMIC_RANGE || tag == RANGE_CREATE || tag == RANGE_FREE) &&
      s->uvm >= 0 && s->binding) {
    uint64_t base;
    uint64_t length = 4096;
    memcpy(&base, data, 8);
    if (tag == RANGE_CREATE) {
      memcpy(&length, data + 8, 8);
      if (!length || length > MAX_RESERVATION_BYTES || length % 4096)
        return -1;
    }
    struct dynamic_range dyn = {.base = base};
    if (tag == DYNAMIC_RANGE) {
      memcpy(&dyn.length, data + 8, 24);
      if (memcmp(dyn.uuid, gpu_uuid, 16))
        return -1;
      length = dyn.length;
      fprintf(stderr, "dynamic range bytes=%zu\n", length);
      if (length != 4096)
        return -1;
      unsigned dynamic = 0;
      for (unsigned i = 0; i < s->ranges.count; i++)
        dynamic += s->ranges.items[i].dynamic;
      if (dynamic >= GPU_CONTEXTS)
        return -1;
    }
    if ((base < (1ULL << 32) &&
         (hopper570 || tag == DYNAMIC_RANGE ||
          (tag == RANGE_CREATE && !checkpoint_range(base, length)))) ||
        base > (1ULL << 47) - length || base % 4096)
      return -1;
    unsigned index = position(&s->ranges, base);
    bool existing = index < s->ranges.count && s->ranges.items[index].base == base;
    uint32_t status = 0x56;
    if (tag != RANGE_FREE && !overlaps(&s->ranges, index, base, length)) {
      if (!reservation_fits(s, length) || !reserve_interval(&s->ranges)) {
        status = RM_NO_MEMORY;
        *result = status;
        return 0;
      }
      // Only a hint. Never replace a live mapping or use a different base.
      void *guard = mmap((void *)base, length, PROT_NONE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      if (guard == (void *)base) {
        struct {
          uint64_t base, size;
          uint32_t status, pad;
        } req = {base, length, 0, 0};
        if (tag == DYNAMIC_RANGE) {
          if (!ioctl(s->uvm, 65, &dyn))
            status = dyn.status;
        } else if (!ioctl(s->uvm, 73, &req))
          status = req.status;
        if (!status) {
          insert_interval(&s->ranges, index, (struct interval){
              .base = base, .length = length, .dynamic = tag == DYNAMIC_RANGE});
          s->reserved_bytes += length;
        }
      }
      if (status && guard != MAP_FAILED)
        munmap(guard, length);
    } else if (tag == RANGE_FREE &&
               semaphore_slot(s->semaphore, base) < GPU_CONTEXTS) {
      unsigned slot = semaphore_slot(s->semaphore, base);
      revoke_buffer(s->semaphore_lease[slot]);
      s->semaphore[slot] = 0;
      status = free_uvm(s->uvm, base, LOCAL_BYTES);
      fprintf(stderr, "UVM semaphore release status=%x\n", status);
    } else if (tag == RANGE_FREE && existing) {
      status = free_uvm(s->uvm, base, s->ranges.items[index].length);
      if (!status) {
        uint64_t size = s->ranges.items[index].length;
        munmap((void *)base, size);
        s->reserved_bytes -= size;
        remove_intervals(&s->pool_maps, position(&s->pool_maps, base),
                         position(&s->pool_maps, base + size));
        remove_intervals(&s->ranges, index, index + 1);
      }
    }
    fprintf(stderr, "range %s status=%x\n",
            tag != RANGE_FREE ? "create" : "free", status);
    *result = status;
    return 0;
  }
  return -1;
}

static unsigned long long memory_requests, memory_kicks, memory_switches;

// A UVM registration alone does not authorize control operations. Require
// confirmation over the control stream, and recheck the live root and
// generation. Neither value is recycled when a session slot is reused.
static struct session *registered_uvm(struct session *owner, uint64_t generation) {
  if (!owner->root || !owner->id || !owner->handles[VA_SLOT] || !generation)
    return NULL;
  for (int i = 0; i < opened; ++i) {
    struct session *u = &sessions[i];
    if (u != owner && u->uvm >= 0 && u->binding == owner->id &&
        u->generation == generation)
      return u;
  }
  return NULL;
}

static struct session *memory_peer(struct session *s) {
  if (!s->generation)
    return registered_uvm(s, s->paired_generation);
  if (!s->binding || s->uvm < 0)
    return NULL;
  for (int i = 0; i < opened; ++i) {
    struct session *owner = &sessions[i];
    if (owner != s && owner->id == s->binding && owner->root &&
        owner->handles[VA_SLOT] && owner->paired_generation == s->generation)
      return owner;
  }
  return NULL;
}

// The socket kick binds the first request to its stream. Drain this
// poll before recycling any session slots. Only a continuation may
// switch to the confirmed partner of the opener.
struct memory_burst {
  struct session *owner;
  unsigned count;
  uint64_t until;
};
struct memory_batch {
  uint32_t pending;
  struct memory_burst lanes[MEMORY_LANES];
};
_Static_assert(MEMORY_LANES < 32, "one bit per lane");
_Static_assert(sizeof(struct memory_box) <= MEMORY_STRIDE, "range slot bounds");

struct memory_binding {
  struct session *owner;
  uint64_t generation;
  bool uvm;
};
static struct memory_binding bindings[MEMORY_LANES];

static int queue_memory(struct memory_batch *batch, struct session *s) {
  unsigned lane = memory_lane(s->binding ? s->binding : s->id);
  if (!counter || (batch->pending & (1U << lane)))
    return -1;
  batch->lanes[lane] = (struct memory_burst){.owner = s};
  batch->pending |= 1U << lane;
  bindings[lane] = (struct memory_binding){
      s, s->generation ? s->generation : s->paired_generation, !!s->generation};
  memory_kicks++;
  return 0;
}

// Only the socket path installs a binding. A doorbell supplies no session
// identity. Slots are stable but reusable, so require the same live pair
// and direction after every idle interval.
static unsigned long long memory_resumes;
static void resume_memory(struct memory_batch *batch) {
  eventfd_t count;
  if (eventfd_read(memoryfd, &count))
    return;
  uint32_t mask = __atomic_exchange_n(
      (uint32_t *)((char *)counter + MEMORY_MASK_OFFSET), 0, __ATOMIC_ACQ_REL);
  mask &= ((1U << MEMORY_LANES) - 1) & ~batch->pending;
  for (; mask; mask &= mask - 1) {
    unsigned lane = __builtin_ctz(mask);
    struct memory_box *box = (void *)((char *)counter + memory_offset(lane));
    unsigned state = __atomic_load_n(&box->state, __ATOMIC_ACQUIRE);
    if (state != MEMORY_POSTED && state != MEMORY_PEER)
      continue;
    struct memory_binding b = bindings[lane];
    struct session *s = b.owner;
    if (!b.generation || !s || b.uvm != !!s->generation ||
        b.generation != (b.uvm ? s->generation : s->paired_generation) ||
        !memory_peer(s)) {
      __atomic_store_n(&box->state, MEMORY_FAILED, __ATOMIC_RELEASE);
      continue;
    }
    batch->lanes[lane] = (struct memory_burst){.owner = s, .count = 1};
    batch->pending |= 1U << lane;
    memory_resumes++;
  }
}
static void serve_memory_notification(void);

// Give each lane one operation per pass. The deadline ends idle waits
// across the batch. Finish outstanding requests even at the deadline.
static uint32_t serve_memory(struct memory_batch *batch, uint32_t *next_id) {
  uint32_t failed = 0;
  uint64_t deadline = nanos() + 200000;
  while (batch->pending) {
    for (uint32_t left = batch->pending; left; left &= left - 1) {
      unsigned lane = __builtin_ctz(left);
      uint32_t bit = 1U << lane;
      struct memory_burst *b = &batch->lanes[lane];
      struct memory_box *box = (void *)((char *)counter + memory_offset(lane));
      unsigned state = __atomic_load_n(&box->state, __ATOMIC_ACQUIRE);
      if (b->count && state == MEMORY_READY) {
        uint64_t now = nanos();
        if (now < b->until && now < deadline)
          continue;
        if (__atomic_compare_exchange_n(&box->state, &state, MEMORY_IDLE, false,
                                        __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
          batch->pending &= ~bit;
          continue;
        }
      }
      struct session *target = NULL;
      if (state == MEMORY_POSTED)
        target = b->owner;
      else if (b->count && state == MEMORY_PEER) {
        target = memory_peer(b->owner);
        memory_switches++;
      }
      uint8_t request[sizeof box->request];
      memcpy(request, box->request, sizeof request);
      atomic_signal_fence(memory_order_acq_rel);
      uint32_t reply[7] = {0};
      int rc = -1;
      if (target) {
        if (request[0] == PIN_REQUEST)
          rc = register_pin(target, -1, request + 1, next_id, reply);
        else
          rc = memory_call(target, request, reply);
      }
      if (rc) {
        failed |= bit;
        batch->pending &= ~bit;
        __atomic_store_n(&box->state, MEMORY_FAILED, __ATOMIC_RELEASE);
        continue;
      }
      memory_requests++;
      if (request[0] == PIN_REQUEST && !reply[0])
        target->lane_pins++;
      if (request[0] == UVM_RANGE_OP && !reply[0])
        target->lane_migrations++;
      memcpy(box->reply, reply, sizeof reply);
      uint64_t now = nanos();
      if (++b->count == 32 || now >= deadline) {
        batch->pending &= ~bit;
        __atomic_store_n(&box->state, MEMORY_IDLE, __ATOMIC_RELEASE);
      } else {
        b->until = now + 12000;
        __atomic_store_n(&box->state, MEMORY_READY, __ATOMIC_RELEASE);
      }
    }
    // Failed sessions must be cleaned up before considering their tokens.
    if (!failed)
      serve_memory_notification();
    if (batch->pending)
      __builtin_ia32_pause();
  }
  return failed;
}

// Each exported control file owns its own RM descriptor in this broker.
// The original CUDA context may release its handle before a receiver opens it.
struct share_entry {
  struct allocation *backing;
  bool pooled;
};
struct share_table {
  uint32_t owner;
  unsigned capacity;
  struct share_entry entries[];
};

static void release_share(struct session *s) {
  if (!s->share)
    return;
  for (unsigned i = 0; i < s->share->capacity; ++i)
    if (s->share->entries[i].backing)
      release_allocation(s->share->entries[i].backing);
  free(s->share);
  s->share = NULL;
}

// Only the descriptor's reference moves on a successful pool update.
// Handles imported earlier continue to own their original allocation.
static void set_share_entry(struct share_entry *entry, struct allocation *a,
                            bool pooled) {
  if (entry->backing != a) {
    if (entry->backing)
      release_allocation(entry->backing);
    hold_allocation(a);
    entry->backing = a;
  }
  entry->pooled = pooled;
}

static uint32_t publish_share(struct session *s, struct session *file,
                              const struct share_request *q, const uint16_t *slots) {
  struct share_table *table = file->share;
  unsigned capacity = table ? table->capacity : q->capacity;
  // NVIDIA 620 reserves twice the GPU budget in 32 MiB pool entries.
  // Neither the device nor the total VA limit can be exceeded.
  if ((table && (q->capacity || table->owner != s->id)) ||
      !capacity || capacity > MAX_RESERVATION_BYTES / (32U << 20) ||
      capacity > device_limit / (16U << 20) || !q->count ||
      q->count > SHARE_EXPORT_MAX ||
      q->index + q->count > capacity)
    return 0x56;
  bool empty = q->count == 1 && slots[0] == PIN_FIRST;
  if (empty && (capacity == 1 || table || q->index))
    return 0x56;
  unsigned added = 0;
  for (unsigned i = 0; !empty && i < q->count; i++) {
    unsigned slot = slots[i];
    if (slot >= PIN_FIRST || !s->objects->backing[slot] ||
        !s->objects->local[slot] || s->objects->imported[slot])
      return 0x56;
    struct share_entry *entry = table ? &table->entries[q->index + i] : NULL;
    if (!entry || !entry->backing) {
      added++;
      continue;
    }
    struct allocation *old = entry->backing;
    // Only the original pool owner can reuse a trimmed slot. A receiver
    // may still hold the old allocation while its replacement is published.
    if (capacity == 1 || !entry->pooled || !s->objects->pooled[slot] ||
        (old != s->objects->backing[slot] && s->objects->backing[old->source_slot] == old))
      return 0x56;
  }
  if (added > PIN_FIRST - live_handles)
    return RM_NO_MEMORY;
  if (!table) {
    table = calloc(1, sizeof(*table) + capacity * sizeof(struct share_entry));
    if (!table)
      return RM_NO_MEMORY;
    table->capacity = capacity;
    table->owner = s->id;
  }
  struct share_export params = {.fd = file->ctl,
                                .device = s->handles[DEVICE_SLOT],
                                .capacity = q->capacity,
                                .count = q->count,
                                .index = q->index};
  for (unsigned i = 0; !empty && i < q->count; i++)
    params.objects[i] = s->objects->local[slots[i]];
  uint32_t status = object_status(s->ctl, s->root, s->root, SHARE_EXPORT,
                                  &params, sizeof params);
  if (status) {
    if (!file->share)
      free(table);
    return status;
  }
  file->share = table;
  for (unsigned i = 0; !empty && i < q->count; i++) {
    struct share_entry *entry = &table->entries[q->index + i];
    set_share_entry(entry, s->objects->backing[slots[i]], s->objects->pooled[slots[i]]);
  }
  return 0;
}

static int share_request(struct session *s, int client, bool first,
                         uint32_t *next_id) {
  struct share_request q;
  struct share_reply replies[SHARE_IMPORT_MAX] = {{.status = 0x56}};
  unsigned count = 1;
  if (recv(client, (uint8_t *)&q + 1, sizeof q - 1, MSG_WAITALL) != sizeof q - 1)
    return -1;
  if (q.op == SHARE_ATTACH) {
    uint32_t ids[32] = {assigned.id};
    if (first && q.id == assigned.id && *next_id < 0x80000000U &&
        !ioctl(s->ctl, _IOWR('F', 212, uint32_t[32]), ids)) {
      s->share_id = (*next_id)++;
      replies[0].value = s->share_id;
      replies[0].status = 0;
    }
    goto done;
  }
  if (q.op == SHARE_COMPARE) {
    // The broker already tracks the physical backing of every live alias.
    if (s->root && s->objects && q.slot < PIN_FIRST && q.index < PIN_FIRST &&
        s->objects->backing[q.slot] && s->objects->backing[q.index]) {
      replies[0].status = 0;
      replies[0].value = s->objects->backing[q.slot] == s->objects->backing[q.index];
    }
    return send(client, replies, sizeof(*replies), MSG_NOSIGNAL) ==
                   sizeof(*replies) ? 0 : -1;
  }
  if (q.op == SHARE_SURFACE) {
    if (!s->root || !s->objects || q.slot >= PIN_FIRST ||
        !s->objects->imported[q.slot] || !s->objects->local[q.slot])
      return -1;
    uint32_t values[6] = {7, 0, 1, 0, 9, 0};
    uint64_t args[2] = {3, (uintptr_t)values};
    uint32_t status = object_status(s->ctl, s->root, s->objects->local[q.slot],
                                    SHARE_SURFACE_INFO, args, sizeof args);
    uint32_t result[4] = {status, values[1], values[3], values[5]};
    return send(client, result, sizeof result, MSG_NOSIGNAL) == sizeof result ? 0 : -1;
  }
  if ((q.op != SHARE_PUBLISH && q.op != SHARE_RECEIVE) || !q.count ||
      q.count > (q.op == SHARE_RECEIVE ? SHARE_IMPORT_MAX : SHARE_EXPORT_MAX))
    return -1;
  uint16_t slots[SHARE_EXPORT_MAX];
  size_t bytes = q.count * sizeof(*slots);
  if (recv(client, slots, bytes, MSG_WAITALL) != (ssize_t)bytes)
    return -1;
  if (q.op == SHARE_RECEIVE)
    count = q.count;
  struct session *file = NULL;
  if (!q.id || !s->root || !s->id || !s->objects || !s->handles[DEVICE_SLOT])
    goto done;
  for (int i = 0; i < opened; i++)
    if (sessions[i].share_id == q.id) {
      file = &sessions[i];
      break;
    }
  if (!file)
    goto done;
  if (q.op == SHARE_PUBLISH) {
    replies[0].status = publish_share(s, file, &q, slots);
    goto done;
  }
  if (q.capacity || !file->share || q.index + count > file->share->capacity)
    goto done;
  // All destination slots must be vacant and distinct before the RM call.
  for (unsigned i = 0; i < count; i++)
    if (slots[i] >= PIN_FIRST || (i && slots[i] <= slots[i - 1]) ||
        s->objects->local[slots[i]] || !file->share->entries[q.index + i].backing)
      goto done;
  if (count > PIN_FIRST - live_handles) {
    replies[0].status = RM_NO_MEMORY;
    goto done;
  }
  struct share_import params = {.fd = file->ctl,
                                .parent = s->handles[DEVICE_SLOT],
                                .count = count,
                                .index = q.index};
  replies[0].status = object_status(s->ctl, s->root, s->root, SHARE_IMPORT,
                                    &params, sizeof params);
  if (!replies[0].status) {
    if (params.count != count)
      return -1;
    for (unsigned i = 0; i < count; i++)
      if (!params.objects[i])
        return -1;
    for (unsigned i = 0; i < count; i++) {
      unsigned slot = slots[i];
      struct share_entry *entry = &file->share->entries[q.index + i];
      s->objects->local[slot] = params.objects[i];
      s->objects->bytes[slot] = entry->backing->bytes;
      s->objects->imported[slot] = true;
      s->objects->pooled[slot] = entry->pooled;
      retain_allocation(s, slot, entry->backing);
      replies[i].bytes = entry->backing->bytes;
      replies[i].value = params.types[i];
    }
  }
done:
  if (count > 1 && !replies[0].status)
    fprintf(stderr, "pool import index=%u count=%u\n", q.index, count);
  fprintf(stderr, "share op=%u status=%x index=%u bytes=%llu\n",
          q.op, replies[0].status, q.index, replies[0].bytes);
  size_t length = count * sizeof(*replies);
  return send(client, replies, length, MSG_NOSIGNAL) == (ssize_t)length ? 0 : -1;
}
// The broker serializes control requests and teardown. Discard the
// candidate lists before either can change a root or UVM binding.
static bool candidates_valid;
static bool group_ready(struct session *s, int group) {
  if (!s->windows || !s->handles[group])
    return false;
  for (int j = 0; j < opened; j++) {
    struct session *uvm = &sessions[j];
    if (!s->id || uvm->binding != s->id || uvm->uvm < 0)
      continue;
    int attached = 0, valid = 1;
    for (int k = 0; k < CHANNEL_COUNT; k++) {
      int slot = channel_slot(k);
      if (group_for(k) != group || !s->handles[slot])
        continue;
      if (!s->handles[slot + (slot_kind(group) == GROUP_SLOT ? 1 : 2)] ||
          uvm->registrations[k].root != s->root ||
          uvm->registrations[k].channel != s->handles[slot] ||
          !s->windows[memory_window(notifier_buffer(k))].installed)
        valid = 0;
      attached++;
    }
    if (attached && valid)
      return true;
  }
  return false;
}

static int answer(struct session *s, int client, uint32_t *next_id) {
  candidates_valid = false;
  if (s->hello_bytes < sizeof smolnv_hello) {
    // A partial preface must never block other sessions in this poll loop.
    unsigned char buf[sizeof smolnv_hello];
    ssize_t n = recv(client, buf, sizeof buf - s->hello_bytes, MSG_DONTWAIT);
    if (n <= 0 || memcmp(buf, smolnv_hello + s->hello_bytes, n))
      return -1;
    s->hello_bytes += n;
    if (s->hello_bytes == sizeof smolnv_hello) {
      memcpy(buf, smolnv_hello, sizeof buf);
      buf[6] = hopper570 ? HOPPER_ECC_PROFILE : 0;
      if (send(client, buf, sizeof buf, MSG_NOSIGNAL) != sizeof buf)
        return -1;
    }
    return 0;
  }
  int fd = s->ctl;
  uint32_t *root = &s->root;
  uint32_t *handles = s->handles;
  int *devices = s->devices;
  uint8_t tag;
  if (recv(client, &tag, 1, 0) != 1)
    return -1;
  bool first = !s->started;
  s->started = true;

  if (tag == END_SESSION && !s->watch_id)
    return CLOSE_AND_ACK;
  if (s->share_id)
    return -1;
  if (tag == SHARE_FD && !s->watch_id)
    return share_request(s, client, first, next_id);
  if (s->watch_id) {
    if (tag != ACK_EVENT || !s->pending)
      return -1;
    s->pending = false;
    return 0;
  }
  if (tag == WATCH_EVENT && first) {
    uint8_t payload[5];
    if (recv(client, payload, sizeof payload, MSG_WAITALL) != sizeof payload ||
        payload[0] >= GPU_FDS)
      return -1;
    s->watch_device = payload[0];
    memcpy(&s->watch_id, payload + 1, 4);
    for (int i = 0; i < opened; i++) {
      if (sessions[i].id == s->watch_id) {
        s->watch_owner = &sessions[i];
        break;
      }
    }
    uint8_t ok = event_fd(s) >= 0;
    fprintf(stderr, "event watcher bound=%u\n", ok);
    return ok && send(client, &ok, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }
  uint16_t ordinal = 0;
  if (channel_op(tag) &&
      (recv(client, &ordinal, 2, MSG_WAITALL) != 2 || ordinal >= CHANNEL_COUNT))
    return -1;
  uint8_t ctx = ordinal / CONTEXT_CHANNELS;
  if (context_op(tag) && (recv(client, &ctx, 1, 0) != 1 || ctx >= GPU_CONTEXTS))
    return -1;
  int shift = channel_slot(ordinal) - CHANNEL_SLOT;
  if (tag == 'g') {
    uint8_t slot = 0;
    for (int i = 0; i < GPU_FDS; i++)
      if (!devices[i]) {
        int gpu = open(assigned.node, O_RDWR | O_CLOEXEC);
        if (gpu < 0)
          break;
        if (ioctl(gpu, _IOWR('F', 201, int), &fd)) {
          close(gpu);
          break;
        }
        devices[i] = gpu + 1;
        s->active++;
        slot = i + 1;
        break;
      }
    return send(client, &slot, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }
  if (tag == CLOSE_GPU) {
    uint8_t index;
    if (recv(client, &index, 1, 0) != 1 || index >= GPU_FDS || !devices[index])
      return -1;
    unsigned char ok = close(devices[index] - 1) == 0;
    devices[index] = 0;
    s->events[index] = false;
    s->active--;
    return send(client, &ok, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }
  if (tag == 'M' && s->uvm >= 0 && s->secondary < 0) {
    struct {
      int32_t fd;
      uint32_t status;
    } mm = {.fd = s->uvm};
    s->secondary = open("/dev/nvidia-uvm", O_RDWR | O_CLOEXEC);
    if (s->secondary < 0 || ioctl(s->secondary, 75, &mm) < 0)
      return -1;
    fprintf(stderr, "UVM MM status=%u\n", mm.status);
    // Match nvproxy for the first MM init when the broker enabled sharing.
    if (s->multiprocess && mm.status == 0x10006)
      mm.status = 0;
    if (mm.status) {
      close(s->secondary);
      s->secondary = -1;
    }
    return send(client, &mm.status, sizeof mm.status, MSG_NOSIGNAL) ==
                   sizeof mm.status
               ? 0
               : -1;
  }
  if (tag == 'Z' && s->secondary >= 0) {
    unsigned char ok = close(s->secondary) == 0;
    s->secondary = -1;
    return send(client, &ok, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }
  if (tag == OPEN_COMPLETE_TAG) {
    uint32_t result[2] = {0};
    if (s->gpu_session < 0)
      s->gpu_session = open(assigned.node, O_RDWR | O_CLOEXEC);
    if (s->gpu_session < 0 ||
        ioctl(s->gpu_session, _IOWR('F', 218, uint32_t[2]), result) < 0)
      return -1;
    return send(client, result, sizeof result, MSG_NOSIGNAL) == sizeof result
               ? 0
               : -1;
  }
  if (tag == 'U') {
    struct {
      uint64_t flags;
      uint32_t status, pad;
    } init = {0};
    s->multiprocess = bridge_listener >= 0 || bridge_fd >= 0;
    if (s->multiprocess)
      init.flags = 2;
    if (s->gpu_session < 0)
      s->gpu_session = open(assigned.node, O_RDWR | O_CLOEXEC);
    if (s->gpu_session < 0)
      return -1;
    if (s->uvm < 0)
      s->uvm = open("/dev/nvidia-uvm", O_RDWR | O_CLOEXEC);
    if (s->uvm < 0 || ioctl(s->uvm, 0x30000001, &init) < 0)
      return -1;
    fprintf(stderr, "UVM init status=%u\n", init.status);
    return send(client, &init.status, sizeof init.status, MSG_NOSIGNAL) ==
                   sizeof init.status
               ? 0
               : -1;
  }
  if (tag == UVM_BIND_CHANNEL || tag == UVM_DROP_CHANNEL)
    return bind_channel(s, client, tag == UVM_BIND_CHANNEL);
  if (tag == MAP_MANAGED && s->multiprocess && s->uvm >= 0 && s->binding &&
      bridge_fd >= 0)
    return map_managed(s, client);
  if ((tag == DROP_MANAGED || tag == DROP_MANAGED_HIGH) && s->uvm >= 0) {
    uint8_t low, ok = 1;
    _Static_assert(MANAGED_SLOTS == 512, "two banks of 256 managed slots");
    if (recv(client, &low, 1, 0) != 1)
      return -1;
    unsigned slot = low + (tag == DROP_MANAGED_HIGH ? 256U : 0U);
    if (managed[slot].owner != s)
      return -1;
    drop_managed(slot);
    return send(client, &ok, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }
  if (tag == SEMAPHORE_ALLOC && s->multiprocess && s->uvm >= 0 && s->binding &&
      bridge_fd >= 0) {
    unsigned slot = semaphore_slot(s->semaphore, 0);
    if (slot == GPU_CONTEXTS)
      return -1;
    struct semaphore_pool req = {.length = LOCAL_BYTES, .count = 1};
    if (recv(client, &req.base, 8, MSG_WAITALL) != 8 ||
        recv(client, req.attributes[0].uuid, 16, MSG_WAITALL) != 16 ||
        memcmp(req.attributes[0].uuid, gpu_uuid, 16) ||
        req.base < (1ULL << 32) || req.base > (1ULL << 47) - LOCAL_BYTES ||
        req.base % 4096 || semaphore_slot(s->semaphore, req.base) < GPU_CONTEXTS)
      return -1;
    req.attributes[0].mapping = req.attributes[0].caching = 1;
    if (ioctl(s->uvm, 68, &req) < 0)
      return -1;
    fprintf(stderr, "UVM semaphore allocation status=%x\n", req.status);
    struct window_result result = {.status = req.status};
    if (!req.status) {
      int lease =
          publish_buffer(s->uvm, (void *)req.base, SEMAPHORE_WINDOW, &result, false);
      if (lease < 0)
        return -1;
      s->semaphore_lease[slot] = lease;
      s->semaphore[slot] = req.base;
    }
    return send(client, &result, sizeof result, MSG_NOSIGNAL) == sizeof result
               ? 0 : -1;
  }
  if (tag == UVM_RANGE_OP) {
    uint8_t msg[57];
    uint32_t status;
    if (s->uvm < 0 || !s->binding ||
        recv(client, msg, 37, MSG_WAITALL) != 37 ||
        (msg[0] == 51 && recv(client, msg + 37, 20, MSG_WAITALL) != 20) ||
        range_op(s, msg, &status))
      return -1;
    return send(client, &status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if (tag == MEMORY_PAIR && s->root && s->id && !s->binding) {
    uint64_t generation;
    if (recv(client, &generation, sizeof generation, MSG_WAITALL) != sizeof generation)
      return -1;
    uint8_t ok = s->pending_generation == generation &&
                 registered_uvm(s, generation) != NULL;
    if (ok) {
      s->pending_generation = 0;
      s->paired_generation = generation;
    }
    return send(client, &ok, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }
  if (!first && tag == MEMORY_KICK)
    return QUEUE_MEMORY;
  unsigned size = memory_size(tag);
  if (size) {
    struct memory_box box = {.request = {tag}};
    if (recv(client, box.request + 1, size - 1, MSG_WAITALL) != size - 1 ||
        memory_call(s, box.request, box.reply))
      return -1;
    ssize_t bytes = memory_reply_size(tag);
    return send(client, box.reply, bytes, MSG_NOSIGNAL) == bytes ? 0 : -1;
  }
  if (tag == REGISTER_VA_TAG && s->uvm >= 0) {
    struct {
      uint8_t uuid[16];
      uint32_t id;
    } binding;
    if (recv(client, &binding, sizeof binding, MSG_WAITALL) != sizeof binding ||
        memcmp(binding.uuid, gpu_uuid, sizeof gpu_uuid) || !binding.id)
      return -1;
    // Resolve the live root only within this broker. Never accept host FDs
    // or RM handles from the socket.
    for (int i = 0; i < opened; i++) {
      struct session *owner = &sessions[i];
      if (owner->id != binding.id || !owner->root || !owner->handles[VA_SLOT] ||
          owner == s)
        continue;
      struct {
        uint8_t uuid[16];
        int32_t ctl;
        uint32_t root, va, status;
      } req = {.ctl = owner->ctl,
               .root = owner->root,
               .va = owner->handles[VA_SLOT]};
      memcpy(req.uuid, gpu_uuid, 16);
      if (ioctl(s->uvm, 25, &req) < 0)
        return -1;
      if (!req.status) {
        if (last_generation == UINT64_MAX)
          return -1;
        s->generation = ++last_generation;
        s->binding = binding.id;
        owner->pending_generation = s->generation;
      }
      fprintf(stderr, "UVM address space registration status=%x\n", req.status);
      uint8_t reply[12] = {0};
      memcpy(reply, &req.status, 4);
      if (!req.status)
        memcpy(reply + 4, &s->generation, 8);
      return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply ? 0 : -1;
    }
    return -1;
  }
  if (tag == UNREGISTER_VA_TAG && s->uvm >= 0) {
    uint32_t req[5] = {};
    if (recv(client, req, 16, MSG_WAITALL) != 16 || memcmp(req, gpu_uuid, 16) ||
        ioctl(s->uvm, 26, req) < 0)
      return -1;
    if (!req[4]) {
      for (int i = 0; i < CHANNEL_COUNT; i++)
        unbind_range(s, i);
      s->binding = 0;
      s->generation = 0;
    }
    fprintf(stderr, "UVM address space release status=%x\n", req[4]);
    return send(client, &req[4], 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if ((tag == REGISTER_GPU_TAG || tag == UNREGISTER_GPU_TAG) && s->uvm >= 0) {
    struct {
      uint8_t uuid[16];
      uint32_t numa;
      int32_t node, ctl;
      uint32_t client, partition, status;
    } req = {.ctl = -1};
    if (recv(client, req.uuid, sizeof req.uuid, MSG_WAITALL) !=
            sizeof req.uuid ||
        memcmp(req.uuid, gpu_uuid, sizeof gpu_uuid))
      return -1;
    uint32_t status;
    if (tag == REGISTER_GPU_TAG) {
      if (ioctl(s->uvm, 37, &req) < 0)
        return -1;
      status = req.status;
    } else {
      uint32_t release[5] = {0};
      memcpy(release, gpu_uuid, sizeof gpu_uuid);
      if (ioctl(s->uvm, 38, release) < 0)
        return -1;
      status = release[4];
    }
    fprintf(stderr, "UVM %s status=%x\n",
            tag == REGISTER_GPU_TAG ? "register" : "unregister", status);
    return send(client, &status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if (tag == 'X' && s->uvm >= 0) {
    unsigned char ok = ioctl(s->uvm, 0x30000002, 0) == 0;
    return send(client, &ok, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }
  if (*root && handles[CHANNEL_SLOT + shift] &&
      (tag == COMPUTE_ID_TAG || tag == COPY_ID_TAG)) {
    uint32_t obj = handles[shift +
                           (tag == COMPUTE_ID_TAG ? COMPUTE_SLOT : COPY_SLOT)],
             args[4] = {obj};
    if (!obj)
      return -1;
    int rc = object_control(fd, *root, handles[CHANNEL_SLOT + shift],
                            ENGINE_ID_CMD, args, sizeof args);
    args[0] = rc ? 0x56 : 0;
    fprintf(stderr, "channel engine query status=%x\n", args[0]);
    return send(client, args, sizeof args, MSG_NOSIGNAL) == sizeof args ? 0
                                                                        : -1;
  }
  if (*root && handles[CHANNEL_SLOT + shift] && handles[SUBDEVICE_SLOT] &&
      (tag == WORK_TOKEN_TAG || tag == CTX_BYTES_TAG)) {
    uint32_t reply[3] = {0};
    if (tag == WORK_TOKEN_TAG) {
      reply[0] = object_control(fd, *root, handles[CHANNEL_SLOT + shift],
                                WORK_TOKEN_CMD, reply + 1, 4)
                     ? 0x56
                     : 0;
      s->issued[ordinal] = reply[0] == 0;
      if (s->issued[ordinal] && s->issued_end <= ordinal)
        s->issued_end = ordinal + 1;
      s->tokens[ordinal] = reply[1];
    } else {
      struct {
        uint32_t channel, pad;
        uint64_t bytes;
      } query = {.channel = handles[CHANNEL_SLOT + shift]};
      reply[0] = object_control(fd, *root, handles[SUBDEVICE_SLOT],
                                CTX_BYTES_CMD, &query, sizeof query)
                     ? 0x56
                     : 0;
      memcpy(reply + 1, &query.bytes, 8);
    }
    fprintf(stderr, "channel %s query status=%x\n",
            tag == WORK_TOKEN_TAG ? "token" : "context size", reply[0]);
    return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply ? 0
                                                                           : -1;
  }
  if (tag == CHANNEL_ID_TAG && *root && handles[DEVICE_SLOT] &&
      handles[CHANNEL_SLOT + shift]) {
    uint32_t channel = handles[CHANNEL_SLOT + shift], reply[2] = {0};
    struct channel_list list = {.count = 1,
                                .handles = (uintptr_t)&channel,
                                .ids = (uintptr_t)&reply[1]};
    reply[0] = object_control(fd, *root, handles[DEVICE_SLOT], GET_CHANNEL_ID,
                              &list, sizeof list)
                   ? 0x56
                   : 0;
    fprintf(stderr, "channel ID query status=%x\n", reply[0]);
    return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply ? 0
                                                                           : -1;
  }
  if (tag == EXCEPTION_MASK_TAG && *root && handles[context_slot(ctx, EXCEPTION_SLOT)] &&
      handles[context_slot(ctx, COMPUTE_SLOT)] && handles[context_slot(ctx, EVENT_COMPUTE_3)]) {
    uint32_t mask = 0x3a;
    uint32_t status = object_control(fd, *root, handles[context_slot(ctx, EXCEPTION_SLOT)],
                                     EXCEPTION_MASK_CMD, &mask, sizeof mask)
                          ? 0x56
                          : 0;
    fprintf(stderr, "exception mask status=%x\n", status);
    return send(client, &status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if (tag == CUDA_BOOST_TAG && *root && handles[SUBDEVICE_SLOT]) {
    uint8_t enabled;
    if (recv(client, &enabled, 1, 0) != 1 || enabled > 1)
      return -1;
    if (enabled && (!handles[RESERVE_SLOT] || !handles[LOCAL_VA_SLOT]))
      return -1;
    // Match the CUDA driver's per-client performance hint. RM drops the
    // request on clear or client teardown. No guest flags or duration.
    uint32_t params[2] = {enabled ? CUDA_BOOST_ON : CUDA_BOOST_OFF,
                          enabled ? UINT32_MAX : 0};
    uint32_t status = object_status(fd, *root, handles[SUBDEVICE_SLOT],
                                    CUDA_BOOST_CMD, params, sizeof params);
    fprintf(stderr, "CUDA boost enabled=%u status=%x\n", enabled, status);
    return send(client, &status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if (tag == CUDA_LIMIT_TAG && *root && handles[DEVICE_SLOT]) {
    bool ready = false;
    for (int c = 0; c < GPU_CONTEXTS; c++)
      ready |= handles[context_slot(c, COMPUTE_SLOT)] && s->scheduled[context_slot(c, GROUP_SLOT)];
    if (!ready)
      return -1;
    uint8_t enabled;
    if (recv(client, &enabled, 1, 0) != 1 || enabled > 1)
      return -1;
    uint32_t status = object_control(fd, *root, handles[DEVICE_SLOT],
                                     CUDA_LIMIT_CMD, &enabled, sizeof enabled)
                          ? 0x56
                          : 0;
    fprintf(stderr, "CUDA limit enabled=%u status=%x\n", enabled, status);
    return send(client, &status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if (tag == GROUP_CONFIG_TAG && *root && handles[context_slot(ctx, GROUP_SLOT)] &&
      handles[SUBDEVICE_SLOT]) {
    uint8_t mode;
    if (recv(client, &mode, 1, 0) != 1 || mode > 2)
      return -1;
    uint32_t cfg[8] = {1, handles[context_slot(ctx, GROUP_SLOT)], 0, mode};
    uint64_t slice = 2048;
    int rc = mode == 1 ? object_control(fd, *root, handles[context_slot(ctx, GROUP_SLOT)],
                                        SLICE_CMD, &slice, sizeof slice)
                       : object_control(fd, *root, handles[SUBDEVICE_SLOT],
                                        MODE_CMD, cfg, sizeof cfg);
    uint32_t reply[3] = {rc ? 0x56 : 0, (uint32_t)slice, slice >> 32};
    fprintf(stderr, "group config mode=%u status=%x\n", mode, reply[0]);
    return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply ? 0
                                                                           : -1;
  }
  if (tag == PREEMPT_TAG && *root) {
    uint16_t group;
    if (recv(client, &group, 2, MSG_WAITALL) != 2 || group >= SLOT_COUNT ||
        slot_kind(group) < GROUP_SLOT || slot_kind(group) > COPY_GROUP_C || !handles[group])
      return -1;
    uint32_t cfg[2] = {1, 0};
    uint32_t status =
        object_control(fd, *root, handles[group], PREEMPT_CMD, cfg, sizeof cfg)
            ? 0x56
            : 0;
    fprintf(stderr, "group preempt status=%x\n", status);
    return send(client, &status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if ((tag == SCHEDULE_ON || tag == SCHEDULE_OFF) && *root) {
    uint8_t flags[3] = {tag == SCHEDULE_ON};
    uint16_t group;
    if (recv(client, &group, 2, MSG_WAITALL) != 2 || group >= SLOT_COUNT)
      return -1;
    if (group == channel_slot(CHECKPOINT_CHANNEL)) {
      if (hopper570 || !flags[0] || !handles[group] || !handles[group + 2] ||
          !s->id || !s->windows || !s->windows[memory_window(CP_NOTIFY)].installed)
        return -1;
      for (int j = 0; j < opened; j++) {
        struct session *uvm = &sessions[j];
        if (uvm->binding != s->id || uvm->uvm < 0 ||
            uvm->registrations[CHECKPOINT_CHANNEL].root != *root ||
            uvm->registrations[CHECKPOINT_CHANNEL].channel != handles[group])
          continue;
        uint32_t status = object_control(fd, *root, handles[group], CHECKPOINT_SCHEDULE_CMD,
                                         flags, sizeof flags) ? 0x56 : 0;
        // The checkpoint driver submits with the channel ID directly. Fetch
        // its actual notification token from RM, never from guest input.
        uint32_t token;
        if (!status && object_control(fd, *root, handles[group], WORK_TOKEN_CMD,
                                      &token, sizeof token))
          return -1;
        if (!status) {
          s->checkpoint_scheduled = true;
          s->tokens[CHECKPOINT_CHANNEL] = token;
          s->issued[CHECKPOINT_CHANNEL] = true;
          s->scheduled[group] = true;
          if (s->issued_end <= CHECKPOINT_CHANNEL)
            s->issued_end = CHECKPOINT_CHANNEL + 1;
        }
        return send(client, &status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
      }
      return -1;
    }
    if (slot_kind(group) < GROUP_SLOT || slot_kind(group) > COPY_GROUP_C || !handles[group])
      return -1;
    if (flags[0] && !group_ready(s, group))
      return -1;
    uint32_t status = object_control(fd, *root, handles[group], SCHEDULE_CMD,
                                     flags, hopper570 ? 2 : sizeof flags)
                          ? 0x56
                          : 0;
    if (!status)
      s->scheduled[group] = tag == SCHEDULE_ON;
    fprintf(stderr, "channel group schedule enabled=%d status=%x\n", flags[0],
            status);
    return send(client, &status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if (tag == SYSTEM_CHECK && s->windows && s->windows[local_index(ctx) + 1].installed &&
      *(volatile uint8_t *)s->windows[local_index(ctx) + 1].user_ptr == 0xca) {
    *(volatile uint8_t *)s->windows[local_index(ctx) + 1].user_ptr = 0x53;
    uint8_t verified = 1;
    fprintf(stderr, "smolvm system page write verified\n");
    return send(client, &verified, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }
  handles[ROOT_SLOT] = *root;
  if ((tag >= MMAP_USER_WINDOW && tag <= UNMAP_USER_WINDOW) ||
      tag == UPDATE_USER_WINDOW) {
    uint16_t index;
    if (!s->windows || recv(client, &index, 2, MSG_WAITALL) != 2 || index >= WINDOW_COUNT)
      return -1;
    // The driver can release the root before the final mapping FD.
    if (!s->objects && tag != CLOSE_USER_WINDOW)
      return -1;
    return window_request(s->windows, fd, client, *root, handles, tag, index,
                          s->objects ? s->objects->local : NULL, hopper570);
  }
  uint32_t device = handles[DEVICE_SLOT], subdevice = handles[SUBDEVICE_SLOT];
  if (*root && ((handles[USER_SLOT] && tag == 0xb6) ||
                (handles[BAR1_SLOT] && tag == 0xbd) ||
                (handles[SHARED_SLOT] && tag == SHARED_TYPE_TAG))) {
    uint32_t data[3] = {handles[tag == SHARED_TYPE_TAG ? SHARED_SLOT
                                : tag == 0xbd          ? BAR1_SLOT
                                                       : USER_SLOT],
                        tag == SHARED_TYPE_TAG ? SHARED_FLAGS : USER_TYPE_FLAGS,
                        0};
    int rc = control(fd, *root, 0xd01, data, sizeof data);
    uint32_t reply[2] = {rc ? 0x56 : 0, data[2]};
    fprintf(stderr, "user object address type=%u status=%u\n", reply[1],
            reply[0]);
    return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply ? 0
                                                                           : -1;
  }
  if (tag == PIN_REQUEST) {
    uint32_t status;
    if (register_pin(s, client, NULL, next_id, &status))
      return -1;
    return send(client, &status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if (*root && subdevice && handles[RESERVE_SLOT] &&
      (tag == ACQUIRE_TAG || tag == RELEASE_TAG)) {
    uint32_t status = object_status(
        fd, *root, subdevice,
        tag == ACQUIRE_TAG ? ACQUIRE_COMPUTE : RELEASE_COMPUTE, NULL, 0);
    fprintf(stderr, "compute %s status=%x\n",
            tag == ACQUIRE_TAG ? "acquire" : "release", status);
    return send(client, &status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if (tag == DISCOVERY_GSS_TAG) {
    uint32_t reply[1 + DISCOVERY_GSS_BYTES / 4] = {0x56};
    if (recv(client, reply + 1, DISCOVERY_GSS_BYTES, MSG_WAITALL) !=
        DISCOVERY_GSS_BYTES)
      return -1;
    if (!s->discovery_seen && *root && subdevice && handles[LOCAL_VA_SLOT] &&
        handles[VA_SLOT] && getuid() != 0 && geteuid() != 0) {
      s->discovery_seen = 1;
      if (!object_control(fd, *root, subdevice, DISCOVERY_GSS, reply + 1,
                          DISCOVERY_GSS_BYTES))
        reply[0] = 0;
    }
    fprintf(stderr, "legacy discovery status=%x\n", reply[0]);
    return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply ? 0
                                                                           : -1;
  }
  if (*root && subdevice && tag == FS_TAG) {
    uint8_t req[1 + 2 * FS_MAX];
    uint32_t result[1 + FS_BYTES / 4] = {0};
    if (recv(client, req, sizeof req, MSG_WAITALL) != sizeof req || !req[0] ||
        req[0] > FS_MAX)
      return -1;
    result[1] = req[0];
    for (int j = 0; j < req[0]; j++) {
      unsigned kind = req[1 + j * 2], id = req[2 + j * 2];
      if (!fs_kind(kind) || id >= 32 || (fs_kind(kind) == 1 && id))
        return -1;
      result[3 + j * 5] = kind;
      result[5 + j * 5] = id;
    }
    result[0] =
        object_control(fd, *root, subdevice, GR_FS_INFO, result + 1, FS_BYTES)
            ? 0x56
            : 0;
    fprintf(stderr, "graphics queries=%u status=%u\n", req[0], result[0]);
    return send(client, result, sizeof result, MSG_NOSIGNAL) == sizeof result
               ? 0
               : -1;
  }
  if (*root && subdevice && (tag == CE_PCE_TAG || tag == CE_SHIM_TAG)) {
    uint32_t answer[4] = {0x56};
    if (recv(client, answer + 1, 4, MSG_WAITALL) != 4)
      return -1;
    for (uint32_t i = 1; i <= s->engines[0]; i++) {
      if (s->engines[i] != answer[1])
        continue;
      int mask = tag == CE_PCE_TAG;
      if (!object_control(fd, *root, subdevice,
                          mask ? CE_PCE_MASK : CE_SHIM_INFO, answer + 1,
                          mask ? 8 : 12))
        answer[0] = 0;
      break;
    }
    fprintf(stderr, "copy engine %x status=%x\n", answer[1], answer[0]);
    return send(client, answer, sizeof answer, MSG_NOSIGNAL) == sizeof answer
               ? 0
               : -1;
  }
  if (*root && subdevice && (tag == 0x90 || tag == 0xa0)) {
    uint8_t index;
    if (recv(client, &index, 1, 0) != 1 || index >= GPU_FDS)
      return -1;
    int gpu = devices[index] - 1;
    if (gpu < 0)
      return -1;
    uint32_t args[4] = {*root, subdevice, gpu, 0};
    if (ioctl(gpu,
              tag < 0xa0 ? _IOWR('F', 206, uint32_t[4])
                         : _IOWR('F', 207, uint32_t[4]),
              args) < 0)
      return -1;
    if (!args[3]) {
      if (tag < 0xa0)
        s->events[index] = true;
      else
        s->events[index] = false;
    }
    return send(client, &args[3], 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if (*root && subdevice &&
      (tag == GPC_TAG || (tag >= TPC_BASE && tag < TPC_BASE + 32))) {
    int tpc = tag != GPC_TAG;
    struct {
      uint64_t route[2];
      uint32_t gpc, mask;
    } args = {.gpc = tpc ? tag - TPC_BASE : 0};
    int rc =
        object_control(fd, *root, subdevice, tpc ? GR_TPC_MASK : GR_GPC_MASK,
                       &args, sizeof args);
    uint32_t reply[2] = {rc ? 0x56 : 0, tpc ? args.mask : args.gpc};
    fprintf(stderr, "topology tag=%x status=%u mask=%x\n", tag, reply[0],
            reply[1]);
    return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply ? 0
                                                                           : -1;
  }
  if (*root && subdevice && tag == 'q') {
    uint32_t data[29] = {0, 1};
    data[0] = object_control(fd, *root, subdevice, 0x2080182a, data + 1, 112)
                  ? 0x56
                  : 0;
    return send(client, data, sizeof data, MSG_NOSIGNAL) == sizeof data ? 0
                                                                        : -1;
  }
  if (*root && subdevice && tag == TIMER_SAMPLE_TAG) {
    uint8_t query[2];
    uint32_t reply[1 + TIMER_SAMPLE_BYTES / 4] = {0};
    if (recv(client, query, 2, MSG_WAITALL) != 2 ||
        !valid_timer_request(query[0], query[1]))
      return -1;
    memcpy(reply + 1, query, 2);
    reply[0] = object_control(fd, *root, subdevice, TIMER_SAMPLE_CMD, reply + 1,
                              TIMER_SAMPLE_BYTES)
                   ? 0x56
                   : 0;
    return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply ? 0
                                                                           : -1;
  }
  if (*root && subdevice && (tag == 'w' || tag == 'x')) {
    uint32_t values[68] = {0, 0, tag == 'w' ? 2 : 0, 256};
    values[0] =
        object_control(fd, *root, subdevice, 0x2080014a, values + 1, 268) ? 0x56
                                                                          : 0;
    return send(client, values, sizeof values, MSG_NOSIGNAL) == sizeof values
               ? 0
               : -1;
  }
  if (tag == MONITOR_TAG && *root && subdevice) {
    uint8_t idx;
    if (recv(client, &idx, 1, 0) != 1 ||
        idx >= sizeof monitoring / sizeof *monitoring)
      return -1;
    const struct monitor_query *q = monitoring + idx;
    uint32_t target = handles[monitor_slot(q)];
    if (!target)
      return -1;
    utilization_reads += utilization_sample(q);
    state_reads += q->cmd == PSTATE_CMD;
    size_t len = sizeof(uint32_t) + q->size;
    uint32_t *reply = calloc(1, len);
    if (!reply)
      return -1;
    size_t prefix = q->size < sizeof q->input ? q->size : sizeof q->input;
    memcpy(reply + 1, q->input, prefix);
    reply[0] = object_status(fd, *root, target, q->cmd, reply + 1, q->size);
    ssize_t sent = send(client, reply, len, MSG_NOSIGNAL);
    free(reply);
    return sent == (ssize_t)len ? 0 : -1;
  }
  unsigned query = tag;
  if (tag == R570_QUERY) {
    if (!hopper570)
      return -1;
    uint8_t sub;
    if (recv(client, &sub, 1, 0) != 1)
      return -1;
    query = R570(sub);
    if (query == R570_ERROR_STATUS) {
      uint32_t reply[5] = {0};
      if (error_status(s, reply))
        return -1;
      return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply
                 ? 0
                 : -1;
    }
    if (query == R570_MASTER_MASKS) {
      // Only query the interrupt masks. Release the master before replying.
      s->error_mask = 0;
      uint32_t reply[3] = {0x56};
      if (!*root || !subdevice)
        return -1;
      struct {
        uint32_t client, parent, object, cls;
        uint64_t args, rights;
        uint32_t size, flags, status, pad;
      } req = {.client = *root, .parent = subdevice, .cls = MASTER_CLASS};
      if (ioctl(fd, _IOWR('F', 0x2b, uint32_t[12]), &req) < 0 || req.status)
        return -1;
      if (!object_control(fd, *root, req.object, MASTER_MASK_CMD, reply + 1,
                          8)) {
        reply[0] = 0;
        s->error_mask = reply[1] | reply[2];
      }
      uint32_t release[4] = {*root, 0, req.object, 0};
      if (ioctl(fd, _IOWR('F', 0x29, uint32_t[4]), release) < 0 || release[3])
        return -1;
      return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply
                 ? 0
                 : -1;
    }
    if (sub == 23 || sub == 24) {
      // R570 UVM range groups are scoped to the UVM file. Only accept
      // IDs returned by this session. Closing the file releases the rest.
      struct { uint64_t id; uint32_t status, pad; } group = {0};
      if (s->uvm < 0 || (sub == 24 &&
          (recv(client, &group.id, 8, MSG_WAITALL) != 8 || !group.id)))
        return -1;
      size_t slot = 0;
      while (slot < 64 && s->range_groups[slot] != group.id)
        slot++;
      if (slot == 64)
        group.status = sub == 23 ? RM_NO_MEMORY : 0x56;
      else if (ioctl(s->uvm, sub, &group) < 0)
        return -1;
      if (!group.status)
        s->range_groups[slot] = sub == 23 ? group.id : 0;
      return send(client, &group, 12, MSG_NOSIGNAL) == 12 ? 0 : -1;
    }
  }
  for (size_t i = 0;
       *root && subdevice && i < sizeof info_queries / sizeof info_queries[0];
       i++) {
    if (query != info_queries[i].tag)
      continue;
    uint8_t request[129];
    uint32_t values[258] = {0};
    uint32_t cap = info_queries[i].capacity, len = cap * 8 + 4;
    if (recv(client, request, sizeof request, MSG_WAITALL) != sizeof request ||
        cap > 128 || !request[0] || request[0] > cap)
      return -1;
    values[1] = request[0];
    for (int j = 0; j < request[0]; j++) {
      if (request[j + 1] >= cap ||
          (tag == 'v' && !bus_read_index(request[j + 1])))
        return -1;
      values[2 + 2 * j] = request[j + 1];
    }
    if (tag == '6' || tag == BIOS_VERSION_TAG) {
      // Build the indirect list and default route entirely in broker memory.
      uint64_t args[4] = {request[0], (uintptr_t)(values + 2), 0, 0};
      values[0] = object_control(fd, *root, subdevice, info_queries[i].cmd,
                                 args, tag == BIOS_VERSION_TAG ? 16 : sizeof args)
                      ? 0x56
                      : 0;
      if (tag == '6')
        fprintf(stderr, "graphics info count=%u status=%u\n", request[0],
                values[0]);
    } else {
      values[0] = object_control(fd, *root, subdevice, info_queries[i].cmd,
                                 values + 1, len)
                      ? 0x56
                      : 0;
    }
    if (info_queries[i].cmd == 0x20801303 && !values[0]) {
      for (unsigned j = 0; j < request[0]; ++j) {
        uint32_t *value = &values[3 + 2 * j];
        *value = framebuffer_value(request[j + 1], *value);
      }
    }
    return send(client, values, len + 4, MSG_NOSIGNAL) == len + 4 ? 0 : -1;
  }
  for (size_t i = 0;
       *root && i < sizeof device_queries / sizeof device_queries[0]; i++) {
    if (query != device_queries[i].tag)
      continue;
    uint32_t cmd = device_queries[i].cmd, size = device_queries[i].size;
    uint32_t object = cmd > 0xffffff ? subdevice : device;
    uint32_t result[1 + MAX_QUERY_BYTES / 4] = {0};
    if (!object || size > sizeof result - 4)
      return -1;
    result[0] =
        object_control(fd, *root, object, cmd, result + 1, size) ? 0x56 : 0;
    if (cmd == 0x2080121b && !result[0])
      fprintf(stderr, "SM count=%u TPC count=%u\n", result[(size - 24) / 4 + 1] & 65535,
              result[(size - 24) / 4 + 1] >> 16);
    if (cmd == 0x20800170 && !result[0]) {
      if (result[1] > 84)
        return -1;
      memcpy(s->engines, result + 1, sizeof s->engines);
    }
    if (cmd == 0x20801803) {
      if (result[1] > 8)
        return -1;
      for (int bar = 0; bar < 8; bar++) {
        result[7 + bar * 6] = 0;
        result[8 + bar * 6] = 0;
      }
    }
    return send(client, result, size + 4, MSG_NOSIGNAL) == size + 4 ? 0 : -1;
  }
  for (int idx = 1; *root && idx < CLASS_COUNT; idx++) {
    int slot = idx >= CHANNEL_SLOT ? idx + shift :
               idx >= GROUP_SLOT ? context_slot(ctx, idx) : idx;
    if (tag == rm_classes[idx].release) {
      if (release_windows(s->windows, fd, idx))
        return -1;
      if (!handles[slot])
        return -1;
      uint32_t request[4] = {*root, 0, handles[slot], 0};
      if (ioctl(fd, _IOWR('F', 0x29, uint32_t[4]), request) < 0)
        return -1;
      if (!request[3]) {
        fprintf(stderr, "released class %x\n", rm_classes[idx].cls);
        release_slots(handles, slot);
        if (!handles[VA_SLOT])
          s->pending_generation = s->paired_generation = 0;
        for (int k = 0; k < CHANNEL_COUNT; k++) {
          if (!handles[channel_slot(k)]) {
            s->issued[k] = false;
            if (k == CHECKPOINT_CHANNEL)
              s->scheduled[channel_slot(k)] = false;
          }
          if (!handles[group_for(k)])
            s->scheduled[group_for(k)] = false;
        }
        while (s->issued_end && !s->issued[s->issued_end - 1])
          s->issued_end--;
        if (idx == DEVICE_SLOT) {
          clear_local(s);
        }
        if (!handles[SUBDEVICE_SLOT]) {
          s->engines[0] = 0;
          s->error_mask = 0;
        }
      }
      return send(client, &request[3], 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
    }
    int shared = idx == DEVICE_SLOT && (tag == 's' || tag == SELF_DEVICE);
    if (tag != rm_classes[idx].alloc && !shared)
      continue;
    uint32_t params[32] = {0};
    int alloc_fd = fd;
    if (idx >= EVENT_SLOT && idx <= EVENT_COMPUTE_3) {
      if (idx == EVENT_C && !hopper570) return -1;
      uint8_t index;
      if (recv(client, &index, 1, 0) != 1 || index >= GPU_FDS ||
          !devices[index] || !s->events[index])
        return -1;
      alloc_fd = devices[index] - 1;
      params[0] = *root;
      params[2] = 0x79;
      if (idx >= EVENT_COMPUTE_0 && !handles[context_slot(ctx, EXCEPTION_SLOT)])
        return -1;
      params[3] = event_index(idx, hopper570);
      params[4] = alloc_fd;
    }
    if (idx == EXCEPTION_SLOT) {
      // R620 restore binds the exception object immediately before
      // scheduling. Require the same registered channels as schedule.
      int group = context_slot(ctx, GROUP_SLOT);
      if (!handles[context_slot(ctx, COMPUTE_SLOT)] ||
          (!s->scheduled[group] &&
           (!s->checkpoint_scheduled || !group_ready(s, group))))
        return -1;
      params[1] = *root;
      params[2] = handles[context_slot(ctx, COMPUTE_SLOT)];
    }
    if (idx == RESERVE_SLOT) {
      if (!handles[LOCAL_VA_SLOT])
        return -1;
      reserve_params(params, *root, handles[LOCAL_VA_SLOT]);
    }
    if (idx == CONTEXT_SLOT) {
      if (!handles[VA_SLOT])
        return -1;
      params[0] = handles[VA_SLOT];
      params[1] = 1;
    }
    if (idx >= GROUP_SLOT && idx <= COPY_GROUP_C) {
      if (!hopper570 && idx == COPY_GROUP_C) return -1;
      if (!handles[VA_SLOT])
        return -1;
      params[2] = idx == GROUP_SLOT ? 0 : handles[VA_SLOT];
      params[3] = group_engine(idx, hopper570);
    }

    if (idx == LOCAL_VA_SLOT)
      params[10] = LOCAL_VA_BASE;
    if (idx == VA_SLOT) {
      params[1] = VA_FLAGS;
      params[10] = VA_BASE;
    }
    if (idx == COPY_SLOT && (hopper570 || slot_kind(group_for(ordinal)) != GROUP_SLOT))
      params[1] = copy_engine(ordinal, hopper570);
    if (idx == BAR1_SLOT)
      params[0] = 1;
    if (idx == DEVICE_SLOT) {
      uint32_t info[68] = {0};
      if (lookup_gpu(fd, *root, info) || info[65] != assigned.id ||
          info[66] != assigned.instance || info[67])
        return -1;
      params[0] = assigned.instance;
      if (!s->windows) {
        s->windows = calloc(WINDOW_COUNT, sizeof(*s->windows));
        if (!s->windows)
          return -1;
        for (int i = 0; i < WINDOW_COUNT; i++)
          s->windows[i] =
              (struct window){.index = i, .user_fd = -1, .user_ptr = MAP_FAILED};
      }
      if (!s->objects) {
        s->objects = calloc(1, sizeof(*s->objects));
        if (!s->objects)
          return -1;
      }
    }
    if (shared) {
      params[1] = *root;
      params[12] = tag == 's' ? 2 : 0;
    }
    uint32_t parent = handles[slot_parent(slot)], size = class_bytes(idx, hopper570);
    struct channel_params channel = {0};
    if (ordinal % CONTEXT_CHANNELS == CHECKPOINT_CHANNEL &&
        (ordinal != CHECKPOINT_CHANNEL || hopper570 || idx == COMPUTE_SLOT))
      return -1;
    if (idx == CHANNEL_SLOT && ordinal == CHECKPOINT_CHANNEL) {
      if (!s->objects || !s->windows || !handles[VA_SLOT] ||
          !s->windows[memory_window(CP_NOTIFY)].installed ||
          !s->windows[memory_window(CP_USERD)].installed ||
          !s->windows[memory_window(CP_FIFO)].installed)
        return -1;
      uint64_t base = 0;
      for (int i = 0; i < opened; i++) {
        struct session *binding = &sessions[i];
        if (!s->id || binding->binding != s->id || binding->uvm < 0)
          continue;
        for (unsigned j = 0; j < binding->ranges.count; j++) {
          struct interval *range = &binding->ranges.items[j];
          if (!range->object || range->object != s->objects->local[CP_FIFO] ||
              range->length != LOCAL_BYTES)
            continue;
          if (base) return -1;
          base = range->base;
        }
      }
      if (!base || !s->objects->local[CP_NOTIFY] || !s->objects->local[CP_USERD])
        return -1;
      checkpoint_channel(&channel, s->objects->local[CP_NOTIFY],
                         s->objects->local[CP_USERD], handles[VA_SLOT], base);
    } else if (idx == CHANNEL_SLOT) {
      if (!s->windows || !s->windows[memory_window(notifier_buffer(ordinal))].installed ||
          !s->windows[local_index(ctx) + 1].installed) {
        uint32_t rejected[2] = {0x56, 0};
        return send(client, rejected, sizeof rejected, MSG_NOSIGNAL) ==
                       sizeof rejected
                   ? 0
                   : -1;
      }
      uint32_t buffer = s->windows[local_index(ctx)].unmap.object;
      uint64_t base = 0;
      if (!buffer || !handles[context_slot(ctx, CONTEXT_SLOT)] || !s->objects || !s->objects->local[notifier_buffer(ordinal)])
        return -1;
      for (int i = 0; i < opened; i++) {
        struct session *binding = &sessions[i];
        if (!s->id || binding->binding != s->id || binding->uvm < 0)
          continue;
        for (unsigned j = 0; j < binding->ranges.count; j++) {
          if (binding->ranges.items[j].object != buffer ||
              binding->ranges.items[j].length != LOCAL_BYTES)
            continue;
          if (base)
            return -1;
          base = binding->ranges.items[j].base;
        }
      }
      if (!base)
        return -1;
      channel_profile(&channel, s->objects->local[notifier_buffer(ordinal)], buffer,
                      handles[context_slot(ctx, CONTEXT_SLOT)], base, ordinal, hopper570);
    }
    if (s->active <= 0 || handles[slot] || !parent ||
        (idx != CHANNEL_SLOT && size > sizeof params))
      return -1;
    struct {
      uint32_t client, parent, object, cls;
      uint64_t args, rights;
      uint32_t size, flags, status, pad;
    } request = {.client = *root,
                 .parent = parent,
                 .cls = gpu_class(idx, hopper570),
                 .args = idx == CHANNEL_SLOT ? (uintptr_t)&channel
                         : size              ? (uintptr_t)params
                                             : 0,
                 .size = size};
    if (ioctl(alloc_fd, _IOWR('F', 0x2b, uint32_t[12]), &request) < 0)
      return -1;
    if (!request.status)
      handles[slot] = request.object;
    fprintf(stderr, "allocated class %x status=%x\n", request.cls,
            request.status);
    if (idx == CHANNEL_SLOT) {
      uint32_t reply[2] = {request.status, hopper570 ? channel.hopper.cid : channel.cid};
      return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply
                 ? 0
                 : -1;
    }
    if (idx == CONTEXT_SLOT) {
      uint32_t context_reply[2] = {request.status, params[2]};
      return send(client, context_reply, sizeof context_reply, MSG_NOSIGNAL) ==
                     sizeof context_reply
                 ? 0
                 : -1;
    }
    if (idx == RESERVE_SLOT) {
      uint32_t reply[3] = {request.status, params[22], params[23]};
      return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply
                 ? 0
                 : -1;
    }
    if (idx == VA_SLOT || idx == LOCAL_VA_SLOT) {
      uint32_t reply[3] = {request.status, params[10], params[11]};
      return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply
                 ? 0
                 : -1;
    }
    return send(client, &request.status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if (tag == 'R' && !*root) {
    if (bridge_listener >= 0 && connect_bridge()) return -1;
    // Roots and pinned buffers share a synthetic ID space. Never recycle
    // one, even when the same connection frees and reopens its root.
    if (*next_id >= 0x80000000U)
      return -1;
    // Only NV01_ROOT with default parameters. No host handles on the wire.
    uint32_t request[12] = {0};
    if (ioctl(fd, _IOWR('F', 0x2b, uint32_t[12]), request) < 0 || request[10] ||
        !request[2])
      return -1;
    *root = request[2];
    s->id = (*next_id)++;
    fprintf(stderr, "allocated root client\n");
    return send(client, &s->id, sizeof s->id, MSG_NOSIGNAL) == sizeof s->id
               ? 0
               : -1;
  }
  if (tag == 'F' && *root) {
    if (release_windows(s->windows, fd, ROOT_SLOT))
      return -1;
    uint32_t request[4] = {*root, 0, *root, 0};
    if (ioctl(fd, _IOWR('F', 0x29, uint32_t[4]), request) < 0 || request[3])
      return -1;
    s->pending_generation = s->paired_generation = 0;
    *root = s->engines[0] = s->id = 0;
    s->error_mask = 0;
    clear_local(s);
    release_slots(handles, ROOT_SLOT);
    memset(s->issued, 0, sizeof s->issued);
    s->issued_end = 0;
    memset(s->scheduled, 0, sizeof s->scheduled);
    fprintf(stderr, "freed root client\n");
    unsigned char ok = 1;
    return send(client, &ok, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }
  if ((tag == 'P' || tag == 'Q') && *root) {
    // Only this session's own process. No guest PID, client ID or rights cross.
    struct {
      uint32_t target, mask;
      uint16_t type;
      uint8_t action, pad;
    } policy = {.target = *root,
                .mask = tag == 'P' ? 1 : 4,
                .type = 4,
                .action = tag == 'P' ? 0 : 4};
    if (control(fd, *root, 0xd04, &policy, sizeof policy))
      return -1;
    fprintf(stderr, "set self-only policy\n");
    unsigned char ok = 1;
    return send(client, &ok, 1, MSG_NOSIGNAL) == 1 ? 0 : -1;
  }
  if (*root && tag == SELF_P2P_TAG) {
    uint8_t matrix;
    uint32_t inputs[4];
    if (recv(client, &matrix, 1, 0) != 1 || matrix > 1 ||
        recv(client, inputs, sizeof inputs, MSG_WAITALL) != sizeof inputs)
      return -1;
    // NCCL queries the sole GPU against itself. Rebuild the request from
    // the assigned card, never forwarding another GPU ID or user pointers.
    struct {
      uint32_t status;
      union {
        struct p2p_matrix table;
        struct p2p_caps caps;
      };
    } result = {.status = 0x56};
    uint32_t gpu = assigned.id;
    size_t len = matrix ? sizeof result.table : sizeof result.caps;
    if (matrix && inputs[0] == 1 && inputs[1] <= 1 && inputs[2] == gpu &&
        (!inputs[1] || inputs[3] == gpu)) {
      result.table.count_a = 1;
      result.table.count_b = inputs[1];
      result.table.a[0] = gpu;
      if (inputs[1])
        result.table.b[0] = gpu;
      if (!control(fd, *root, P2P_CAPS_MATRIX, &result.table, len))
        result.status = 0;
    } else if (!matrix && (inputs[0] == 1 || inputs[0] == 2) &&
               inputs[2] == gpu && (inputs[0] == 1 || inputs[3] == gpu)) {
      result.caps.count = inputs[0];
      for (unsigned i = 0; i < inputs[0]; ++i)
        result.caps.ids[i] = gpu;
      if (!control(fd, *root, P2P_CAPS_V2, &result.caps, len))
        result.status = 0;
    }
    fprintf(stderr, "GPU self query matrix=%u count=%u status=%x\n",
            matrix, inputs[0], result.status);
    return send(client, &result, len + 4, MSG_NOSIGNAL) == (ssize_t)(len + 4)
               ? 0 : -1;
  }
  for (size_t i = 0; *root && i < sizeof queries / sizeof queries[0]; i++) {
    if (queries[i].tag != query)
      continue;
    uint32_t data[96] = {0};
    size_t size = queries[i].size;
    if (query_uses_gpu_id(tag))
      data[0] = assigned.id;
    if (control(fd, *root, queries[i].cmd, data, size))
      return -1;
    if (queries[i].cmd == 0x201 || queries[i].cmd == 0x214)
      filter_ids(data, tag == 'I');
    if (tag == 'D')
      data[0] = (data[0] >> assigned.instance) & 1;
    if (tag == 'G' && guest_instances(data, data + 6))
      return -1;
    return send(client, data, size, MSG_NOSIGNAL) == (ssize_t)size ? 0 : -1;
  }
  if (*root && (tag == ASYNC_ATTACH_TAG || tag == WAIT_ATTACH_TAG)) {
    uint32_t gpu_id = assigned.id;
    uint32_t status =
        control(fd, *root, tag == ASYNC_ATTACH_TAG ? 0x289 : 0x290, &gpu_id,
                sizeof gpu_id)
            ? 0x56
            : 0;
    return send(client, &status, 4, MSG_NOSIGNAL) == 4 ? 0 : -1;
  }
  if ((tag == 'J' || tag == 'K') && *root) {
    uint32_t ids[33], reply[2];
    memset(ids, 0xff, sizeof ids);
    ids[0] = assigned.id;
    reply[0] = control(fd, *root, tag == 'J' ? 0x215 : 0x216, ids,
                       tag == 'J' ? 132 : 128)
                   ? 0x56
                   : 0;
    reply[1] = ids[32];
    fprintf(stderr, "single GPU %c status %u\n", tag, reply[0]);
    return send(client, reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply ? 0
                                                                           : -1;
  }
  if ((tag == 'N' || tag == 'Y' || tag == 'W') && *root) {
    if (tag == 'N') {
      uint32_t data[769] = {0}, reply[4] = {0};
      if (control(fd, *root, 0x288, data, sizeof data) || active_device(data, reply))
        return -1;
      return send(client, reply, 16, MSG_NOSIGNAL) == 16 ? 0 : -1;
    }
    uint32_t params[67] = {assigned.id, tag == 'Y' ? 2 : 0};
    if (control(fd, *root, 0x275, params, sizeof params) ||
        (tag == 'Y' && (params[66] != sizeof gpu_uuid ||
                        memcmp(params + 2, gpu_uuid, sizeof gpu_uuid))))
      return -1;
    return send(client, params, sizeof params, MSG_NOSIGNAL) == sizeof params
               ? 0
               : -1;
  }
  if (tag == 'E' && *root) {
    struct {
      uint32_t info[4], tail[4];
      char name[128];
    } result = {0};
    struct {
      uint32_t info[4];
      uint64_t ptr;
      uint32_t tail[4];
    } info = {.info = {assigned.id}, .ptr = (uintptr_t)result.name};
    if (control(fd, *root, 0x202, &info, sizeof info))
      return -1;
    if (guest_instances(info.info, info.tail + 2))
      return -1;
    memcpy(result.info, info.info, sizeof result.info);
    memcpy(result.tail, info.tail, sizeof result.tail);
    return send(client, &result, sizeof result, MSG_NOSIGNAL) == sizeof result
               ? 0
               : -1;
  }
  if (tag == 'T' && *root) {
    // The single-GPU test cannot describe groups spanning physical cards.
    uint32_t groups[561] = {0};
    uint32_t status =
        control(fd, *root, 0xa04, groups, sizeof groups) || groups[0] ? 0x56
                                                                      : 0;
    return send(client, &status, sizeof status, MSG_NOSIGNAL) == sizeof status
               ? 0
               : -1;
  }
  if (tag == 'B' && *root) {
    struct {
      uint32_t size, change, official;
      char text[3][256];
    } reply = {0};
    struct {
      uint32_t size, pad;
      uint64_t ptr[3];
      uint32_t change, official;
    } args = {0};
    if (control(fd, *root, 0x101, &args, sizeof args) || !args.size ||
        args.size > sizeof reply.text[0])
      return -1;
    for (int i = 0; i < 3; i++)
      args.ptr[i] = (uintptr_t)reply.text[i];
    if (control(fd, *root, 0x101, &args, sizeof args) || !args.size ||
        args.size > sizeof reply.text[0])
      return -1;
    reply.size = args.size;
    reply.change = args.change;
    reply.official = args.official;
    fprintf(stderr, "read build version\n");
    return send(client, &reply, sizeof reply, MSG_NOSIGNAL) == sizeof reply
               ? 0
               : -1;
  }
  if (tag == 'V') {
    struct version v = {.cmd = '2'};
    if (ioctl(fd, DRIVER_VERSION, &v) < 0 || v.reply != 1 ||
        !memchr(v.str, 0, sizeof v.str))
      return -1;
    fprintf(stderr, "driver %.63s\n", v.str);
    return send(client, v.str, sizeof v.str, MSG_NOSIGNAL) == sizeof v.str ? 0
                                                                           : -1;
  }
  if (tag == 'C') {
    const uint16_t ids[] = {0x10de, assigned.device,
                            assigned.id & 65535, assigned.id >> 16};
    fprintf(stderr, "card %04x:%04x\n", ids[0], ids[1]);
    return send(client, ids, sizeof ids, MSG_NOSIGNAL) == sizeof ids ? 0 : -1;
  }
  return -1;
}
// Closing a CUDA context can block the single broker for tens of ms.
// Give active memory bursts a chance to finish. Leave END_SESSION on
// the level-triggered socket until cleanup can run. Never delay EOF,
// protocol errors, or the acknowledgement after cleanup.
struct memory_activity {
  uint64_t last;
  uint32_t sole_owner;
};
static bool defer_close(struct session *s, int fd, struct memory_activity active,
                        uint64_t now) {
  uint32_t owner = s->binding ? s->binding : s->id;
  if ((!s->root && s->uvm < 0) || !active.last ||
      (owner && owner == active.sole_owner) || now - active.last >= 8000000)
    return false;
  if (s->close_deadline)
    return now < s->close_deadline;
  uint8_t tag;
  if (recv(fd, &tag, 1, MSG_DONTWAIT | MSG_PEEK) != 1 || tag != END_SESSION)
    return false;
  s->close_deadline = now + 100000000;
  return true;
}

static bool other_channel_live(const struct session *closing) {
  if (!mailbox || notify_fd < 0 || (!closing->root && closing->uvm < 0))
    return false;
  for (int i = 0; i < opened; i++) {
    const struct session *s = &sessions[i];
    if (s != closing && s->root && s->id != closing->binding && s->issued_end)
      return true;
  }
  return false;
}

// One driver close can spend tens of milliseconds releasing channels
// under the RM lock. A live peer may submit at any time. Give it a turn
// between releases. Only use the broker's own live handles. A failed
// release leaves the rest to close(), as in the uncontended case.
static void retire_channels(struct session *s) {
  serve_memory_notification();
  for (int i = CHANNEL_COUNT - 1; i >= 0; --i) {
    if (s->uvm >= 0 && s->registrations[i].channel) {
      if (unregister_channel(s->uvm, s->registrations[i].root,
                             s->registrations[i].channel))
        break;
      serve_memory_notification();
    }
    if (s->root && s->handles[channel_slot(i)]) {
      uint32_t req[4] = {s->root, 0, s->handles[channel_slot(i)], 0};
      if (ioctl(s->ctl, _IOWR('F', 0x29, uint32_t[4]), req) < 0 || req[3])
        break;
      serve_memory_notification();
    }
  }
}

static void cleanup(struct session *s, bool interleave) {
  candidates_valid = false;
  clear_intervals(&s->pool_maps);
  if (s->migrations)
    fprintf(stderr, "managed migrations=%u\n", s->migrations);
  if (s->lane_pins)
    fprintf(stderr, "memory lane pins=%u\n", s->lane_pins);
  if (s->lane_migrations)
    fprintf(stderr, "managed lane migrations=%u\n", s->lane_migrations);
  for (unsigned i = 0; i < MANAGED_SLOTS; ++i)
    if (managed[i].owner == s)
      drop_managed(i);
  if (s->notifications)
    fprintf(stderr, "channel notifications=%u\n", s->notifications);
  for (int c = 0; c < GPU_CONTEXTS; c++)
    if (s->semaphore[c])
      revoke_buffer(s->semaphore_lease[c]);
  if (s->windows) {
    for (int i = 0; i < WINDOW_COUNT; i++)
      close_window(s->ctl, &s->windows[i]);
    free(s->windows);
    s->windows = NULL;
  }
  // Exclude this session from both sides of channel lookup before
  // servicing any other session. No control operations can interleave.
  if (interleave && other_channel_live(s)) {
    s->binding = 0;
    retire_channels(s);
  }
  if (s->secondary >= 0)
    close(s->secondary);
  if (s->uvm >= 0)
    close(s->uvm);
  for (int i = 0; i < CHANNEL_COUNT; i++)
    unbind_range(s, i);
  for (unsigned i = 0; i < s->ranges.count; i++)
    munmap((void *)s->ranges.items[i].base, s->ranges.items[i].length);
  clear_intervals(&s->ranges);
  if (s->gpu_session >= 0)
    close(s->gpu_session);
  for (int i = 0; i < GPU_FDS; i++)
    if (s->devices[i])
      close(s->devices[i] - 1);
  close(s->ctl);
  release_share(s);
  clear_local(s);
  if (s->root)
    fprintf(stderr, "released root client\n");
  *s = (struct session){0};
}

struct submission {
  struct session *owner;
  uint32_t token;
  unsigned count;
  uint64_t deadline;
};
// A missing bit rules out a root. Collisions only cause extra scans.
// answer() and cleanup() invalidate the masks before issued tokens change.
static uint64_t token_bit(uint32_t token) {
  return UINT64_C(1) << ((token * 2654435769U) >> 26);
}
static int notify_channel(uint32_t token, struct submission *batch) {
  struct session *owner = NULL;
  int ordinal = -1;
  static struct session *roots[MAX_SESSIONS], *bindings[MAX_SESSIONS];
  // Cache only which sessions to examine. Ownership, uniqueness, channel
  // state and the driver validation deadline are checked as before.
  static int nr, nb;
  static uint64_t masks[MAX_SESSIONS];
  if (!candidates_valid) {
    nr = nb = 0;
    for (int i = 0; i < opened; i++) {
      struct session *s = &sessions[i];
      if (s->id && s->root && s->windows)
        roots[nr++] = s;
      if (s->binding && s->uvm >= 0)
        bindings[nb++] = s;
    }
    if (nr > 1) {
      for (int i = 0; i < nr; ++i) {
        struct session *s = roots[i];
        uint64_t mask = 0;
        for (int k = 0; k < s->issued_end; ++k)
          if (s->issued[k])
            mask |= token_bit(s->tokens[k]);
        masks[i] = mask;
      }
    }
    candidates_valid = true;
  }
  for (int i = 0; i < nr; i++) {
    if (nr > 1 && !(masks[i] & token_bit(token)))
      continue;
    struct session *s = roots[i];
    if (!s->id || !s->root ||
        !s->windows[1].unmap.object ||
        s->windows[1].unmap.object != s->handles[BAR1_SLOT] ||
        s->windows[1].unmap.client != s->root ||
        s->windows[1].user_ptr == MAP_FAILED)
      continue;
    for (int k = 0; k < s->issued_end; k++) {
      int group = group_for(k), slot = channel_slot(k);
      if (!(k % CONTEXT_CHANNELS) && !s->windows[local_index(k / CONTEXT_CHANNELS)].installed) {
        k += CONTEXT_CHANNELS - 1;
        continue;
      }
      if (!s->issued[k] || s->tokens[k] != token ||
          !s->scheduled[k == CHECKPOINT_CHANNEL ? slot : group] ||
          !s->handles[group] || !s->handles[slot] ||
          !s->handles[slot + (slot_kind(group) == GROUP_SLOT ? 1 : 2)] ||
          !s->windows[memory_window(notifier_buffer(k))].installed)
        continue;
      for (int j = 0; j < nb; j++) {
        struct session *uvm = bindings[j];
        if (uvm->binding == s->id && uvm->uvm >= 0 &&
            uvm->registrations[k].root == s->root &&
            uvm->registrations[k].channel == s->handles[slot]) {
          if (owner)
            return 0;
          owner = s;
          ordinal = k;
        }
      }
    }
  }
  if (!owner)
    return 0;
  // Revalidate with RM on the first notification of a burst and on token
  // changes. Use the driver reply for the store. The guest never selects the
  // address.
  uint32_t live = 0;
  if (batch->owner == owner && batch->token == owner->tokens[ordinal] &&
      batch->count < 32 && nanos() < batch->deadline) {
    live = batch->token;
    batch->count++;
  } else {
    if (object_control(owner->ctl, owner->root,
                       owner->handles[channel_slot(ordinal)],
                       WORK_TOKEN_CMD, &live, sizeof live) ||
        live != owner->tokens[ordinal])
      return 0;
    *batch = (struct submission){owner, live, 1, nanos() + 200000};
  }
  volatile uint8_t *user = owner->windows[1].user_ptr;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  *(volatile uint32_t *)(user + CHANNEL_NOTIFY_OFFSET) = live;
  __atomic_thread_fence(__ATOMIC_SEQ_CST);
  owner->notifications++;
  return 1;
}
// Only this thread services RM operations. A batch ends before any
// other command can modify ownership, UVM registration or scheduling.

// KVM intercepts only the exact value of one previously validated token.
// The eventfd is a counter, so never mix channels. Other token writes take
// the synchronous path. Drain the counter before servicing those writes,
// and unregister it before any control operation can change ownership.
static int fastfd = -1;
static bool unavailable;
static uint32_t fast_token, candidate_token;
static unsigned candidate_count, competing;
enum { HANDOFF_LIMIT = 8 };
static unsigned fast_count, fast_arms, shared_count, direct_count;

// Count validated submissions, including those delivered between mailbox
// wakeups. A counter drain can cross the threshold by up to 32 launches.
// Only the mailbox path may arm KVM, after the counter has been disarmed.
static bool record_candidate(uint32_t token, unsigned count, bool direct) {
  static unsigned mailbox_posts;
  // A busy counter already avoids KVM exits. Register only for streams
  // that repeatedly fall back to the mailbox within three counters'
  // worth of work. Those posts need not be consecutive. Don't accumulate
  // rare misses over a long stream or across a control operation.
  const unsigned window = 3U * COUNTER_LIMIT;
  if (candidate_token != token || !candidate_count ||
      (candidate_count >= window && mailbox_posts < HANDOFF_LIMIT)) {
    candidate_token = token;
    candidate_count = 0;
    mailbox_posts = 0;
  }
  if (!direct && mailbox_posts < HANDOFF_LIMIT)
    mailbox_posts++;
  // An existing registration excludes other channels from the counter.
  unsigned threshold = fastfd < 0 ? window : HANDOFF_LIMIT;
  if (candidate_count < threshold)
    candidate_count += count;
  return !direct && candidate_count >= threshold &&
         (fastfd >= 0 || mailbox_posts >= HANDOFF_LIMIT);
}

static bool mailbox_contended(uint32_t token) {
  return fastfd >= 0 && fast_token != token && ++competing >= HANDOFF_LIMIT;
}

// Allow for a second launch after wakeup. A synchronized graph replay can
// run past the initial window. Extend it only for a recently active channel.
static uint64_t spin_until(uint32_t token, bool extend) {
  static uint64_t last;
  static uint32_t previous;
  uint64_t now = nanos(), gap = now - last;
  bool spaced = last && previous == token && gap >= 28000 && gap <= 160000;
  // Two paced workers can alternate faster than either submits alone.
  // Keep the mailbox awake for the next handoff without retaining any
  // channel validation or extending the idle wait for a lone worker.
  bool handoff = last && previous != token && gap <= 160000;
  last = now;
  previous = token;
  if (spaced && gap >= 64000)
    return now + 128000;
  return now + (extend || spaced || handoff ? 80000 : 28000);
}

static void arm_fast(uint32_t token) {
  if (unavailable)
    return;
  if (fastfd >= 0)
    abort();
  int fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (fd < 0)
    return;
  uint8_t reply;
  if (bridge_send_fd(fd, NOTIFY_ARM, 0) ||
      send(bridge_fd, &token, 4, MSG_NOSIGNAL) != 4 ||
      recv(bridge_fd, &reply, 1, 0) != 1)
    abort();
  if (!reply) {
    unavailable = true;
    close(fd);
    return;
  }
  if (reply != NOTIFY_ARM)
    abort();
  fastfd = fd;
  fast_token = token;
  competing = 0;
  fast_arms++;
}
static bool drain_fast(struct submission *batch) {
  eventfd_t count;
  if (eventfd_read(fastfd, &count)) {
    if (errno == EAGAIN)
      return false;
    abort();
  }
  // Bound a single drain, including the final drain after KVM deassignment.
  if (count > 4096)
    abort();
  for (eventfd_t i = 0; i < count; i++)
    if (!notify_channel(fast_token, batch))
      abort();
  fast_count += count;
  return true;
}
static void stop_fast(void) {
  if (fastfd < 0)
    return;
  uint8_t cmd = NOTIFY_DISARM, reply = 0;
  ssize_t n = send(bridge_fd, &cmd, 1, MSG_NOSIGNAL);
  if (n == 1)
    n = recv(bridge_fd, &reply, 1, 0);
  if (!vmm_exited(n) && (n != 1 || reply != cmd))
    abort();
  // The VMM acknowledges only after KVM has stopped signaling this fd. An
  // exited VMM signals nothing.
  struct submission batch = {0};
  drain_fast(&batch);
  close(fastfd);
  fastfd = -1;
}
// Accept at most 32 increments on a channel already validated by the broker.
// Never use the guest word to select a token, address or session.
static bool drain_counter(struct submission *batch, uint32_t token,
                          uint64_t reset) {
  if (reset && atomic_load(counter) == reset)
    return false;
  uint64_t count = atomic_exchange(counter, reset) - armed_channel(token);
  if (count > COUNTER_LIMIT)
    abort();
  for (unsigned i = 0; i < count; ++i)
    if (!notify_channel(token, batch))
      abort();
  if (fastfd >= 0) {
    shared_count += count;
    fast_count += count;
  } else {
    direct_count += count;
    if (!unavailable && count)
      record_candidate(token, count, true);
  }
  return count != 0;
}
// The broker chooses both tokens from a single uninterrupted burst.
// The shared word controls only the ordering, never the actual tokens.
static uint32_t pair_generation;
static unsigned long long paired_count;

static int pair_length(uint64_t word, uint64_t armed) {
  unsigned bits = word & PAIR_BITS;
  if (!bits || ((word ^ armed) & ~(uint64_t)PAIR_BITS))
    return -1;
  return 31 - __builtin_clz(bits);
}

static uint32_t pair_token(uint64_t tokens, uint64_t word, unsigned remaining) {
  return (word >> (remaining - 1)) & 1 ? tokens >> 32 : (uint32_t)tokens;
}


static bool drain_pair(struct submission *batch, uint64_t tokens, uint64_t armed,
                       uint64_t reset) {
  if (reset && atomic_load(counter) == armed)
    return false;
  uint64_t word = atomic_exchange(counter, reset);
  int length = pair_length(word, armed);
  if (length < 0)
    abort();
  // Consume the oldest bit first, including any leading zeroes.
  for (int i = length; i; --i) {
    uint32_t token = pair_token(tokens, word, i);
    if (!notify_channel(token, batch))
      abort();
    record_candidate(token, 1, true);
  }
  paired_count += length;
  direct_count += length;
  return length != 0;
}
static volatile sig_atomic_t stop;

// Polling an NVIDIA event can consume its readiness. A burst may poll
// only after the current turn has been fully dispatched. Hand its result
// (including the original revents and any error) to the next turn.
struct poll_turn {
  struct pollfd *fds;
  int count, ready;
};

static bool can_continue(struct poll_turn *turn) {
  if (stop || !turn->count || turn->ready)
    return false;
  turn->ready = poll(turn->fds, turn->count, 0);
  return turn->ready == 0;
}

static int next_ready(struct poll_turn *turn) {
  int n = turn->ready;
  turn->ready = 0;
  return n ? n : poll(turn->fds, turn->count, 100);
}

static void serve_fast(struct poll_turn *turn) {
  struct submission batch = {0};
  unsigned slices = 0;
  uint64_t end = nanos() + 200000, until = 0;
  uint64_t armed = armed_channel(fast_token);
  atomic_store(counter, armed);
  // The wakeup is already pending on entry. While spinning, poll the shared
  // counter on every turn but avoid a syscall on every empty check. Only
  // this same token can signal fastfd, and unread events remain pollable.
  for (int n = 0, spins = 0; n < 32;) {
    if (drain_counter(&batch, fast_token, armed) ||
        ((spins++ & 15) == 0 && drain_fast(&batch))) {
      n++;
      // Keep the short idle window for a lone event. During training,
      // CPU work between launches often outlasts that window.
      until = spin_until(fast_token, n > 1);
    }
    uint64_t now = nanos();
    if (now >= until)
      break;
    // Stay on the shared counter only while the control queue is idle.
    // notify_channel enforces the independent RM validation deadline.
    if (now >= end) {
      if (++slices >= 16 || !can_continue(turn))
        break;
      end = now + 200000;
    }
    __builtin_ia32_pause();
  }
  // Disarm and collect the last increments atomically before sleeping or
  // processing a different channel. A racing guest falls back to MMIO.
  drain_counter(&batch, fast_token, 0);
}

// Service a posted status read while the submitting channel is still armed.
// Never take a lane from another client or skip its UVM generation check.
static bool pending_status(struct session *owner) {
  uint32_t *mask = (uint32_t *)((char *)counter + MEMORY_MASK_OFFSET);
  uint32_t pending = __atomic_load_n(mask, __ATOMIC_ACQUIRE);
  if (!pending)
    return false;
  unsigned lane = memory_lane(owner->id);
  uint32_t bit = 1U << lane;
  if (pending != bit)
    return true;
  struct memory_binding b = bindings[lane];
  struct memory_box *box = (void *)((char *)counter + memory_offset(lane));
  if (!b.generation || b.generation != owner->paired_generation || !b.owner ||
      (b.uvm ? (b.owner->generation != b.generation ||
                memory_peer(b.owner) != owner)
             : (b.owner != owner || !memory_peer(owner))) ||
      __atomic_load_n(&box->state, __ATOMIC_ACQUIRE) !=
          (b.uvm ? MEMORY_PEER : MEMORY_POSTED) ||
      box->request[0] != R570_QUERY ||
      R570(box->request[1]) != R570_ERROR_STATUS)
    return true;
  if (!(__atomic_fetch_and(mask, ~bit, __ATOMIC_ACQ_REL) & bit))
    return true;
  uint32_t reply[5] = {0};
  if (error_status(owner, reply))
    reply[0] = 0x56;
  memcpy(box->reply, reply, sizeof reply);
  __atomic_store_n(&box->state, MEMORY_IDLE, __ATOMIC_RELEASE);
  return false;
}
static int serve_notifications(struct poll_turn *turn) {
  // Without a poll result, service at most one kick between memory passes.
  // The VMM publishes SUBMITTED before sending the byte.
  bool single = !turn;
  uint8_t kick;
  // An interleaved close may already have consumed this poll's kick.
  ssize_t got = recv(notify_fd, &kick, 1, MSG_DONTWAIT);
  if (got < 0 && (errno == EAGAIN || errno == EINTR))
    return 0;
  if (got == 1 && mailbox && kick == 'Q') {
    unsigned pending = atomic_exchange(&mailbox->waiting, 0);
    if (!pending || (pending & ~EXTRA_MASK))
      return -1;
    // One bounded snapshot. Concurrent posts set new bits and send a
    // separate kick. Token and ownership checks match the main mailbox.
    struct submission one = {0};
    while (pending) {
      unsigned index = __builtin_ctz(pending);
      struct notify_slot *slot = &mailbox->extra[index];
      if (atomic_load(&slot->state) != SUBMITTED)
        return -1;
      if (!notify_channel(slot->token, &one)) {
        atomic_store(&slot->state, REJECTED);
        return -1;
      }
      atomic_store(&slot->state, ASLEEP);
      pending &= pending - 1;
    }
    return 0;
  }
  if (got != 1 || kick != 'N')
    return -1;
  struct submission batch = {0};
  struct notification *m = mailbox;
  if (!m || atomic_load(&m->state) != SUBMITTED)
    return -1;
  uint64_t deadline = nanos() + 200000;
  unsigned slices = 0;
  for (unsigned n = 0;; n++) {
    struct submission previous = batch;
    if (!notify_channel(m->token, &batch)) {
      atomic_store(&m->state, REJECTED);
      return -1;
    }
    if (single || atomic_load(&m->waiting)) {
      // Memory operations can change mappings. Never carry a registration
      // or cached channel validation across them.
      atomic_store(&m->state, ASLEEP);
      return 0;
    }
    // A stream can stay hot even when consecutive launches are more than
    // one spin interval apart. Carry only the count, never RM validation,
    // across mailbox sleeps. Reset on control activity or a token change.
    if (!unavailable && (fastfd < 0 || fast_token != batch.token)) {
      // A different active worker otherwise waits for a socket round trip
      // on every launch until the original worker closes. Eight consecutive
      // mailbox submissions justify moving the single fast registration.
      // A fastfd wakeup or control event resets the streak in the poll loop.
      if (record_candidate(batch.token, 1, false)) {
        stop_fast();
        arm_fast(batch.token);
        candidate_count = 0;
      }
    }
    // Multiple workers can alternate without any one reaching the
    // handoff threshold. A single eventfd then makes all of them sleep
    // on every launch. Return to the shared mailbox for a mixed burst.
    if (mailbox_contended(batch.token)) {
      stop_fast();
      candidate_count = 0;
    }
    if (fastfd >= 0 || n >= 31 || nanos() >= deadline) {
      atomic_store(&m->state, ASLEEP);
      return 0;
    }
    // Publish the validated token before waking the submitting vCPU. The
    // next store can then bypass MMIO even in a short burst after allocation.
    uint32_t token = batch.token;
    uint64_t until = spin_until(token, n == 0);
#ifdef CHECK_EVENTFD
    // Exercise the fallback when the guest cannot use the initial counter.
    const bool share = false;
#else
    const bool share = true;
#endif
    uint64_t armed = armed_channel(token);
    uint64_t tokens = 0;
    if (share && previous.owner == batch.owner && previous.token != token &&
        pair_generation != UINT32_MAX) {
      // Publish both choices before arming. A delayed guest CAS cannot
      // append to a different pair, even if the driver reuses a token.
      tokens = (uint64_t)previous.token << 32 | token;
      atomic_store(counter + 1, tokens);
      armed = (uint64_t)++pair_generation << 32 | PAIR_ARMED | 1;
    }
    if (share)
      atomic_store(counter, armed);
    atomic_store_explicit(&m->state, SPINNING, memory_order_release);
    while (atomic_load_explicit(&m->state, memory_order_acquire) == SPINNING) {
      if (share && (tokens ? drain_pair(&batch, tokens, armed, armed)
                           : drain_counter(&batch, token, armed)))
        until = spin_until(batch.token, false);
      uint64_t now = nanos();
      // Once launches settle on one token, let the next store arm
      // the normal single-channel counter and KVM fast path again.
      if (now >= until || atomic_load(&m->waiting) ||
          (hopper570 && counter && pending_status(batch.owner)) ||
          (tokens && candidate_count >= HANDOFF_LIMIT))
        break;
      if (now >= deadline) {
        // Return to the main loop for any pending control work. The RM
        // token still expires every 32 notifications or 200 microseconds.
        if (!share || ++slices >= 32 || !can_continue(turn))
          break;
        deadline = now + 200000;
      }
      __builtin_ia32_pause();
    }
    // Drain before reading a new mailbox token or processing control work.
    if (tokens)
      drain_pair(&batch, tokens, armed, 0);
    else if (share)
      drain_counter(&batch, token, 0);
    unsigned expected = SPINNING;
    if (atomic_compare_exchange_strong(&m->state, &expected, ASLEEP))
      return 0;
    if (expected != SUBMITTED)
      return -1;
  }
}
static void serve_memory_notification(void) {
  if (fastfd < 0 && notify_fd >= 0 && mailbox &&
      (atomic_load(&mailbox->state) == SUBMITTED || atomic_load(&mailbox->waiting)) &&
      serve_notifications(NULL)) {
    close(notify_fd);
    notify_fd = -1;
  }
}
static void shutdown_requested(int sig) {
  (void)sig;
  stop = 1;
}
int main(int argc, char **argv) {
  struct sockaddr_un addr = {.sun_family = AF_UNIX};
  if (getuid() == 0 || geteuid() == 0 || (argc != 3 && argc != 4) ||
      strlen(argv[2]) != 32 || strspn(argv[2], "0123456789abcdefABCDEF") != 32 ||
      strlen(argv[1]) >= sizeof addr.sun_path)
    return 1;
  if (argc == 4) {
    size_t len = strlen(argv[3]);
    if (!len || len > 3 || argv[3][0] == '0' ||
        strspn(argv[3], "0123456789") != len)
      return 1;
    unsigned gib = atoi(argv[3]);
    if (gib > MAX_DEVICE_GIB)
      return 1;
    device_limit = (uint64_t)gib << 30;
  }
  for (int i = 0; i < 16; i++)
    if (sscanf(argv[2] + 2 * i, "%2hhx", &gpu_uuid[i]) != 1)
      return 1;
  if (select_gpu())
    return 1;
  const char *path = getenv("SMOLNV_TEST_BRIDGE");
  if (path && start_bridge(path))
    return 1;
  strcpy(addr.sun_path, argv[1]);
  int server = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  // Each worker opens many device files. While the broker is in a driver
  // call, a full backlog makes the VMM's nonblocking connect fail with
  // EAGAIN. Bound pending opens by the same budget as active sessions.
  if (server < 0 || bind(server, (void *)&addr, sizeof addr) ||
      listen(server, MAX_SESSIONS)) {
    perror("discovery broker");
    return 1;
  }
  struct sigaction action = {.sa_handler = shutdown_requested};
  sigemptyset(&action.sa_mask);
  if (sigaction(SIGTERM, &action, NULL))
    return 1;
#ifndef SMOLNV_SUPERVISED
  alarm(180);
#endif
  // Keep one descriptor available to accept and reject excess connections
  // even when existing driver sessions consume the entire process limit.
  int spare = fcntl(server, F_DUPFD_CLOEXEC, 3);
  if (spare < 0)
    return 1;
  int queue = epoll_create1(EPOLL_CLOEXEC);
  if (queue < 0)
    return 1;
  if (restrict_broker(assigned.node, assigned.minor)) {
    perror("virtual GPU broker requires Landlock ABI 3 and seccomp");
    return 1;
  }
#ifdef SMOLNV_SUPERVISED
  // The supervisor waits for this byte before it hands out the sockets.
  const uint8_t version = SMOLNV_ABI;
  if (write(STDOUT_FILENO, &version, sizeof version) != 1)
    return 1;
  close(STDOUT_FILENO);
#endif
  // Stable session sockets share one level-triggered queue. Keep changing
  // driver watches in poll so every turn rechecks their current owners.
  struct pollfd fds[MAX_SESSIONS + WATCHES] = {
      [LISTENER] = {.fd = server, .events = POLLIN},
      [CLIENTS] = {.fd = queue, .events = POLLIN},
  };
  struct pollfd *by_slot[MAX_SESSIONS];
  struct poll_turn turn = {.fds = fds};
  int clients[MAX_SESSIONS];
  for (int i = 0; i < MAX_SESSIONS; i++)
    clients[i] = -1;
  // A device open consumes a slot only while the connection is live. Never
  // recycle synthetic IDs with slots: watchers and UVM bindings carry them.
  uint32_t next_id = 0x40000000U;
  unsigned accepted = 0;
  int failed = 0;
  struct memory_activity activity = {0};
  while (!stop) {
    if (!turn.ready) {
      fds[NOTIFY] = (struct pollfd){.fd = notify_fd, .events = POLLIN};
      fds[WAKE] = (struct pollfd){.fd = memoryfd, .events = POLLIN};
      fds[FAST] = (struct pollfd){.fd = fastfd, .events = POLLIN};
      if (!turn.count)
        turn.count = WATCHES + collect_watches(fds + WATCHES, by_slot);
    }
    int n = next_ready(&turn);
    if (n < 0) {
      if (!stop)
        failed = 1;
      break;
    }
    if (!n)
      continue;
    bool deferred = false, dispatched = false;
    bool readable[MAX_SESSIONS] = {0};
    struct memory_batch memory;
    memory.pending = 0;
    if (fds[CLIENTS].revents) {
      struct epoll_event ready[MAX_SESSIONS];
      int count = epoll_wait(queue, ready, MAX_SESSIONS, 0);
      if (count < 0) {
        failed = !stop;
        break;
      }
      // Dispatch in slot order. Never carry readiness across teardown
      // and reuse of a slot at the end of the turn.
      for (int j = 0; j < count; j++)
        readable[ready[j].data.u32] = true;
    }
    bool notify_only = n == 1 && fds[NOTIFY].revents == POLLIN;
    if (!notify_only)
      candidate_count = 0;
    if (fastfd >= 0) {
      if (n == 1 && fds[FAST].revents == POLLIN) {
        serve_fast(&turn);
        continue;
      }
      if (fds[NOTIFY].revents == POLLIN &&
          n == 1 + (fds[FAST].revents == POLLIN)) {
        struct submission previous = {0};
        drain_fast(&previous);
      } else
        stop_fast();
    }
    // On mixed turns preserve the current revents through accept and
    // rebuild watches after any registration changes or slot reuse.
    if (!notify_only)
      turn.count = 0;
    for (int i = 0; !notify_only && i < opened; i++) {
      struct pollfd *event = by_slot[i];
      if (event && event->revents && event->fd == event_fd(&sessions[i])) {
        uint8_t ready =
            event->revents & (POLLERR | POLLHUP | POLLNVAL) ? 2 : 1;
        if (send(clients[i], &ready, 1, MSG_NOSIGNAL) != 1)
          readable[i] = true;
        sessions[i].pending = true;
        fprintf(stderr, "GPU event ready=%d\n", ready);
      }
      if (!readable[i])
        continue;
      struct session *s = &sessions[i];
      if (activity.last && defer_close(s, clients[i], activity, nanos())) {
        deferred = true;
        continue;
      }
      dispatched = true;
      // One request per ready session per poll. Bound concurrent work,
      // not the lifetime of a healthy CUDA context or NVML monitor.
      int rc = answer(s, clients[i], &next_id);
      if (rc == QUEUE_MEMORY)
        rc = queue_memory(&memory, s);
      if (rc) {
        cleanup(s, rc == CLOSE_AND_ACK && !memory.pending && fastfd < 0);
        if (rc == CLOSE_AND_ACK) {
          uint8_t ack = END_SESSION;
          if (send(clients[i], &ack, 1, MSG_NOSIGNAL) != 1)
            failed = 1;
        }
        close(clients[i]);
        clients[i] = -1;
      }
    }
    if (fds[WAKE].revents == POLLIN)
      resume_memory(&memory);
    // A memory pass may consume this poll's kick. Poll again afterwards.
    if (memory.pending) {
      // A lone context can always close after its own last operation.
      activity.sole_owner = 0;
      if (!(memory.pending & (memory.pending - 1))) {
        struct session *s = memory.lanes[__builtin_ctz(memory.pending)].owner;
        activity.sole_owner = s->binding ? s->binding : s->id;
      }
      uint32_t errors = serve_memory(&memory, &next_id);
      activity.last = nanos();
      for (; errors; errors &= errors - 1) {
        struct session *s = memory.lanes[__builtin_ctz(errors)].owner;
        int slot = s - sessions;
        cleanup(s, false);
        close(clients[slot]);
        clients[slot] = -1;
      }
    } else if (notify_fd >= 0 && fds[NOTIFY].revents &&
               serve_notifications(&turn)) {
      close(notify_fd);
      notify_fd = -1;
    }
    if (notify_only)
      continue; // Any revents from the burst belong to the next turn.
    // The queued close keeps epoll readable. Avoid spinning when it
    // is the only work left during the short grace interval.
    if (deferred && !dispatched && n == 1 && fds[CLIENTS].revents) {
      struct pollfd wake[] = {fds[NOTIFY], fds[WAKE], fds[LISTENER]};
      poll(wake, 3, 1);
    }
    if (fds[LISTENER].revents) {
      int c = accept(server, NULL, NULL);
      if (c < 0 && errno == EMFILE) {
        close(spare);
        c = accept(server, NULL, NULL);
        if (c >= 0)
          close(c);
        spare = fcntl(server, F_DUPFD_CLOEXEC, 3);
        if (spare < 0) {
          failed = 1;
          break;
        }
        continue;
      }
      if (c < 0) {
        if (!stop)
          failed = 1;
        break;
      }
      // Reuse any slots freed in this poll. If still full, close the new
      // connection before opening a driver FD. Otherwise an extra worker
      // stalls on every handshake while the existing workers wait for it.
      int slot = 0;
      while (slot < opened && clients[slot] >= 0)
        slot++;
      if (slot == MAX_SESSIONS) {
        close(c);
        continue;
      }
      struct timeval timeout = {.tv_sec = 1};
      struct epoll_event ev = {.events = EPOLLIN, .data.u32 = slot};
      int ctl = open("/dev/nvidiactl", O_RDWR | O_CLOEXEC);
      if (ctl < 0 && (errno == EMFILE || errno == ENFILE)) {
        close(c);
        continue;
      }
      if (ctl < 0 ||
          epoll_ctl(queue, EPOLL_CTL_ADD, c, &ev) ||
          setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) ||
          setsockopt(c, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout)) {
        if (ctl >= 0)
          close(ctl);
        close(c);
        failed = 1;
        break;
      }
      struct session *s = &sessions[slot];
      s->ctl = ctl;
      s->uvm = s->secondary = s->gpu_session = -1;
      clients[slot] = c;
      if (slot == opened)
        opened++;
      accepted++;
    }
  }

  stop_fast();
  if (memoryfd >= 0)
    close(memoryfd);
  fprintf(stderr, "memory switches=%llu\n", memory_switches);
  fprintf(stderr, "memory resumes=%llu\n", memory_resumes);
  fprintf(stderr, "memory requests=%llu kicks=%llu\n", memory_requests, memory_kicks);
  fprintf(stderr, "connections=%u slots=%d\n", accepted, opened);
  if (utilization_reads || state_reads)
    fprintf(stderr, "utilization_reads=%u state_reads=%u\n", utilization_reads,
            state_reads);
  fprintf(stderr, "fast notifications=%u arms=%u\n", fast_count, fast_arms);
  fprintf(stderr, "shared notifications=%u\n", shared_count);
  fprintf(stderr, "paired notifications=%llu\n", paired_count);
  fprintf(stderr, "direct notifications=%u\n", direct_count);
  for (int i = 0; i < opened; i++)
    if (clients[i] >= 0) {
      cleanup(&sessions[i], false);
      close(clients[i]);
    }
  if (live_handles || live_bytes || managed_bytes) {
    fprintf(stderr, "unreleased CUDA allocations\n");
    failed = 1;
  }
  close(spare);
  close(queue);
  close(server);
  return failed;
}
