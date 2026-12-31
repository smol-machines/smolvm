// Test-only libkrun hook. Only the local broker supplies a mapping descriptor.
#define _GNU_SOURCE
#include "notification.h"
#include "queries.h"
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
// Isolated test VMM, one VM per process. All register reads and all
// writes except a single 32-bit channel notification fail closed.
static _Atomic(struct notification *) mailbox;
static pthread_mutex_t notify_lock = PTHREAD_MUTEX_INITIALIZER;
static int await_ack(atomic_uint *state) {
  uint64_t start = nanos();
  for (;;) {
    unsigned value = atomic_load_explicit(state, memory_order_acquire);
    if (value != SUBMITTED)
      return value == ASLEEP || value == SPINNING ? 0 : -1;
    __builtin_ia32_pause();
    uint64_t elapsed = nanos() - start;
    if (elapsed > 2000000000ULL)
      return -1;
    if (elapsed > 100000)
      usleep(50);
  }
}
// Keep a slot reserved until its submitting vCPU observes the reply.
// The broker can clear waiting before it has processed the whole batch.
static atomic_uint notify_used;
int smolnv_test_notify(int notify_fd, uint64_t addr, const uint8_t *bytes, size_t len) {
  if (addr != DOORBELL_GPA + CHANNEL_NOTIFY_OFFSET || len != 4 || notify_fd < 0)
    return -1;
  struct notification *m = atomic_load(&mailbox);
  if (!m)
    return -1;
  int lock = pthread_mutex_trylock(&notify_lock);
  if (lock && lock != EBUSY)
    return -1;
  if (lock) {
    unsigned busy = atomic_load(&notify_used);
    for (;;) {
      unsigned avail = ~busy & EXTRA_MASK;
      if (!avail) {
        // Backpressure when all auxiliary slots are busy.
        if (pthread_mutex_lock(&notify_lock))
          return -1;
        break;
      }
      unsigned index = __builtin_ctz(avail), bit = 1U << index;
      if (!atomic_compare_exchange_weak(&notify_used, &busy, busy | bit))
        continue;
      struct notify_slot *slot = &m->extra[index];
      memcpy(&slot->token, bytes, 4);
      atomic_store(&slot->state, SUBMITTED);
      // The first waiter wakes the broker. A post after its atomic
      // exchange starts the next batch. Never recycle a timed-out slot.
      unsigned pending = atomic_fetch_or(&m->waiting, bit);
      if ((!pending && send(notify_fd, "Q", 1, MSG_NOSIGNAL) != 1) ||
          await_ack(&slot->state) || atomic_load(&slot->state) != ASLEEP)
        return -1;
      atomic_fetch_and(&notify_used, ~bit);
      return 0;
    }
  }
  int rc = -1;
  if (atomic_load(&m->state) >= SUBMITTED)
    goto done;
  memcpy(&m->token, bytes, 4);
  unsigned prev = atomic_exchange(&m->state, SUBMITTED);
  if (prev == ASLEEP && send(notify_fd, "N", 1, MSG_NOSIGNAL) != 1)
    goto done;
  rc = await_ack(&m->state);
done:
  pthread_mutex_unlock(&notify_lock);
  return rc;
}
struct ram_region {
  int fd;
  uint64_t gpa, len, offset;
};
struct pin_scratch {
  struct pin_request request;
  uint8_t regions[MAX_PIN_PAGES];
  void *pins[BRIDGE_PINS];
  size_t pin_bytes[BRIDGE_PINS];
};
struct bridge {
  int vm, sock;
  struct ram_region ram[4];
  size_t count;
  unsigned pin_end;
  uint64_t pin_limit;
  struct pin_scratch *scratch;
  unsigned slot;
};
// Map only pages of this test VM's own shared RAM. Never send its RAM
// descriptor to the broker. Each mapping stays live until RM releases it.
static uint32_t pin_ram(struct bridge *b, unsigned idx, int gpu) {
  // Only the bridge thread handles registrations. Reuse its page lists
  // without putting hundreds of KiB on the VMM thread stack.
  struct pin_request *p = &b->scratch->request;
  _Static_assert(PIN_BRIDGE >= MANAGED_FIRST + MANAGED_SLOTS &&
                     PIN_BRIDGE + BRIDGE_PINS <= UINT16_MAX,
                 "mapping and pin command ranges");
  const size_t header = sizeof *p - sizeof p->pages;
  if (recv(b->sock, p, header, MSG_WAITALL) != (ssize_t)header || !p->client ||
      !p->parent || !p->handle || !p->count || p->count > MAX_PIN_PAGES ||
      !valid_pin_options(p->options) || b->scratch->pins[idx] ||
      recv(b->sock, p->pages, p->count * 4, MSG_WAITALL) != p->count * 4)
    return 0x81000000;
  _Static_assert(sizeof(struct os_descriptor) == 56, "NVOS02 with fd");
  size_t size = p->count * PIN_PAGE_BYTES;
  uint64_t total = size;
  for (unsigned i = 0; i < b->pin_end; ++i)
    total += b->scratch->pin_bytes[i];
  if (total > b->pin_limit || p->count > pin_page_limit(b->pin_limit))
    return RM_NO_MEMORY;
  uint8_t *regions = b->scratch->regions;
  for (unsigned i = 0; i < p->count; i++) {
    uint64_t gpa = (uint64_t)p->pages[i] << 12;
    size_t j;
    for (j = 0; j < b->count; j++) {
      struct ram_region *r = &b->ram[j];
      if (gpa >= r->gpa && gpa - r->gpa <= r->len - 4096)
        break;
    }
    if (j == b->count)
      return 0x82000000;
    regions[i] = j;
  }
  // Reserve the entire range first. MAP_FIXED only replaces our own
  // reservation.
  uint8_t *alias =
      mmap(NULL, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (alias == MAP_FAILED)
    return 0x83000000 | errno;
  int read_only = p->options & PIN_OPT_READ_ONLY;
  int prot = read_only ? PROT_READ : PROT_READ | PROT_WRITE;
  for (unsigned i = 0; i < p->count;) {
    unsigned start = i++;
    while (i < p->count && regions[i] == regions[start] &&
           p->pages[i] == p->pages[i - 1] + 1)
      i++;
    struct ram_region *r = &b->ram[regions[start]];
    uint64_t offset = r->offset + ((uint64_t)p->pages[start] << 12) - r->gpa;
    if (mmap(alias + start * PIN_PAGE_BYTES, (i - start) * PIN_PAGE_BYTES, prot,
             MAP_SHARED | MAP_FIXED, r->fd, offset) == MAP_FAILED) {
      int err = errno;
      munmap(alias, size);
      return 0x84000000 | err;
    }
  }
  struct os_descriptor d = {.client = p->client,
                            .parent = p->parent,
                            .handle = p->handle,
                            .cls = 0x71,
                            .flags = PIN_FLAGS |
                                     (read_only ? PIN_USER_READ_ONLY : 0) |
                                     (p->options & PIN_OPT_CACHEABLE ? PIN_GPU_CACHEABLE : 0),
                            .address = (uintptr_t)alias,
                            .limit = size - 1,
                            .fd = -1};
  if (ioctl(gpu, _IOWR('F', 0x27, struct os_descriptor), &d) < 0) {
    d.status = 0x85000000 | errno;
  }
  if (d.status)
    munmap(alias, size);
  else {
    b->scratch->pins[idx] = alias;
    b->scratch->pin_bytes[idx] = size;
    if (idx >= b->pin_end)
      b->pin_end = idx + 1;
  }
  return d.status;
}
// Ordinary driver windows have no prescribed host address. Use one KVM
// region over a reserved VMA and replace only pages we already own. KVM
// follows changes to the backing mappings via MMU invalidations. Never
// recycle a guest address, even after the broker reuses the lease index.
#define WINDOW_POOL_BYTES (2ULL << 30)
#define GUARD_FLAGS (MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE)
struct window_pool {
  struct kvm_userspace_memory_region region;
  uint64_t used;
};

static void start_pool(struct window_pool *pool, int vm, unsigned slot,
                       uint64_t gpa, uint64_t bytes) {
  void *area = mmap(NULL, bytes, PROT_NONE, GUARD_FLAGS, -1, 0);
  if (area == MAP_FAILED)
    return;
  pool->region = (struct kvm_userspace_memory_region){
      .slot = slot, .memory_size = bytes, .userspace_addr = (uintptr_t)area,
      .guest_phys_addr = gpa};
  if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &pool->region)) {
    if (munmap(area, bytes))
      abort();
    pool->region.memory_size = 0;
  }
}

static void *map_window(struct window_pool *pool, int fd, uint64_t length) {
  if (!length || length % 4096 || length > pool->region.memory_size - pool->used)
    return MAP_FAILED;
  void *base = (void *)(uintptr_t)(pool->region.userspace_addr + pool->used);
  if (mmap(base, length, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED,
           fd, 0) != base)
    abort();
  pool->used += length;
  return base;
}

static void guard_window(void *base, uint64_t length) {
  if (mmap(base, length, PROT_NONE, GUARD_FLAGS | MAP_FIXED, -1, 0) != base)
    abort();
}

static void ack_drop(int sock, uint16_t index) {
  if (send(sock, &index, sizeof index, MSG_NOSIGNAL) != sizeof index)
    abort();
}

// A drop acknowledges revocation of the backing. Keep the address guarded
// while KVM removes a dedicated slot. This thread cannot accept another
// mapping until removal finishes, but the broker can serve unrelated work.
static void revoke_window(int sock, uint16_t index,
                          const struct kvm_userspace_memory_region *r) {
  guard_window((void *)(uintptr_t)r->userspace_addr, r->memory_size);
  ack_drop(sock, index);
}

static void stop_pool(struct window_pool *pool, int vm) {
  uint64_t length = pool->region.memory_size;
  if (!length)
    return;
  pool->region.memory_size = 0;
  if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &pool->region) ||
      munmap((void *)(uintptr_t)pool->region.userspace_addr, length))
    abort();
}

uint8_t smolnv_protocol_version(void) { return SMOLNV_ABI; }
uint32_t smolnv_test_slots(void) { return BRIDGE_SLOTS + 2; }

void smolnv_serve(int vm, int sock, unsigned slot, const struct ram_region *ram, size_t count) {
  struct bridge b = {.vm = vm, .sock = sock, .slot = slot, .count = count};
  if (!count || count > sizeof b.ram / sizeof b.ram[0])
    abort();
  memcpy(b.ram, ram, count * sizeof *ram);
  // Count ordinary RAM only, excluding the MMIO hole. Never let the broker
  // choose the host pin budget.
  uint64_t ram_bytes = 0;
  for (size_t i = 0; i < count; ++i)
    ram_bytes += ram[i].len;
  b.pin_limit = pin_budget(ram_bytes);
  b.scratch = calloc(1, sizeof *b.scratch);
  if (!b.scratch)
    abort();
  struct kvm_userspace_memory_region counter = {
      .slot = b.slot + BRIDGE_SLOTS, .guest_phys_addr = COUNTER_GPA,
      .memory_size = 4096};
  struct kvm_ioeventfd memory = {
      .addr = DOORBELL_GPA + MEMORY_NOTIFY_OFFSET, .len = 4, .fd = -1};
  struct kvm_ioeventfd fast = {
      .addr = DOORBELL_GPA + CHANNEL_NOTIFY_OFFSET, .len = 4, .fd = -1};
  struct kvm_userspace_memory_region regions[BRIDGE_SLOTS] = {0};
  struct window_pool pool = {0};
  start_pool(&pool, vm, slot + BRIDGE_SLOTS + 1, BRIDGE_GPA_START,
             WINDOW_POOL_BYTES);
  uint64_t pool_end = BRIDGE_GPA_START + pool.region.memory_size;
  uint64_t next_gpa = pool_end;
  uint64_t generation[BRIDGE_SLOTS] = {0};
  // Keep only addresses, never backing pages or file descriptors. A retired
  // range can be restored solely for the same registration, VA and length.
  struct retired_range {
    struct managed_request key;
    uint64_t gpa;
  } retired[2 * MANAGED_SLOTS] = {0};
  size_t cursor = 0;
  for (;;) {
    uint8_t cmd = 0;
    struct iovec io = {&cmd, 1};
    union {
      struct cmsghdr align;
      char data[CMSG_SPACE(sizeof(int))];
    } control;
    struct msghdr msg = {.msg_iov = &io,
                         .msg_iovlen = 1,
                         .msg_control = control.data,
                         .msg_controllen = sizeof control.data};
    ssize_t n = recvmsg(b.sock, &msg, MSG_CMSG_CLOEXEC);
    if (n == 0)
      break;
    if (n == 1 && cmd == NOTIFY_SETUP) {
      struct cmsghdr *h = CMSG_FIRSTHDR(&msg);
      if (atomic_load(&mailbox) || !h || (msg.msg_flags & MSG_CTRUNC) ||
          h->cmsg_level != SOL_SOCKET || h->cmsg_type != SCM_RIGHTS ||
          h->cmsg_len != CMSG_LEN(sizeof(int)))
        abort();
      int fd;
      memcpy(&fd, CMSG_DATA(h), sizeof fd);
      void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
      // Only the second page is guest-visible. The first holds the private
      // mailbox, including the acknowledgement state.
      void *page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 4096);
      close(fd);
      counter.userspace_addr = (uintptr_t)page;
      if (m == MAP_FAILED || page == MAP_FAILED ||
          atomic_load(&((struct notification *)m)->lease_layout) != LEASE_LAYOUT ||
          ioctl(b.vm, KVM_SET_USER_MEMORY_REGION, &counter))
        abort();
      atomic_store(&((struct notification *)m)->lease_layout, ~LEASE_LAYOUT);
      atomic_store(&((struct notification *)m)->pin_limit, b.pin_limit);
      atomic_store(&mailbox, m);
      if (send(b.sock, &cmd, 1, MSG_NOSIGNAL) != 1)
        abort();
      continue;
    }
    if (n == 1 && cmd == NOTIFY_MEMORY) {
      struct cmsghdr *h = CMSG_FIRSTHDR(&msg);
      if (!atomic_load(&mailbox) || (msg.msg_flags & MSG_CTRUNC) ||
          memory.fd != -1 || !h || h->cmsg_level != SOL_SOCKET ||
          h->cmsg_type != SCM_RIGHTS || h->cmsg_len != CMSG_LEN(sizeof(int)))
        abort();
      memcpy(&memory.fd, CMSG_DATA(h), sizeof memory.fd);
      if (ioctl(b.vm, KVM_IOEVENTFD, &memory)) {
        close(memory.fd);
        memory.fd = -1;
        cmd = 0;
      }
      if (send(b.sock, &cmd, 1, MSG_NOSIGNAL) != 1)
        abort();
      continue;
    }
    if (n == 1 && (cmd == NOTIFY_ARM || cmd == NOTIFY_DISARM)) {
      struct cmsghdr *h = CMSG_FIRSTHDR(&msg);
      if (!atomic_load(&mailbox) || (msg.msg_flags & MSG_CTRUNC))
        abort();
      if (cmd == NOTIFY_ARM) {
        uint32_t token;
        if (fast.fd != -1 || !h || h->cmsg_level != SOL_SOCKET ||
            h->cmsg_type != SCM_RIGHTS ||
            h->cmsg_len != CMSG_LEN(sizeof(int)) ||
            recv(b.sock, &token, 4, MSG_WAITALL) != 4)
          abort();
        memcpy(&fast.fd, CMSG_DATA(h), sizeof fast.fd);
        fast.datamatch = token;
        fast.flags = KVM_IOEVENTFD_FLAG_DATAMATCH;
        if (ioctl(b.vm, KVM_IOEVENTFD, &fast)) {
          close(fast.fd);
          fast.fd = -1;
          cmd = 0;
        }
      } else {
        if (h || fast.fd < 0)
          abort();
        fast.flags |= KVM_IOEVENTFD_FLAG_DEASSIGN;
        if (ioctl(b.vm, KVM_IOEVENTFD, &fast))
          abort();
        close(fast.fd);
        fast.fd = -1;
      }
      if (send(b.sock, &cmd, 1, MSG_NOSIGNAL) != 1)
        abort();
      continue;
    }
    // Require the matching setup handshake before interpreting lease IDs.
    if (n != 1 || !atomic_load(&mailbox) || (msg.msg_flags & MSG_CTRUNC))
      abort();
    uint16_t index;
    if ((cmd != BRIDGE_INSTALL && cmd != BRIDGE_DROP) ||
        recv(b.sock, &index, sizeof index, MSG_WAITALL) != sizeof index ||
        index < LOCAL_INDEX || index >= PIN_BRIDGE + BRIDGE_PINS)
      abort();
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (index >= PIN_BRIDGE) {
      unsigned idx = index - PIN_BRIDGE;
      if (cmd == BRIDGE_DROP) {
        if (c || !b.scratch->pins[idx] ||
            munmap(b.scratch->pins[idx], b.scratch->pin_bytes[idx]))
          abort();
        b.scratch->pins[idx] = NULL;
        b.scratch->pin_bytes[idx] = 0;
        ack_drop(b.sock, index);
      } else {
        if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
            c->cmsg_len != CMSG_LEN(sizeof(int)))
          abort();
        int fd;
        memcpy(&fd, CMSG_DATA(c), sizeof fd);
        uint32_t status = pin_ram(&b, idx, fd);
        close(fd);
        if (send(b.sock, &status, 4, MSG_NOSIGNAL) != 4)
          abort();
      }
      continue;
    }
    unsigned i = index - LOCAL_INDEX;
    struct kvm_userspace_memory_region *r = &regions[i];
    if (cmd == BRIDGE_DROP) {
      if (c || !r->memory_size)
        abort();
      uint64_t length = r->memory_size;
      // Managed ranges can be restored at the same guest address. Finish
      // retiring their slot before allowing the broker to reuse the range.
      if (!generation[i])
        revoke_window(b.sock, index, r);
      r->memory_size = 0;
      if (r->guest_phys_addr >= pool_end &&
          (ioctl(b.vm, KVM_SET_USER_MEMORY_REGION, r) ||
           munmap((void *)(uintptr_t)r->userspace_addr, length)))
        abort();
      if (generation[i]) {
        retired[cursor] = (struct retired_range){
            {r->userspace_addr, length, generation[i]}, r->guest_phys_addr};
        cursor = (cursor + 1) % (2 * MANAGED_SLOTS);
        generation[i] = 0;
        ack_drop(b.sock, index);
      }
      *r = (struct kvm_userspace_memory_region){0};
    } else {
      uint8_t kind;
      if (recv(b.sock, &kind, 1, 0) != 1 || kind < LOCAL_INDEX ||
          (kind >= MANAGED_FIRST && kind != MANAGED_BINDING))
        abort();
      if (r->guest_phys_addr || !c || c->cmsg_level != SOL_SOCKET ||
          c->cmsg_type != SCM_RIGHTS || c->cmsg_len != CMSG_LEN(sizeof(int)))
        abort();
      int fd;
      memcpy(&fd, CMSG_DATA(c), sizeof fd);
      // UVM requires offset == VA. Never replace an existing VMM mapping.
      uint64_t base = 0, length = kind == R570_SYSTEM ? R570_SYSTEM_BYTES :
          kind == R570_EXCEPTION ? (R570_EXCEPTION_BYTES + 4095U) & ~4095U : window_size(kind);
      struct retired_range *match = NULL;
      struct managed_request request = {0};
      if (kind == MANAGED_BINDING) {
        size_t size = sizeof request;
        if (recv(b.sock, &request, size, MSG_WAITALL) != (ssize_t)size ||
            !request.generation ||
            !valid_managed(request.base, request.length))
          abort();
        base = request.base;
        length = request.length;
        for (size_t j = 0; j < 2 * MANAGED_SLOTS; ++j) {
          const struct managed_request *key = &retired[j].key;
          if (key->generation == request.generation && key->base == base &&
              key->length == length) {
            match = &retired[j];
            break;
          }
        }
      }
      if (kind == SEMAPHORE_INDEX &&
          (recv(b.sock, &base, sizeof base, MSG_WAITALL) != sizeof base ||
           base < (1ULL << 32) || base > (1ULL << 47) - LOCAL_BYTES ||
           (base % 4096)))
        abort();
      // Managed allocations and semaphores require a specific host VA.
      uint64_t gpa = BRIDGE_GPA_START + pool.used;
      void *mem = base ? MAP_FAILED : map_window(&pool, fd, length);
      bool pooled = mem != MAP_FAILED;
      if (!pooled) {
        gpa = match ? match->gpa : next_gpa;
        mem = mmap((void *)base, length, PROT_READ | PROT_WRITE,
                   MAP_SHARED | (base ? MAP_FIXED_NOREPLACE : 0), fd, base);
      }
      if (mem == MAP_FAILED || !valid_window(gpa, length)) {
        // The VMM's stderr may be separate from the workload log.
        struct mapping_reply failed = {
            .mapping_error = mem == MAP_FAILED ? errno : ENOSPC};
        if (mem != MAP_FAILED && munmap(mem, length))
          abort();
        close(fd);
        if (send(b.sock, &failed, sizeof failed, MSG_NOSIGNAL) != sizeof failed)
          abort();
        continue;
      }
      if (base && mem != (void *)base) {
        perror("UVM semaphore mapping");
        abort();
      }
      close(fd);
      *r = (struct kvm_userspace_memory_region){
          .slot = b.slot + i,
          .memory_size = length,
          .userspace_addr = (uintptr_t)mem,
          .guest_phys_addr = gpa};
      if (!pooled && ioctl(b.vm, KVM_SET_USER_MEMORY_REGION, r))
        abort();
      generation[i] = request.generation;
      if (match)
        *match = (struct retired_range){0};
      else if (!pooled)
        next_gpa += length;
      struct mapping_reply reply = {.gpa = gpa, .index = index};
      if (send(b.sock, &reply, sizeof reply, MSG_NOSIGNAL) != sizeof reply)
        abort();
    }
  }
  if (memory.fd >= 0) {
    memory.flags = KVM_IOEVENTFD_FLAG_DEASSIGN;
    if (ioctl(b.vm, KVM_IOEVENTFD, &memory))
      abort();
    close(memory.fd);
  }
  if (fast.fd >= 0)
    abort();
  for (unsigned i = 0; i < BRIDGE_SLOTS; i++)
    if (regions[i].memory_size)
      abort();
  for (unsigned i = 0; i < BRIDGE_PINS; i++)
    if (b.scratch->pins[i])
      abort();
  free(b.scratch);
  stop_pool(&pool, vm);
  if (counter.userspace_addr) {
    counter.memory_size = 0;
    if (ioctl(b.vm, KVM_SET_USER_MEMORY_REGION, &counter) ||
        munmap((void *)counter.userspace_addr, 4096))
      abort();
  }
}
