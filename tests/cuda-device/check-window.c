// Exercise the VMM's window lifecycle through a real x86 KVM translation.
#include "vmm-memory.c"
#include <assert.h>

static void access_page(int cpu, struct kvm_run *run, uint8_t *code,
                        uint16_t gpa, uint8_t byte, bool store, bool valid) {
  // Real mode: store or load AL at [gpa], halt.
  code[0] = store ? 0xa2 : 0xa0;
  memcpy(code + 1, &gpa, sizeof gpa);
  code[3] = 0xf4;
  struct kvm_regs regs = {.rax = store ? byte : 0, .rflags = 2};
  assert(!ioctl(cpu, KVM_SET_REGS, &regs));
  int rc = ioctl(cpu, KVM_RUN, 0);
  if (valid) {
    assert(!rc && run->exit_reason == KVM_EXIT_HLT);
    if (!store) {
      assert(!ioctl(cpu, KVM_GET_REGS, &regs));
      assert((uint8_t)regs.rax == byte);
    }
  } else
    assert(rc == -1 && errno == EFAULT);
}

struct writer {
  int fd, result;
  uint32_t token;
};
static void *submit(void *arg) {
  struct writer *w = arg;
  w->result = smolnv_test_notify(w->fd, DOORBELL_GPA + CHANNEL_NOTIFY_OFFSET,
                                 (const uint8_t *)&w->token, sizeof w->token);
  return NULL;
}

static void check_concurrent_writes(void) {
  struct notification m = {0};
  pthread_t threads[EXTRA_SLOTS + 1];
  struct writer workers[EXTRA_SLOTS + 1];
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  struct timeval timeout = {.tv_sec = 2};
  assert(!setsockopt(pair[1], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
  atomic_store(&mailbox, &m);
  assert(!pthread_mutex_lock(&notify_lock));
  for (unsigned i = 0; i <= EXTRA_SLOTS; i++) {
    workers[i] = (struct writer){.fd = pair[0], .token = i};
    assert(!pthread_create(&threads[i], NULL, submit, &workers[i]));
    uint64_t start = nanos();
    while (i < EXTRA_SLOTS && __builtin_popcount(atomic_load(&m.waiting)) <= (int)i) {
      assert(nanos() - start < 1000000000ULL);
      usleep(50);
    }
  }
  char kick;
  assert(recv(pair[1], &kick, 1, 0) == 1 && kick == 'Q');
  assert(atomic_exchange(&m.waiting, 0) == EXTRA_MASK);
  assert(atomic_load(&notify_used) == EXTRA_MASK);
  // With all auxiliary slots still reserved the last writer uses the
  // primary mailbox. Clearing waiting alone must not release any slot.
  assert(!pthread_mutex_unlock(&notify_lock));
  assert(recv(pair[1], &kick, 1, 0) == 1 && kick == 'N');
  assert(atomic_load(&m.state) == SUBMITTED && m.token == EXTRA_SLOTS);
  atomic_store(&m.state, ASLEEP);
  for (unsigned i = 0; i < EXTRA_SLOTS; i++) {
    assert(atomic_load(&m.extra[i].state) == SUBMITTED && m.extra[i].token == i);
    atomic_store(&m.extra[i].state, ASLEEP);
  }
  for (unsigned i = 0; i <= EXTRA_SLOTS; i++) {
    assert(!pthread_join(threads[i], NULL));
    assert(!workers[i].result);
  }
  assert(!atomic_load(&notify_used));
  assert(recv(pair[1], &kick, 1, MSG_DONTWAIT) < 0 && errno == EAGAIN);
  atomic_store(&mailbox, NULL);
  close(pair[0]);
  close(pair[1]);
}

int main(void) {
  check_concurrent_writes();
  int kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
  assert(kvm >= 0);
  int vm = ioctl(kvm, KVM_CREATE_VM, 0);
  assert(vm >= 0);
  uint8_t *code = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  assert(code != MAP_FAILED);
  struct kvm_userspace_memory_region ram = {
      .memory_size = 4096, .userspace_addr = (uintptr_t)code};
  assert(!ioctl(vm, KVM_SET_USER_MEMORY_REGION, &ram));
  struct window_pool pool = {0};
  start_pool(&pool, vm, 1, 0x2000, 8192);
  assert(pool.region.memory_size == 8192);
  int cpu = ioctl(vm, KVM_CREATE_VCPU, 0);
  assert(cpu >= 0);
  struct kvm_sregs segments;
  assert(!ioctl(cpu, KVM_GET_SREGS, &segments));
  segments.cs.base = segments.cs.selector = 0;
  assert(!ioctl(cpu, KVM_SET_SREGS, &segments));
  int length = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
  assert(length >= (int)sizeof(struct kvm_run));
  struct kvm_run *run = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);
  assert(run != MAP_FAILED);

  int a = memfd_create("first", MFD_CLOEXEC);
  int b = memfd_create("second", MFD_CLOEXEC);
  assert(!ftruncate(a, 4096) && !ftruncate(b, 4096));
  void *first = map_window(&pool, a, 4096);
  assert(first != MAP_FAILED);
  access_page(cpu, run, code, 0x2000, 42, true, true);
  access_page(cpu, run, code, 0x2000, 42, false, true);
  guard_window(first, 4096);
  void *second = map_window(&pool, b, 4096);
  assert(second == (uint8_t *)first + 4096);
  assert(map_window(&pool, a, 4096) == MAP_FAILED);
  access_page(cpu, run, code, 0x3000, 17, true, true);
  access_page(cpu, run, code, 0x2000, 99, true, false);
  access_page(cpu, run, code, 0x2000, 0, false, false);
  access_page(cpu, run, code, 0x3000, 17, false, true);
  uint8_t byte;
  assert(pread(a, &byte, 1, 0) == 1 && byte == 42);
  assert(pread(b, &byte, 1, 0) == 1 && byte == 17);
  guard_window(second, 4096);
  stop_pool(&pool, vm);

  // Stop between the broker acknowledgement and KVM slot removal.
  // The old translation must already be inaccessible, and no mapping
  // can claim the address until the slot is gone.
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  void *base = NULL;
  for (int i = 0; i < 2; i++) {
    void *page = mmap(base, 4096, PROT_READ | PROT_WRITE,
                      MAP_SHARED | (base ? MAP_FIXED_NOREPLACE : 0),
                      i ? b : a, 0);
    assert(page != MAP_FAILED && (!base || page == base));
    base = page;
    struct kvm_userspace_memory_region region = {
        .slot = 1, .memory_size = 4096, .userspace_addr = (uintptr_t)base,
        .guest_phys_addr = 0x4000 + i * 4096};
    assert(!ioctl(vm, KVM_SET_USER_MEMORY_REGION, &region));
    uint16_t gpa = region.guest_phys_addr;
    access_page(cpu, run, code, gpa, i ? 17 : 42, false, true);
    access_page(cpu, run, code, gpa, 80 + i, true, true);
    if (i) {
      // Same host address and slot, new guest address. A stale store to
      // the first address must exit to the VMM without touching page b.
      memcpy(code, (uint8_t[]){0xa2, 0, 0x40, 0xf4}, 4);
      struct kvm_regs regs = {.rax = 99, .rflags = 2};
      assert(!ioctl(cpu, KVM_SET_REGS, &regs));
      assert(!ioctl(cpu, KVM_RUN, 0) && run->exit_reason == KVM_EXIT_MMIO);
      assert(run->mmio.phys_addr == 0x4000 && run->mmio.is_write);
      assert(!ioctl(cpu, KVM_RUN, 0) && run->exit_reason == KVM_EXIT_HLT);
      access_page(cpu, run, code, gpa, 81, false, true);
    }
    revoke_window(pair[0], 7, &region);
    uint16_t ack = 0;
    assert(recv(pair[1], &ack, sizeof ack, MSG_DONTWAIT) == sizeof ack && ack == 7);
    assert(mmap(base, 4096, PROT_READ, MAP_FIXED_NOREPLACE | MAP_SHARED,
                a, 0) == MAP_FAILED && errno == EEXIST);
    access_page(cpu, run, code, gpa, 0, false, false);
    access_page(cpu, run, code, gpa, 99, true, false);
    assert(pread(i ? b : a, &byte, 1, 0) == 1 && byte == 80 + i);
    region.memory_size = 0;
    assert(!ioctl(vm, KVM_SET_USER_MEMORY_REGION, &region));
    assert(!munmap(base, 4096));
  }
  close(pair[0]);
  close(pair[1]);
  close(b);
  close(a);
  munmap(run, length);
  close(cpu);
  close(vm);
  close(kvm);
  munmap(code, 4096);
  puts("KVM window revocation passed");
}
