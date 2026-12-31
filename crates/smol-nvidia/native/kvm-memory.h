// Optional hardware check for the first page of a new, private, CPU-cacheable
// system allocation, before the driver maps it into the GPU address space.
// Never register a device register, BAR, notifier or existing workload buffer.
#include <linux/kvm.h>
static int check_kvm_page(void *page) {
  int kvm = -1, vm = -1, cpu = -1, result = -1;
  void *code = MAP_FAILED;
  struct kvm_run *run = MAP_FAILED;
  int len = 0;
  volatile uint8_t *byte = page;
  uint8_t saved = *byte;
  // Real mode: read [0x2000] into AL, invert it, store it back, halt.
  static const uint8_t probe[] = {0xa0, 0, 0x20, 0xf6, 0xd0,
                                  0xa2, 0, 0x20, 0xf4};
  struct kvm_sregs segments;
  struct kvm_regs regs = {.rip = 0, .rflags = 2};
  struct kvm_userspace_memory_region ram = {.memory_size = 4096};
  struct kvm_userspace_memory_region shared = {.slot = 1,
                                               .guest_phys_addr = 0x2000,
                                               .memory_size = 4096,
                                               .userspace_addr =
                                                   (uintptr_t)page};
  kvm = open("/dev/kvm", O_RDWR | O_CLOEXEC);
  if (kvm < 0 || ioctl(kvm, KVM_GET_API_VERSION, 0) != KVM_API_VERSION)
    goto out;
  len = ioctl(kvm, KVM_GET_VCPU_MMAP_SIZE, 0);
  if (len < (int)sizeof(*run))
    goto out;
  vm = ioctl(kvm, KVM_CREATE_VM, 0);
  if (vm < 0)
    goto out;
  code = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
              -1, 0);
  if (code == MAP_FAILED)
    goto out;
  memcpy(code, probe, sizeof probe);
  ram.userspace_addr = (uintptr_t)code;
  if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &ram) ||
      ioctl(vm, KVM_SET_USER_MEMORY_REGION, &shared))
    goto out;
  cpu = ioctl(vm, KVM_CREATE_VCPU, 0);
  if (cpu < 0 || ioctl(cpu, KVM_GET_SREGS, &segments))
    goto out;
  segments.cs.base = 0;
  segments.cs.selector = 0;
  if (ioctl(cpu, KVM_SET_SREGS, &segments) || ioctl(cpu, KVM_SET_REGS, &regs))
    goto out;
  run = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, cpu, 0);
  if (run == MAP_FAILED)
    goto out;
  *byte = 0x35;
  if (ioctl(cpu, KVM_RUN, 0))
    goto out;
  if (run->exit_reason != KVM_EXIT_HLT || *byte != 0xca) {
    fprintf(stderr, "KVM memory check failed exit=%u\n", run->exit_reason);
    goto out;
  }
  shared.memory_size = 0;
  if (ioctl(vm, KVM_SET_USER_MEMORY_REGION, &shared))
    goto out;
  result = 0;
out:
  if (run != MAP_FAILED)
    munmap(run, len);
  if (cpu >= 0)
    close(cpu);
  if (vm >= 0)
    close(vm);
  if (kvm >= 0)
    close(kvm);
  if (code != MAP_FAILED)
    munmap(code, 4096);
  *byte = saved;
  return result;
}
