// Run only on the disposable bridge.
#include <cuda.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(call)                                                            \
  do {                                                                         \
    CUresult rc = (call);                                                      \
    if (rc != CUDA_SUCCESS) {                                                  \
      fprintf(stderr, "%s returned %d\n", #call, rc);                          \
      return 1;                                                                \
    }                                                                          \
  } while (0)

int main(int argc, char **argv) {
  CUcontext ctx;
  CUdevice dev;
  CUdeviceptr a, b, retry;
  const size_t gib = 1ULL << 30;
  const size_t length = 4 * gib + (16 << 20);
  uint32_t value = 0x12345678, other = 0xdeadbeef, result = 0, low = 0;
  int offload = argc == 2 && !strcmp(argv[1], "--offload");
  int managed = argc == 2 && !strcmp(argv[1], "--managed");
  if (offload || managed) {
    // Fork before CUDA initialization. The replacement process below needs
    // both resources back even if the first worker never ran its destructors.
    int ready[2];
    if (pipe(ready))
      return 1;
    pid_t pid = fork();
    if (pid < 0)
      return 1;
    if (pid == 0) {
      close(ready[0]);
      void *pin;
      CHECK(cuInit(0));
      CHECK(cuDevicePrimaryCtxRetain(&ctx, 0));
      CHECK(cuCtxSetCurrent(ctx));
      CHECK(cuMemAlloc(&a, 4 * gib));
      if (managed) {
        CHECK(cuMemAllocManaged(&b, gib, CU_MEM_ATTACH_GLOBAL));
        CHECK(cuMemcpyHtoD(b, &value, sizeof value));
        CHECK(cuMemcpyDtoH(&result, b, sizeof result));
        if (result != value)
          return 1;
      } else {
        CHECK(cuMemAllocHost(&pin, gib / 2));
        *(uint32_t *)pin = value;
        CHECK(cuMemcpyHtoD(a, pin, sizeof value));
      }
      if (write(ready[1], "R", 1) != 1)
        return 1;
      // Keep a live DMA buffer while the parent interrupts a second pin
      // large enough to span multiple prefault chunks per helper.
      if (offload) {
        void *next;
        CHECK(cuMemAllocHost(&next, 2 * gib));
      }
      for (;;)
        pause();
    }
    close(ready[1]);
    char mark;
    if (read(ready[0], &mark, 1) != 1 || mark != 'R')
      return 1;
    if (offload)
      usleep(10000);  // Aim for the cold fault window. Either outcome must unwind.
    if (kill(pid, SIGKILL))
      return 1;
    close(ready[0]);
    int status;
    if (waitpid(pid, &status, 0) != pid || !WIFSIGNALED(status) ||
        WTERMSIG(status) != SIGKILL)
      return 1;
  }
  CHECK(cuInit(0));
  CHECK(cuDeviceGet(&dev, 0));
  CHECK(cuDevicePrimaryCtxRetain(&ctx, dev));
  CHECK(cuCtxSetCurrent(ctx));
  int extended = argc == 2 && !strcmp(argv[1], "--extended-cache");
  int wide = argc == 2 && !strcmp(argv[1], "--wide-cache");
  if (wide || extended || (argc == 2 && !strcmp(argv[1], "--large-cache"))) {
    // Retain a single cache across a denied request and check offsets
    // 4 GiB apart. The larger case also crosses the old 12 GiB ceiling.
    size_t bytes = (wide ? 17 : extended ? 13 : 8) * gib;
    CHECK(cuMemAlloc(&a, bytes));
    CHECK(cuMemcpyHtoD(a + bytes - 4 * gib - sizeof other, &other, sizeof other));
    CHECK(cuMemcpyHtoD(a + bytes - sizeof value, &value, sizeof value));
    if (cuMemAlloc(&b, 3 * gib) != CUDA_ERROR_OUT_OF_MEMORY)
      return 1;
    CHECK(cuMemcpyDtoH(&result, a + bytes - sizeof value, sizeof result));
    CHECK(cuMemcpyDtoH(&low, a + bytes - 4 * gib - sizeof low, sizeof low));
    if (result != value || low != other)
      return 1;
    CHECK(cuMemFree(a));
    CHECK(cuMemAlloc(&retry, bytes));
    CHECK(cuMemFree(retry));
    CHECK(cuCtxSetCurrent(NULL));
    CHECK(cuDevicePrimaryCtxRelease(dev));
    puts("Large cache quota and retry passed");
    return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--pin-cache")) {
    // PyTorch rounds a 3 GiB pinned allocation to 4 GiB. A 24 GiB guest
    // can hold that allocation alongside driver buffers, with <1 GiB left.
    // cudaHostRegister rounds an unaligned buffer to 4 GiB plus one page.
    void *extra;
    char *base = mmap(NULL, 4 * gib + 4096, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
      return 1;
    char *cache = base + 1;
    CHECK(cuMemHostRegister(cache, 4 * gib, 0));
    if (cuMemAllocHost(&extra, gib) != CUDA_ERROR_OUT_OF_MEMORY ||
        cuMemAllocHost(&extra, 8 * gib + 4096) != CUDA_ERROR_OUT_OF_MEMORY)
      return 1;
    CHECK(cuMemAlloc(&a, sizeof value));
    char *last = cache + 4 * gib - sizeof value;
    memcpy(last, &value, sizeof value);
    CHECK(cuMemcpyHtoD(a, last, sizeof value));
    CHECK(cuMemcpyDtoH(cache, a, sizeof value));
    if (memcmp(cache, &value, sizeof value))
      return 1;
    CHECK(cuMemFree(a));
    CHECK(cuMemHostUnregister(cache));
    if (munmap(base, 4 * gib + 4096))
      return 1;
    CHECK(cuMemAllocHost(&extra, gib));
    CHECK(cuMemFreeHost(extra));
    CHECK(cuCtxSetCurrent(NULL));
    CHECK(cuDevicePrimaryCtxRelease(dev));
    puts("Pinned cache quota and readback passed");
    return 0;
  }
  if (offload) {
    // A 20 GiB guest can pin 4 GiB including its driver buffers. The last
    // half GiB must fail without disturbing any of the first seven leases.
    void *pins[8];
    size_t block = gib / 2;
    // A malloc-backed registration may span one extra page. Exercise the
    // first and last bytes across the boundary before exhausting the quota.
    char *base = mmap(NULL, block + 4096, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED)
      return 1;
    CHECK(cuMemHostRegister(base + 1, block, 0));
    CHECK(cuMemAlloc(&a, 1));
    base[1] = 42;
    base[block] = 0;
    CHECK(cuMemcpyHtoD(a, base + 1, 1));
    CHECK(cuMemcpyDtoH(base + block, a, 1));
    if (base[block] != 42)
      return 1;
    CHECK(cuMemFree(a));
    CHECK(cuMemHostUnregister(base + 1));
    // PyTorch also registers many tiny tensors alongside weight buffers.
    // Cross the old 96-lease limit without consuming a large byte budget.
    for (unsigned i = 0; i < 144; ++i) {
      CHECK(cuMemHostRegister(base + i * 4096, 4096, 0));
    }
    for (unsigned i = 0; i < 144; ++i) {
      CHECK(cuMemHostUnregister(base + i * 4096));
    }
    if (munmap(base, block + 4096))
      return 1;
    // A single tensor can cross 2 GiB. Its last page must be counted and
    // accessible. Reject requests above the aggregate cap before pinning.
    const size_t large = 2 * gib + 4096;
    CHECK(cuMemAllocHost(&pins[0], large));
    CHECK(cuMemAlloc(&a, sizeof value));
    char *last = (char *)pins[0] + large - sizeof value;
    memcpy(last, &value, sizeof value);
    CHECK(cuMemcpyHtoD(a, last, sizeof value));
    CHECK(cuMemcpyDtoH(&result, a, sizeof value));
    if (result != value)
      return 1;
    CHECK(cuMemFree(a));
    CHECK(cuMemFreeHost(pins[0]));
    if (cuMemAllocHost(&pins[0], 8 * gib + 4096) != CUDA_ERROR_OUT_OF_MEMORY)
      return 1;
    for (unsigned i = 0; i < 7; ++i) {
      CHECK(cuMemAllocHost(&pins[i], block));
      ((uint32_t *)pins[i])[block / sizeof(uint32_t) - 1] = value + i;
    }
    if (cuMemAllocHost(&pins[7], block) != CUDA_ERROR_OUT_OF_MEMORY)
      return 1;
    CHECK(cuMemFreeHost(pins[0]));
    CHECK(cuMemAllocHost(&pins[7], block));
    CHECK(cuMemAlloc(&a, 4 * gib));
    for (unsigned i = 1; i < 7; ++i) {
      CHECK(cuMemcpyHtoD(a, (char *)pins[i] + block - sizeof value, sizeof value));
      CHECK(cuMemcpyDtoH(pins[7], a, sizeof value));
      if (*(uint32_t *)pins[7] != value + i)
        return 1;
      CHECK(cuMemFreeHost(pins[i]));
    }
    CHECK(cuMemFreeHost(pins[7]));
    CHECK(cuMemFree(a));
    CHECK(cuCtxSetCurrent(NULL));
    CHECK(cuDevicePrimaryCtxRelease(dev));
    puts("Offload pin budget, retry and readback passed");
    return 0;
  }
  if (managed) {
    // With 4 GiB allocated and 1 GiB managed, the additional half GiB
    // charged against the device budget must prevent another 3.75 GiB.
    const size_t extra = 3 * gib + 3 * gib / 4;
    CHECK(cuMemAlloc(&a, 4 * gib));
    CHECK(cuMemAllocManaged(&b, gib, CU_MEM_ATTACH_GLOBAL));
    CHECK(cuMemcpyHtoD(b + gib - 4, &value, sizeof value));
    if (cuMemAlloc(&retry, extra) != CUDA_ERROR_OUT_OF_MEMORY)
      return 1;
    CHECK(cuMemcpyDtoH(&result, b + gib - 4, sizeof result));
    if (result != value)
      return 1;
    CHECK(cuMemFree(b));
    CHECK(cuMemAlloc(&retry, extra));
    // Reverse the allocation order. The same total must still be rejected.
    if (cuMemAllocManaged(&b, gib, CU_MEM_ATTACH_GLOBAL) == CUDA_SUCCESS)
      return 1;
    CHECK(cuMemFree(retry));
    CHECK(cuMemAllocManaged(&b, gib, CU_MEM_ATTACH_GLOBAL));
    CHECK(cuMemFree(b));
    CHECK(cuMemFree(a));
    CHECK(cuCtxSetCurrent(NULL));
    CHECK(cuDevicePrimaryCtxRelease(dev));
    puts("Shared managed budget and retry passed");
    return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--two-gib")) {
    CHECK(cuMemAlloc(&a, gib));
    CHECK(cuMemcpyHtoD(a, &value, sizeof value));
    if (cuMemAlloc(&b, gib + (16U << 20)) != CUDA_ERROR_OUT_OF_MEMORY)
      return 1;
    CHECK(cuMemcpyDtoH(&result, a, sizeof result));
    if (result != value)
      return 1;
    CHECK(cuMemFree(a));
    CHECK(cuMemAlloc(&b, gib + (16U << 20)));
    CHECK(cuMemFree(b));
    CHECK(cuCtxSetCurrent(NULL));
    CHECK(cuDevicePrimaryCtxRelease(dev));
    puts("Custom GPU budget and retry passed");
    return 0;
  }
  // A 1 GiB guest gets a 128 MiB budget. In the larger test VM, context
  // pages leave less than the full 512 MiB budget available to the caller.
  // Reject a single oversized descriptor and aggregate overcommit, then
  // prove that a released lease is usable again on the same context.
  void *first, *second;
  int small = argc == 2 && !strcmp(argv[1], "--small");
  if (!small && argc != 1)
    return 1;
  size_t pin_size = (small ? 96U : 256U) << 20;
  if (cuMemAllocHost(&first, 257U << 20) != CUDA_ERROR_OUT_OF_MEMORY)
    return 1;
  CHECK(cuMemAllocHost(&first, pin_size));
  if (cuMemAllocHost(&second, pin_size) != CUDA_ERROR_OUT_OF_MEMORY)
    return 1;
  CHECK(cuMemFreeHost(first));
  CHECK(cuMemAllocHost(&second, pin_size));
  CHECK(cuMemFreeHost(second));
  if (small) {
    // Leave holes in the low slots. The remaining 1,024 registrations
    // still charge 64 MiB, including those above the old table limit.
    const size_t part = 64 * 1024, stride = part + 4096;
    char *parts = mmap(NULL, 1536 * stride, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (parts == MAP_FAILED)
      return 1;
    for (int i = 0; i < 1536; i++)
      CHECK(cuMemHostRegister(parts + i * stride, part, 0));
    for (int i = 0; i < 512; i++)
      CHECK(cuMemHostUnregister(parts + i * stride));
    if (cuMemAllocHost(&first, 64U << 20) != CUDA_ERROR_OUT_OF_MEMORY)
      return 1;
    for (int i = 512; i < 1024; i++)
      CHECK(cuMemHostUnregister(parts + i * stride));
    CHECK(cuMemAllocHost(&first, 64U << 20));
    CHECK(cuMemFreeHost(first));
    for (int i = 1024; i < 1536; i++)
      CHECK(cuMemHostUnregister(parts + i * stride));
    if (munmap(parts, 1536 * stride))
      return 1;
    CHECK(cuCtxSetCurrent(NULL));
    CHECK(cuDevicePrimaryCtxRelease(dev));
    puts("Small guest pin budget and retry passed");
    return 0;
  }
  if (cuMemAlloc(&a, 7 * gib) != CUDA_ERROR_OUT_OF_MEMORY)
    return 1;
  CHECK(cuMemAlloc(&a, length));
  // Force base pages even on a guest with transparent huge pages. Fault
  // alternate pages first so adjacent virtual pages are rarely contiguous.
  const size_t bytes = 16U << 20;
  uint32_t *pages = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (pages == MAP_FAILED || madvise(pages, bytes, MADV_NOHUGEPAGE))
    return 1;
  for (unsigned parity = 0; parity < 2; ++parity)
    for (size_t i = parity; i < bytes / 4096; i += 2)
      pages[i * 1024] = i + 1;
  CHECK(cuMemHostRegister(pages, bytes, 0));
  CHECK(cuMemcpyHtoD(a, pages, bytes));
  // Read back into a separate pageable buffer so mapping mistakes cannot
  // cancel out when the same ordering is used in both directions.
  CHECK(cuMemHostUnregister(pages));
  if (munmap(pages, bytes))
    return 1;
  pages = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (pages == MAP_FAILED)
    return 1;
  CHECK(cuMemcpyDtoH(pages, a, bytes));
  for (size_t i = 0; i < bytes / 4096; ++i)
    if (pages[i * 1024] != i + 1)
      return 1;
  if (munmap(pages, bytes))
    return 1;
  // Same low 32 bits. A truncated size or offset must not pass this test.
  CHECK(cuMemcpyHtoD(a + length - 4 * gib - sizeof other, &other, sizeof other));
  CHECK(cuMemcpyHtoD(a + length - sizeof value, &value, sizeof value));
  CHECK(cuMemAlloc(&b, gib));
  if (cuMemAlloc(&retry, gib) != CUDA_ERROR_OUT_OF_MEMORY)
    return 1;
  CHECK(cuMemFree(b));
  CHECK(cuMemAlloc(&retry, gib));
  CHECK(cuMemcpyDtoH(&result, a + length - sizeof value, sizeof result));
  CHECK(cuMemcpyDtoH(&low, a + length - 4 * gib - sizeof other, sizeof low));
  CHECK(cuMemFree(retry));
  CHECK(cuMemFree(a));
  // Increasing the number of KVM slots must not raise the managed byte
  // budget. Exercise it with only two live mappings, then reuse the space.
  const size_t half = 256U << 20;
  CHECK(cuMemAllocManaged(&a, half, CU_MEM_ATTACH_GLOBAL));
  CHECK(cuMemAllocManaged(&b, half, CU_MEM_ATTACH_GLOBAL));
  CHECK(cuMemcpyHtoD(a, &value, sizeof value));
  if (cuMemAllocManaged(&retry, 2U << 20, CU_MEM_ATTACH_GLOBAL) == CUDA_SUCCESS)
    return 1;
  CHECK(cuMemFree(b));
  CHECK(cuMemAllocManaged(&retry, half, CU_MEM_ATTACH_GLOBAL));
  CHECK(cuMemcpyHtoD(retry, &other, sizeof other));
  uint32_t held = 0, replaced = 0;
  CHECK(cuMemcpyDtoH(&held, a, sizeof held));
  CHECK(cuMemcpyDtoH(&replaced, retry, sizeof replaced));
  CHECK(cuMemFree(retry));
  CHECK(cuMemFree(a));
  if (held != value || replaced != other)
    return 1;
  CHECK(cuCtxSetCurrent(NULL));
  CHECK(cuDevicePrimaryCtxRelease(dev));
  if (value != result || low != other)
    return 1;
  puts("CUDA allocation limits, retry and readback passed");
  return 0;
}
