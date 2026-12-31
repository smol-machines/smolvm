#include <cuda.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#define CHECK(x)                                                               \
  do {                                                                         \
    CUresult rc = (x);                                                         \
    if (rc) {                                                                  \
      fprintf(stderr, "%s failed: %d\n", #x, rc);                              \
      return 1;                                                                \
    }                                                                          \
  } while (0)
static uint64_t ns(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000000ULL + t.tv_nsec;
}
int main(void) {
  // Two 8-bit states for each of 84 paged QLoRA tensors. Use uniform
  // sizes to isolate repeated prefetch overhead from model execution.
  enum { N = 168, bytes = 560 * 1024 };
  CUdeviceptr m[N];
  CUcontext ctx;
#if CUDA_VERSION >= 13000
  CUmemLocation gpu = {.type = CU_MEM_LOCATION_TYPE_DEVICE, .id = 0};
#endif
  CHECK(cuInit(0));
  CHECK(cuDevicePrimaryCtxRetain(&ctx, 0));
  CHECK(cuCtxSetCurrent(ctx));
  for (int i = 0; i < N; i++) {
    CHECK(cuMemAllocManaged(&m[i], bytes, CU_MEM_ATTACH_GLOBAL));
    CHECK(cuMemsetD32(m[i], i + 1, bytes / 4));
  }
  CHECK(cuCtxSynchronize());
  for (int pass = 0; pass < 9; pass++) {
    uint64_t t = ns();
#if CUDA_VERSION >= 13000
    for (int i = 0; i < N; i++)
      CHECK(cuMemPrefetchAsync(m[i], bytes, gpu, 0, 0));
#else
    for (int i = 0; i < N; i++)
      CHECK(cuMemPrefetchAsync(m[i], bytes, 0, 0));
#endif
    uint64_t submitted = ns();
    CHECK(cuCtxSynchronize());
    uint64_t end = ns();
    printf("round %d issue_us=%lu sync_us=%lu\n", pass, (submitted - t) / 1000,
           (end - submitted) / 1000);
  }
  for (int i = 0; i < N; i++) {
    for (int j = 0; j < bytes / 4; j++)
      if (((uint32_t *)(uintptr_t)m[i])[j] != (unsigned)i + 1)
        return 2;
    CHECK(cuMemFree(m[i]));
  }
  CHECK(cuDevicePrimaryCtxRelease(0));
  puts("prefetch passed");
}
