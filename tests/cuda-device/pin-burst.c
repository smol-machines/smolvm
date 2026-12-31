// Replay Qwen2.5-1.5B's first vLLM offload without a model or Python runtime.
#include <cuda.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define CHECK(call)                                                            \
  do {                                                                         \
    CUresult rc = (call);                                                      \
    if (rc != CUDA_SUCCESS) {                                                  \
      fprintf(stderr, "%s returned %d\n", #call, rc);                          \
      return 1;                                                                \
    }                                                                          \
  } while (0)

static long now_us(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}

int main(void) {
  static const unsigned mib[] = {
      512, 32, 2,  32, 16, 64, 32, 64, 32, 64, 32, 64, 32, 32, 64, 32,
      32,  64, 32, 64, 32, 32, 64, 32, 64, 32, 32, 64, 32, 32, 64, 32,
      64,  32, 32, 64, 32, 64, 32, 32, 64, 32, 32, 64, 32, 64, 32, 32,
      64,  32, 64, 32, 32, 64, 32, 32, 64, 32, 64, 32, 32, 64, 32, 64,
      32,  32, 64, 32, 32, 64, 32, 64, 32, 32, 64, 32,
  };
  enum { buffers = sizeof mib / sizeof *mib };
  void *host[buffers];
  CUcontext ctx;
  CUdeviceptr device;
  CHECK(cuInit(0));
  CHECK(cuDevicePrimaryCtxRetain(&ctx, 0));
  CHECK(cuCtxSetCurrent(ctx));
  long start = now_us();
  for (unsigned i = 0; i < buffers; ++i)
    CHECK(cuMemAllocHost(&host[i], (size_t)mib[i] << 20));
  long elapsed = now_us() - start;

  // Give every page a unique tag. Verify after all transfers to catch aliasing.
  CHECK(cuMemAlloc(&device, 512UL << 20));
  uint32_t tag = 1;
  for (unsigned i = 0; i < buffers; ++i) {
    uint32_t *words = host[i];
    size_t bytes = (size_t)mib[i] << 20;
    for (size_t j = 0; j < bytes; j += 4096)
      words[j / 4] = tag++;
    CHECK(cuMemcpyHtoD(device, words, bytes));
    for (size_t j = 0; j < bytes; j += 4096)
      words[j / 4] = 0;
    CHECK(cuMemcpyDtoH(words, device, bytes));
  }
  tag = 1;
  for (unsigned i = 0; i < buffers; ++i) {
    uint32_t *words = host[i];
    for (size_t j = 0; j < ((size_t)mib[i] << 20); j += 4096)
      if (words[j / 4] != tag++) {
        fprintf(stderr, "buffer %u mismatch at byte %zu\n", i, j);
        return 1;
      }
    CHECK(cuMemFreeHost(host[i]));
  }
  CHECK(cuMemFree(device));
  CHECK(cuCtxSetCurrent(NULL));
  CHECK(cuDevicePrimaryCtxRelease(0));
  printf("pin_burst buffers=%u pages=%u alloc_us=%ld\n", (unsigned)buffers,
         tag - 1, elapsed);
  return 0;
}
