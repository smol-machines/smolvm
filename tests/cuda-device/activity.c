// Start profiling after CUDA owns the control descriptor, as PyTorch does.
#include "affine.h"
#include <cuda.h>
#include <cupti.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(call)                                                            \
  do {                                                                         \
    int rc = (call);                                                           \
    if (rc) {                                                                  \
      fprintf(stderr, "%s failed %d\n", #call, rc);                            \
      return 1;                                                                \
    }                                                                          \
  } while (0)

enum { LAUNCHES = 10 };
static atomic_uint seen;
static uint64_t starts[LAUNCHES], ends[LAUNCHES];

static void CUPTIAPI request(uint8_t **buffer, size_t *size, size_t *limit) {
  *size = 1024 * 1024;
  *buffer = malloc(*size);
  if (!*buffer)
    abort();
  *limit = 0;
}
static void CUPTIAPI complete(CUcontext ctx, uint32_t stream, uint8_t *buffer,
                              size_t size, size_t valid) {
  (void)ctx;
  (void)stream;
  (void)size;
  CUpti_Activity *record = NULL;
  CUptiResult rc;
  while ((rc = cuptiActivityGetNextRecord(buffer, valid, &record)) ==
         CUPTI_SUCCESS) {
    if (record->kind != CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL)
      continue;
    const CUpti_ActivityKernel9 *kernel = (const CUpti_ActivityKernel9 *)record;
    if (strcmp(kernel->name, "affine"))
      continue;
    unsigned i = atomic_fetch_add(&seen, 1);
    if (i >= LAUNCHES)
      abort();
    starts[i] = kernel->start;
    ends[i] = kernel->end;
  }
  if (rc != CUPTI_ERROR_MAX_LIMIT_REACHED)
    abort();
  free(buffer);
}

int main(void) {
  CUcontext ctx;
  CUmodule mod;
  CUfunction fn;
  CUdeviceptr p;
  CHECK(cuInit(0));
  CHECK(cuDevicePrimaryCtxRetain(&ctx, 0));
  CHECK(cuCtxSetCurrent(ctx));
  CHECK(cuModuleLoadData(&mod, affine_cubin));
  CHECK(cuModuleGetFunction(&fn, mod, "affine"));
  CHECK(cuMemAlloc(&p, 256 * sizeof(unsigned)));
  void *args[] = {&p};
  CHECK(cuptiActivityRegisterCallbacks(request, complete));
  for (int round = 0; round < 2; round++) {
    uint64_t before, after;
    seen = 0;
    CHECK(cuMemsetD32(p, 1, 256));
    CHECK(cuptiActivityEnable(CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL));
    CHECK(cuptiGetTimestamp(&before));
    // Leave room for sampling jitter on both sides of the measured interval.
    usleep(5000);
    for (int j = 0; j < LAUNCHES; j++)
      CHECK(cuLaunchKernel(fn, 1, 1, 1, 256, 1, 1, 0, NULL, args, NULL));
    CHECK(cuCtxSynchronize());
    usleep(5000);
    CHECK(cuptiGetTimestamp(&after));
    CHECK(cuptiActivityFlushAll(0));
    CHECK(cuptiActivityDisable(CUPTI_ACTIVITY_KIND_CONCURRENT_KERNEL));
    if (seen != LAUNCHES) {
      fprintf(stderr, "saw %u kernels\n", seen);
      return 1;
    }
    for (unsigned i = 0; i < LAUNCHES; i++) {
      if (starts[i] < before || ends[i] > after || ends[i] <= starts[i]) {
        fprintf(stderr, "invalid GPU time in round %d\n", round);
        return 1;
      }
    }
    unsigned result;
    CHECK(cuMemcpyDtoH(&result, p, sizeof result));
    if (result != 59049)
      return 1;
  }
  CHECK(cuMemFree(p));
  CHECK(cuModuleUnload(mod));
  CHECK(cuCtxSetCurrent(NULL));
  CHECK(cuDevicePrimaryCtxRelease(0));
  puts("activity passed");
  return 0;
}
