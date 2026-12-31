// Keep four contexts live in one process. Replace a middle context while
// its siblings still own memory and issue commands after each replacement.
#include <cuda.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(call) do {                                                     \
  CUresult result = (call);                                                  \
  if (result != CUDA_SUCCESS) {                                              \
    fprintf(stderr, "%s returned %d\n", #call, result);                      \
    exit(1);                                                                 \
  }                                                                          \
} while (0)

enum { BYTES = 1 << 20 };
struct allocation {
  CUcontext context;
  CUdeviceptr ptr;
  uint32_t value;
};

static void create(struct allocation *a, unsigned value) {
  if (!value) {
    CHECK(cuDevicePrimaryCtxRetain(&a->context, 0));
    CHECK(cuCtxSetCurrent(a->context));
  } else {
    CHECK(cuCtxCreate(&a->context, NULL, CU_CTX_SCHED_AUTO, 0));
  }
  CUcontext current;
  CHECK(cuCtxGetCurrent(&current));
  if (current != a->context)
    exit(2);
  CHECK(cuMemAlloc(&a->ptr, BYTES));
  a->value = 123 + value;
  CHECK(cuMemsetD32(a->ptr, a->value, BYTES / 4));
  CHECK(cuCtxSynchronize());
}

static void verify(struct allocation *a) {
  static _Thread_local uint32_t words[BYTES / 4];
  CHECK(cuCtxSetCurrent(a->context));
  CHECK(cuMemcpyDtoH(words, a->ptr, BYTES));
  for (int i = 0; i < BYTES / 4; i++)
    if (words[i] != a->value)
      exit(3);
}

static pthread_barrier_t barrier;

static void *worker(void *arg) {
  struct allocation a;
  pthread_barrier_wait(&barrier);
  create(&a, (uintptr_t)arg);
  pthread_barrier_wait(&barrier);
  verify(&a);
  CHECK(cuMemFree(a.ptr));
  CHECK(cuCtxDestroy(a.context));
  return NULL;
}

#ifndef CONTEXT_COUNT
#define CONTEXT_COUNT 4
#endif

int main(void) {
  struct allocation a[CONTEXT_COUNT];
  CHECK(cuInit(0));
  for (int i = 0; i < CONTEXT_COUNT; i++)
    create(&a[i], i);
  if (getenv("CUDA_TEST_CONTEXT_LIMIT")) {
    CUcontext extra;
    CUresult status = cuCtxCreate(&extra, NULL, CU_CTX_SCHED_AUTO, 0);
    if (status != CUDA_ERROR_OUT_OF_MEMORY) {
      fprintf(stderr, "expected context limit, got %d\n", status);
      return 7;
    }
    puts("context limit reached");
  }
  for (int j = 0; j < 3; j++) {
    int k = j % 2 ? CONTEXT_COUNT - 2 : 1;
    verify(&a[k]);
    CHECK(cuMemFree(a[k].ptr));
    CHECK(cuCtxDestroy(a[k].context));
    create(&a[k], CONTEXT_COUNT + j);
    for (int i = 0; i < CONTEXT_COUNT; i++)
      verify(&a[i]);
  }
  for (int i = CONTEXT_COUNT - 1; i > 0; i--) {
    verify(&a[i]);
    CHECK(cuMemFree(a[i].ptr));
    CHECK(cuCtxDestroy(a[i].context));
  }
  // Concurrent mmap writers can briefly block another context's system
  // mapping check. Repeat with fresh threads and a live primary context.
  for (int round = 0; round < (CONTEXT_COUNT == 24 ? 12 : 1); round++) {
    pthread_t threads[3];
    if (pthread_barrier_init(&barrier, NULL, 3))
      return 4;
    for (uintptr_t i = 0; i < 3; i++)
      if (pthread_create(&threads[i], NULL, worker, (void *)(i + 7)))
        return 5;
    for (int i = 0; i < 3; i++)
      if (pthread_join(threads[i], NULL))
        return 6;
    pthread_barrier_destroy(&barrier);
  }
  verify(&a[0]);
  CHECK(cuMemFree(a[0].ptr));
  CHECK(cuDevicePrimaryCtxRelease(0));
  puts("contexts passed");
  return 0;
}
