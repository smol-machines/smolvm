// A supervisor starts fresh processes without initializing CUDA itself.
#include <cuda.h>
#include <sys/mman.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHECK(call)                                                            \
  do {                                                                         \
    CUresult rc = (call);                                                      \
    if (rc) {                                                                  \
      fprintf(stderr, "worker %u: %s returned %d\n", id, #call, rc);           \
      return 1;                                                                \
    }                                                                          \
  } while (0)

static int worker(unsigned id, int rx, int tx) {
#ifdef ALIGN_WORKERS
  // Emulate separate guest processes arriving at the same anonymous
  // allocation boundary after loading their respective runtimes.
  if (tx >= 0) {
    size_t len = 4ULL << 40;
    void *p = mmap(NULL, len, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE | MAP_NORESERVE, -1, 0);
    if (p == MAP_FAILED) return 1;
    size_t keep = len - ((uintptr_t)p % len);
    if (keep != len && munmap((char *)p + keep, len - keep)) return 1;
  }
#endif
  CUcontext ctx;
  CUdeviceptr p;
  unsigned buf[1024];
  CHECK(cuInit(0));
  CHECK(cuDevicePrimaryCtxRetain(&ctx, 0));
  CHECK(cuCtxSetCurrent(ctx));
#ifdef ASYNC_POOL
  // Keep a separate default pool live in every process across the barrier.
  const size_t bytes = 4U << 20;
  CHECK(cuMemAllocAsync(&p, bytes, NULL));
  CHECK(cuMemsetD32(p + bytes - 4, id, 1));
  CHECK(cuCtxSynchronize());
#else
  CHECK(cuMemAlloc(&p, sizeof buf));
#endif
  if (tx >= 0) {
    char ready = 1;
    enum { BUFFERS = 3 };
    void *host[BUFFERS];
    for (unsigned i = 0; i < BUFFERS; ++i)
      CHECK(cuMemAllocHost(&host[i], 4U << 20));
    CHECK(cuMemsetD32(p, id, 1024));
    CHECK(cuCtxSynchronize());
    if (write(tx, &ready, 1) != 1)
      return 1;
    // If another worker fails during setup, the supervisor must see EOF
    // instead of waiting for a ready byte while all surviving workers wait.
    close(tx);
    if (read(rx, &ready, 1) != 1)
      return 1;
    close(rx);
    CHECK(cuMemcpyDtoH(buf, p, sizeof buf));
    for (unsigned j = 0; j < 1024; ++j)
      if (buf[j] != id)
        return 1;
    for (unsigned i = 0; i < BUFFERS; ++i) {
      CHECK(cuMemcpyDtoHAsync(host[i], p, sizeof buf, NULL));
      CHECK(cuCtxSynchronize());
      if (memcmp(buf, host[i], sizeof buf))
        return 1;
      CHECK(cuMemFreeHost(host[i]));
    }
  }
  for (unsigned i = 0; i < 16; ++i) {
    unsigned value = id * 100 + i;
    CHECK(cuMemsetD32(p, value, 1024));
    CHECK(cuMemcpyDtoH(buf, p, sizeof buf));
    for (unsigned j = 0; j < 1024; ++j)
      if (buf[j] != value)
        return 1;
  }
#ifdef ASYNC_POOL
  CHECK(cuMemcpyDtoH(buf, p + bytes - 4, 4));
  if (buf[0] != id)
    return 1;
  CHECK(cuMemFreeAsync(p, NULL));
  CHECK(cuCtxSynchronize());
#else
  CHECK(cuMemFree(p));
#endif
  CHECK(cuDevicePrimaryCtxRelease(0));
  return 0;
}

#ifndef WORKERS
#define WORKERS 4
#endif

// Release the workers only when all have resident CUDA contexts and buffers.
static int overlap(void) {
  int ready[2], start[2];
  pid_t pids[WORKERS];
  if (pipe(ready) || pipe(start))
    return 1;
  int spawned = 0;
  for (; spawned < WORKERS; ++spawned) {
    pid_t pid = fork();
    if (pid < 0)
      break;
    if (!pid) {
      close(ready[0]);
      close(start[1]);
#ifdef FORK_BEFORE_CUDA
      _exit(worker(spawned + 1, start[0], ready[1]));
#else
      char id[16], rx[16], tx[16];
      snprintf(id, sizeof id, "%d", spawned + 1);
      snprintf(rx, sizeof rx, "%d", start[0]);
      snprintf(tx, sizeof tx, "%d", ready[1]);
      execl("/proc/self/exe", "workers", id, rx, tx, (char *)NULL);
      _exit(2);
#endif
    }
    pids[spawned] = pid;
  }
  close(ready[1]);
  close(start[0]);
  int failed = spawned != WORKERS;
  char token = 1;
  for (int i = 0; !failed && i < spawned; ++i)
    failed = read(ready[0], &token, 1) != 1;
  for (int i = 0; !failed && i < spawned; ++i)
    failed = write(start[1], &token, 1) != 1;
  close(ready[0]);
  close(start[1]);
  for (int i = 0; i < spawned; ++i) {
    int status;
    if (waitpid(pids[i], &status, 0) != pids[i] || status)
      failed = 1;
  }
  return failed;
}
int main(int argc, char **argv) {
  alarm(40);
  if (argc == 4)
    return worker(atoi(argv[1]), atoi(argv[2]), atoi(argv[3]));
  int rounds = argc == 2 && !strcmp(argv[1], "--stress") ? 12 : 1;
  if (argc != 1 && rounds == 1)
    return 1;
  for (int i = 0; i < rounds; ++i) {
    alarm(40);
    if (overlap()) {
      fprintf(stderr, "CUDA worker startup round %d failed\n", i + 1);
      return 1;
    }
  }
  printf("%d concurrent CUDA workers passed\n", WORKERS);
  if (worker(WORKERS + 1, -1, -1))
    return 1;
  puts("CUDA worker restart passed");
  return 0;
}
