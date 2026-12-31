// Two live contexts take turns submitting bursts. Check every output after
// the last handoff to detect lost updates or writes to the wrong buffer.
#include "affine.h"
#include <cuda.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define CHECK(call)                                                            \
  do {                                                                         \
    int rc = (call);                                                           \
    if (rc) {                                                                  \
      fprintf(stderr, "%s failed %d\n", #call, rc);                            \
      return 1;                                                                \
    }                                                                          \
  } while (0)
static uint64_t nanos(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts))
    abort();
  return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}
enum { N = 65536, REPS = 1024, ROUNDS = 6 };
static int order_ns(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return (x > y) - (x < y);
}

static int worker(int id, int rx, int tx) {
  CUcontext ctx;
  CUdeviceptr p;
  CUmodule mod;
  CUfunction fn;
  unsigned values[N];
  for (unsigned i = 0; i < N; i++)
    values[i] = i + id;
  CHECK(cuInit(0));
  CHECK(cuDevicePrimaryCtxRetain(&ctx, 0));
  CHECK(cuCtxSetCurrent(ctx));
  CHECK(cuMemAlloc(&p, sizeof values));
  CHECK(cuMemcpyHtoD(p, values, sizeof values));
  CHECK(cuModuleLoadData(&mod, affine_cubin));
  CHECK(cuModuleGetFunction(&fn, mod, "affine"));
  void *args[] = {&p};
  char signal = 1;
  for (int r = 0; r <= ROUNDS; r++) {
    if ((r || id) && read(rx, &signal, 1) != 1)
      return 1;
    uint64_t begin = nanos();
    for (int j = 0; j < REPS; j++)
      CHECK(cuLaunchKernel(fn, N / 256, 1, 1, 256, 1, 1, 0, NULL, args, NULL));
    CHECK(cuCtxSynchronize());
    uint64_t end = nanos();
    if (write(tx, &signal, 1) != 1)
      return 1;
    if (r)
      printf("worker %d round %d ns %lu\n", id, r, (end - begin) / REPS);
  }
  if (!id && read(rx, &signal, 1) != 1)
    return 1;
  // Race spaced launches on distinct channels with changes to allocation
  // state. The workers take turns issuing control requests mid-group.
  enum { GROUPS = 8, PACED = 32 };
  uint64_t latency[GROUPS * PACED];
  for (int group = 0; group < GROUPS; ++group) {
    if (write(tx, &signal, 1) != 1 || read(rx, &signal, 1) != 1)
      return 1;
    CUdeviceptr scratch;
    for (int j = 0; j < PACED; ++j) {
      if (id == group % 2 && j == PACED / 2) {
        CHECK(cuMemAlloc(&scratch, 16U << 20));
        CHECK(cuMemFree(scratch));
      }
      uint64_t start = nanos();
      while (nanos() - start < 50000)
        __builtin_ia32_pause();
      start = nanos();
      CHECK(cuLaunchKernel(fn, N / 256, 1, 1, 256, 1, 1, 0, NULL, args, NULL));
      CHECK(cuCtxSynchronize());
      latency[group * PACED + j] = nanos() - start;
    }
  }
  CHECK(cuMemcpyDtoH(values, p, sizeof values));
  unsigned scale = 1, bias = 0;
  for (unsigned j = 0; j < REPS * (ROUNDS + 1) + GROUPS * PACED; j++) {
    scale *= 3u;
    bias = bias * 3u + 1;
  }
  for (unsigned i = 0; i < N; i++) {
    unsigned x = (i + id) * scale + i * bias;
    if (values[i] != x)
      return 1;
  }
  CHECK(cuModuleUnload(mod));
  CHECK(cuMemFree(p));
  CHECK(cuDevicePrimaryCtxRelease(0));
  const size_t count = GROUPS * PACED;
  qsort(latency, count, sizeof(*latency), order_ns);
  printf("paced worker=%d count=%zu p50_ns=%lu p95_ns=%lu p99_ns=%lu\n", id,
         count, latency[(count - 1) / 2], latency[(count * 95 - 1) / 100],
         latency[(count * 99 - 1) / 100]);
  return 0;
}
int main(int argc, char **argv) {
  if (argc == 3)
    return worker(1, atoi(argv[1]), atoi(argv[2]));
  int a[2], b[2], status;
  if (pipe(a) || pipe(b))
    return 1;
  pid_t child = fork();
  if (child < 0)
    return 1;
  alarm(40);
  if (!child) {
    close(a[1]);
    close(b[0]);
#ifdef FORK_BEFORE_CUDA
    // Both processes inherit the same mmap base. Neither has called cuInit.
    return worker(1, a[0], b[1]);
#else
    char x[16], y[16];
    snprintf(x, sizeof x, "%d", a[0]);
    snprintf(y, sizeof y, "%d", b[1]);
    execl("/proc/self/exe", "alternate", x, y, (char *)NULL);
    return 1;
#endif
  }
  close(a[0]);
  close(b[1]);
  int rc = worker(0, b[0], a[1]);
  close(a[1]);
  if (waitpid(child, &status, 0) != child || status)
    return 1;
  if (!rc)
    puts("alternating workers passed");
  return rc;
}
