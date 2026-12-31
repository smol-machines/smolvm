#include "affine.h"

#include <sys/resource.h>
#include <time.h>
static unsigned long long now_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts))
    abort();
  return ts.tv_sec * 1000000000ULL + ts.tv_nsec;
}

static int compute(void *lib) {
  int (*alloc)(unsigned long long *, size_t) = dlsym(lib, "cuMemAlloc_v2");
  int (*release)(unsigned long long) = dlsym(lib, "cuMemFree_v2");
  int (*upload)(unsigned long long, const void *, size_t) =
      dlsym(lib, "cuMemcpyHtoD_v2");
  int (*download)(void *, unsigned long long, size_t) =
      dlsym(lib, "cuMemcpyDtoH_v2");
  int (*load)(void **, const void *) = dlsym(lib, "cuModuleLoadData");
  int (*unload)(void *) = dlsym(lib, "cuModuleUnload");
  int (*lookup)(void **, void *, const char *) =
      dlsym(lib, "cuModuleGetFunction");
  int (*launch)(void *, unsigned, unsigned, unsigned, unsigned, unsigned,
                unsigned, unsigned, void *, void **, void **) =
      dlsym(lib, "cuLaunchKernel");
  int (*sync)(void) = dlsym(lib, "cuCtxSynchronize");
  int (*create)(void **, unsigned) = dlsym(lib, "cuStreamCreate");
  int (*destroy)(void *) = dlsym(lib, "cuStreamDestroy_v2");
  int (*begin)(void *, int) = dlsym(lib, "cuStreamBeginCapture_v2");
  int (*end_capture)(void *, void **) = dlsym(lib, "cuStreamEndCapture");
  int (*instantiate)(void **, void *, unsigned long long) =
      dlsym(lib, "cuGraphInstantiateWithFlags");
  int (*replay)(void *, void *) = dlsym(lib, "cuGraphLaunch");
  int (*free_exec)(void *) = dlsym(lib, "cuGraphExecDestroy");
  int (*free_graph)(void *) = dlsym(lib, "cuGraphDestroy");
  if (!alloc || !release || !upload || !download || !load || !unload ||
      !lookup || !launch || !sync || !create || !destroy || !begin ||
      !end_capture || !instantiate || !replay || !free_exec || !free_graph)
    return 1;
  enum { N = 65536 };
  unsigned values[N];
  for (unsigned i = 0; i < N; i++)
    values[i] = i ^ 0x12345678U;
  unsigned long long device = 0;
  void *module = NULL, *function = NULL, *args[] = {&device};
  void *stream = NULL, *graph = NULL, *exec = NULL;
  int rc = 0;
#define STEP(expr)                                                             \
  do {                                                                         \
    rc = (expr);                                                               \
    if (rc) {                                                                  \
      fprintf(stderr, "compute %s failed %d\n", #expr, rc);                    \
      goto done;                                                               \
    }                                                                          \
  } while (0)
  STEP(alloc(&device, sizeof values));
  STEP(upload(device, values, sizeof values));
  STEP(load(&module, affine_cubin));
  STEP(lookup(&function, module, "affine"));
  STEP(launch(function, N / 256, 1, 1, 256, 1, 1, 0, NULL, args, NULL));
  STEP(sync());
  enum { REPS = 100 };
  unsigned long long start = now_ns();
  for (unsigned i = 0; i < REPS; i++) {
    STEP(launch(function, N / 256, 1, 1, 256, 1, 1, 0, NULL, args, NULL));
    STEP(sync());
  }
  unsigned long long single = now_ns() - start;
  start = now_ns();
  for (unsigned i = 0; i < REPS; i++)
    STEP(launch(function, N / 256, 1, 1, 256, 1, 1, 0, NULL, args, NULL));
  unsigned long long submitted = now_ns() - start;
  STEP(sync());
  unsigned long long batch = now_ns() - start;
  // CPU work between small launches can let the broker go to sleep. Exercise
  // the first few launches after allocation as well as steady-state delivery.
  // Exclude the CPU interval and allocation from the reported latency.
  enum { GROUPS = 8, PACED = 32 };
  unsigned long long paced = 0;
  for (unsigned group = 0; group < GROUPS; ++group) {
    unsigned long long scratch = 0;
    STEP(alloc(&scratch, 16U << 20));
    for (unsigned j = 0; j < PACED; ++j) {
      unsigned long long idle = now_ns();
      while (now_ns() - idle < 50000)
        __builtin_ia32_pause();
      start = now_ns();
      STEP(launch(function, N / 256, 1, 1, 256, 1, 1, 0, NULL, args, NULL));
      STEP(sync());
      paced += now_ns() - start;
    }
    STEP(release(scratch));
  }
  memset(values, 0, sizeof values);
  STEP(download(values, device, sizeof values));
  for (unsigned i = 0; i < N; i++) {
    unsigned expected = i ^ 0x12345678U;
    for (unsigned j = 0; j < 1 + REPS * 2 + GROUPS * PACED; j++)
      expected = expected * 3U + i;
    if (values[i] != expected) {
      fprintf(stderr, "affine mismatch at %u\n", i);
      rc = 1;
      goto done;
    }
  }
  printf("kernel_ns_per_launch sync=%llu batch=%llu repetitions=%u "
         "submit=%llu final_sync_total_ns=%llu paced_sync=%llu\n",
         single / REPS, batch / REPS, REPS, submitted / REPS, batch - submitted,
         paced / (GROUPS * PACED));
  // Keep the original timings independent of the sweep. Measure in both
  // orders so progressively warmer queues don't look like a batch-size win.
  enum { SIZES = 6, ROUNDS = 8 };
  const unsigned sizes[SIZES] = {1, 8, 32, 100, 512, 2048};
  struct {
    unsigned long long submit, elapsed;
    long faults;
  } sweep[2][SIZES] = {0};
  unsigned multiplier = 1, offset = 0;
  for (int reverse = 0; reverse < 2; reverse++) {
    for (int step = 0; step < SIZES; step++) {
      int k = reverse ? SIZES - 1 - step : step;
      for (int round = 0; round < ROUNDS; round++) {
        struct rusage before, after;
        STEP(getrusage(RUSAGE_THREAD, &before));
        start = now_ns();
        for (unsigned i = 0; i < sizes[k]; i++)
          STEP(launch(function, N / 256, 1, 1, 256, 1, 1, 0, NULL, args, NULL));
        unsigned long long queued = now_ns();
        STEP(sync());
        unsigned long long end = now_ns();
        STEP(getrusage(RUSAGE_THREAD, &after));
        sweep[reverse][k].submit += queued - start;
        sweep[reverse][k].elapsed += end - start;
        sweep[reverse][k].faults += after.ru_minflt - before.ru_minflt;
      }
      // Each kernel applies x -> 3*x + index, modulo 2^32.
      for (unsigned i = 0; i < ROUNDS * sizes[k]; ++i) {
        multiplier *= 3;
        offset = 3 * offset + 1;
      }
    }
  }
  unsigned actual[N];
  STEP(download(actual, device, sizeof actual));
  for (unsigned i = 0; i < N; ++i) {
    if (actual[i] != values[i] * multiplier + i * offset) {
      fprintf(stderr, "batch sweep mismatch at %u\n", i);
      rc = 1;
      goto done;
    }
  }
  for (int reverse = 0; reverse < 2; reverse++)
    for (int k = 0; k < SIZES; ++k) {
      unsigned count = ROUNDS * sizes[k];
      printf("batch_sweep order=%s size=%u launches=%u submit_ns=%llu "
             "total_ns=%llu minor_faults=%ld\n",
             reverse ? "descending" : "ascending", sizes[k], count,
             sweep[reverse][k].submit / count, sweep[reverse][k].elapsed / count,
             sweep[reverse][k].faults);
    }
  // Repeat identical work on the same nonblocking stream. Capture is
  // explicit and outside the timings. Each mode gets one warmup batch.
  enum { WIDTH = 100 };
  STEP(create(&stream, 1));
  STEP(begin(stream, 0));
  for (int i = 0; i < WIDTH; ++i)
    STEP(launch(function, N / 256, 1, 1, 256, 1, 1, 0, stream, args, NULL));
  STEP(end_capture(stream, &graph));
  STEP(instantiate(&exec, graph, 0));
  for (int captured = 0; captured <= 1; ++captured) {
    STEP(upload(device, values, sizeof values));
    // The pageable upload can return after staging. The nonblocking
    // stream has no implicit dependency on the default stream.
    STEP(sync());
    unsigned long long elapsed = 0;
    long faults = 0;
    for (int round = 0; round <= ROUNDS; ++round) {
      struct rusage before, after;
      STEP(getrusage(RUSAGE_THREAD, &before));
      start = now_ns();
      if (captured) {
        STEP(replay(exec, stream));
      } else {
        for (int i = 0; i < WIDTH; ++i)
          STEP(launch(function, N / 256, 1, 1, 256, 1, 1, 0, stream, args, NULL));
      }
      STEP(sync());
      unsigned long long end = now_ns();
      STEP(getrusage(RUSAGE_THREAD, &after));
      if (round) {
        elapsed += end - start;
        faults += after.ru_minflt - before.ru_minflt;
      }
    }
    STEP(download(actual, device, sizeof actual));
    multiplier = 1;
    offset = 0;
    for (int j = 0; j < (ROUNDS + 1) * WIDTH; ++j) {
      multiplier *= 3;
      offset = 3 * offset + 1;
    }
    for (unsigned i = 0; i < N; ++i) {
      if (actual[i] != values[i] * multiplier + i * offset) {
        fprintf(stderr, "replay comparison mismatch at %u\n", i);
        rc = 1;
        goto done;
      }
    }
    printf("same_stream mode=%s size=%u rounds=%u batch_ns=%llu minor_faults=%ld\n",
           captured ? "graph" : "eager", WIDTH, ROUNDS, elapsed / ROUNDS, faults);
  }
  printf("affine: %u values verified\n", N);
done:
  if (exec && free_exec(exec))
    rc = 1;
  if (graph && free_graph(graph))
    rc = 1;
  if (stream && destroy(stream))
    rc = 1;
  if (module && unload(module))
    rc = 1;
  if (device && release(device))
    rc = 1;
  return rc;
#undef STEP
}
