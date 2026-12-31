// All processes initialize CUDA independently. No GPU state crosses fork.
#include <cuda_runtime_api.h>
#include <nvml.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#define IPC_REOPENS 64U
#ifndef IPC_CHURN
#define IPC_CHURN 0
#endif
#ifndef IPC_BYTES
#define IPC_BYTES 4096ULL
#endif
#ifndef IPC_READERS
#define IPC_READERS 1
#endif
#define IPC_WORD (IPC_BYTES / sizeof(uint32_t) - 1)
#define CHECK(call)                                                            \
  do {                                                                         \
    int rc = (call);                                                           \
    if (rc) {                                                                  \
      fprintf(stderr, "%s failed (%d)\n", #call, rc);                          \
      return 1;                                                                \
    }                                                                          \
  } while (0)
struct message {
  cudaIpcMemHandle_t memory;
  cudaIpcEventHandle_t event;
};
// A mapping of the parent's bytes must not increase the child's private
// usage. Only require guest PIDs where the backend reports them separately.
static int check_usage(void) {
  nvmlDevice_t device;
  nvmlProcessInfo_t rows[16];
  unsigned count = 16;
  int owner = 0, borrower = 0;
  CHECK(nvmlInit_v2());
  CHECK(nvmlDeviceGetHandleByIndex_v2(0, &device));
  CHECK(nvmlDeviceGetComputeRunningProcesses_v3(device, &count, rows));
  CHECK(nvmlShutdown());
  for (unsigned i = 0; i < count; i++) {
    if (rows[i].pid == (unsigned)getppid())
      owner = rows[i].usedGpuMemory >= IPC_BYTES;
    if (rows[i].pid == (unsigned)getpid())
      borrower = rows[i].usedGpuMemory > 0 && rows[i].usedGpuMemory < IPC_BYTES;
  }
  if (!owner || !borrower)
    return 1;
  return 0;
}
static uint64_t nanos(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts))
    abort();
  return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static int initialize(void) {
#ifdef IPC_BLOCKING
  CHECK(cudaSetDeviceFlags(cudaDeviceScheduleBlockingSync));
#endif
  CHECK(cudaSetDevice(0));
#ifdef IPC_BLOCKING
  unsigned flags = 0;
  CHECK(cudaGetDeviceFlags(&flags));
  if ((flags & cudaDeviceScheduleMask) != cudaDeviceScheduleBlockingSync)
    return 1;
#endif
  return 0;
}

// Once the last view closes the runtime must create a new mapping. Reopen
// the same export while its owner is alive and verify each prior write.
static int reopen(cudaIpcMemHandle_t handle, unsigned index, uint32_t word) {
  uint64_t open_ns = 0, use_ns = 0, close_ns = 0, slowest = 0;
  uint64_t begin = nanos();
  for (unsigned i = 0; i < IPC_REOPENS; i++) {
    uint32_t *mem, actual;
    uint64_t start = nanos();
    CHECK(cudaIpcOpenMemHandle((void **)&mem, handle,
                               cudaIpcMemLazyEnablePeerAccess));
    uint64_t opened = nanos();
    open_ns += opened - start;
    CHECK(cudaMemcpy(&actual, mem + IPC_WORD - index, sizeof actual,
                     cudaMemcpyDefault));
    if (actual != word)
      return 6;
    ++word;
    CHECK(cudaMemcpy(mem + IPC_WORD - index, &word, sizeof word,
                     cudaMemcpyDefault));
    CHECK(cudaDeviceSynchronize());
    uint64_t closing = nanos();
    CHECK(cudaIpcCloseMemHandle(mem));
    uint64_t end = nanos();
    use_ns += closing - opened;
    close_ns += end - closing;
    if (end - start > slowest)
      slowest = end - start;
  }
  printf("ipc_reopen reader=%u cycles=%u open_ns=%llu close_ns=%llu begin_ns=%llu end_ns=%llu "
         "use_ns=%llu max_cycle_ns=%llu\n",
         index, IPC_REOPENS, (unsigned long long)(open_ns / IPC_REOPENS),
         (unsigned long long)(close_ns / IPC_REOPENS),
         (unsigned long long)begin, (unsigned long long)nanos(),
         (unsigned long long)(use_ns / IPC_REOPENS), (unsigned long long)slowest);
  fflush(stdout);
  return 0;
}

// Closing the final writer releases every reader at EOF.
static int barrier(int fds[2]) {
  char token;
  close(fds[1]);
  int rc = read(fds[0], &token, 1) != 0;
  close(fds[0]);
  return rc;
}

static int receive(int fd, int ready[2], int done[2], unsigned index) {
  struct message m;
  if (read(fd, &m, sizeof m) != sizeof m)
    return 1;
  close(fd);

  CHECK(initialize());
  uint32_t *mem;
  cudaEvent_t event;
  CHECK(cudaIpcOpenMemHandle((void **)&mem, m.memory,
                             cudaIpcMemLazyEnablePeerAccess));
  uint32_t *same;
  CHECK(cudaIpcOpenMemHandle((void **)&same, m.memory,
                             cudaIpcMemLazyEnablePeerAccess));
  if (same != mem)
    return 5;
  CHECK(cudaIpcCloseMemHandle(same));
  CHECK(cudaIpcOpenEventHandle(&event, m.event));
  CHECK(cudaEventSynchronize(event));
  if (getenv("CUDA_TEST_IPC_ACCOUNTING"))
    CHECK(check_usage());
  // Hold every import open until all processes have checked ownership.
  CHECK(barrier(ready));
  uint32_t word;
  CHECK(cudaMemcpy(&word, mem + IPC_WORD - index, sizeof word,
                   cudaMemcpyDefault));
  if (word != 0x24242424)
    return 2;
  word += 3 + index;
  CHECK(cudaMemcpy(mem + IPC_WORD - index, &word, sizeof word,
                   cudaMemcpyDefault));
  CHECK(cudaDeviceSynchronize());
  CHECK(cudaEventDestroy(event));
  CHECK(cudaIpcCloseMemHandle(mem));
  CHECK(reopen(m.memory, index, word));
  // Teardown revokes device mappings and can stall other readers.
  // Keep it outside the measured phase unless testing worker churn.
  if (!IPC_CHURN)
    CHECK(barrier(done));
  if (getenv("CUDA_TEST_IPC_ACCOUNTING")) {
    CHECK(check_usage());
    puts("IPC private accounting passed");
    fflush(stdout);
  }
  return 0;
}
int main(void) {
  int fds[2], ready[2], done[2];
  pid_t children[IPC_READERS];
  if (pipe(fds) || pipe(ready) || pipe(done))
    return 1;
  alarm(30);
  for (unsigned i = 0; i < IPC_READERS; i++) {
    children[i] = fork();
    if (children[i] < 0)
      return 1;
    if (!children[i]) {
      alarm(25);
      close(fds[1]);
      _exit(receive(fds[0], ready, done, i));
    }
  }
  close(fds[0]);
  close(ready[0]);
  close(ready[1]);
  close(done[0]);
  close(done[1]);
  CHECK(initialize());
  uint32_t *mem;
  cudaEvent_t event;
  CHECK(cudaMalloc((void **)&mem, IPC_BYTES));
  CHECK(cudaEventCreateWithFlags(&event, cudaEventDisableTiming |
                                             cudaEventInterprocess));
  struct message m;
  CHECK(cudaIpcGetMemHandle(&m.memory, mem));
  CHECK(cudaIpcGetEventHandle(&m.event, event));
  uint32_t result[IPC_READERS];
  uint32_t *tail = mem + IPC_WORD + 1 - IPC_READERS;
  CHECK(cudaMemsetAsync(tail, 0x24, sizeof result, 0));
  CHECK(cudaEventRecord(event, 0));
  for (unsigned i = 0; i < IPC_READERS; i++)
    if (write(fds[1], &m, sizeof m) != sizeof m)
      return 1;
  close(fds[1]);
  for (unsigned i = 0; i < IPC_READERS; i++) {
    int status = 0;
    if (waitpid(children[i], &status, 0) != children[i] || !WIFEXITED(status) ||
        WEXITSTATUS(status)) {
      fprintf(stderr, "child %u status %d\n", i, status);
      return 1;
    }
  }
  CHECK(cudaMemcpy(result, tail, sizeof result, cudaMemcpyDefault));
  for (unsigned i = 0; i < IPC_READERS; i++)
    if (result[IPC_READERS - 1 - i] != 0x24242427 + i + IPC_REOPENS)
      return 3;
  CHECK(cudaEventDestroy(event));
  CHECK(cudaFree(mem));
  puts("IPC memory and event passed");
  return 0;
}
