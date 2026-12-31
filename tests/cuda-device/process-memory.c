// Check the NVML query used by PyTorch to describe an allocation failure.
#include <cuda.h>
#include <fcntl.h>
#include <limits.h>
#include <nvml.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/personality.h>
#include <sys/stat.h>
#include <unistd.h>

// On a dedicated guest the physical GPU should have room for the whole
// assigned budget. Both NVML versions and CUDA should then agree exactly.
static int capacity(nvmlDevice_t dev, size_t total, size_t *available) {
  nvmlMemory_t v1;
  nvmlMemory_v2_t v2 = {.version = nvmlMemory_v2};
  size_t heap;
  if (cuMemGetInfo(available, &heap) || heap != total || *available > heap ||
      nvmlDeviceGetMemoryInfo(dev, &v1) || nvmlDeviceGetMemoryInfo_v2(dev, &v2) ||
      v1.total != total || v2.total != total || v1.free != *available ||
      v2.free != *available || v1.used != total - *available ||
      v2.used + v2.reserved != v1.used)
    return 1;
  return 0;
}

static unsigned long long usage(nvmlDevice_t dev) {
  nvmlProcessInfo_t rows[64];
  unsigned count = 64;
  nvmlReturn_t rc = nvmlDeviceGetComputeRunningProcesses_v3(dev, &count, rows);
  if (rc != NVML_SUCCESS) {
    fprintf(stderr, "NVML process query failed: %s\n", nvmlErrorString(rc));
    return ULLONG_MAX;
  }
  for (unsigned i = 0; i < count; ++i)
    if (rows[i].pid == (unsigned)getpid())
      return rows[i].usedGpuMemory;
  fprintf(stderr, "Missing current process in %u results\n", count);
  return ULLONG_MAX;
}

int main(int argc, char **argv) {
  const char *expected = getenv("EXPECTED_UID");
  if (expected && (uid_t)strtoul(expected, NULL, 10) != geteuid()) {
    fprintf(stderr, "expected uid %s, got %u\n", expected, (unsigned)geteuid());
    return 1;
  }
  if (argc == 3 && !strcmp(argv[1], "--check-device-env")) {
    const char *cache = getenv("CUDA_CACHE_PATH");
    struct stat st;
    if (!cache || strcmp(cache, "/run/smolvm-cuda-cache") ||
        lstat(cache, &st) || !S_ISDIR(st.st_mode) ||
        st.st_uid != geteuid() || (st.st_mode & 07777) != 0700)
      return 1;
    // The first boot must have a fresh directory. Only the same machine
    // and workload UID should see this marker after the VMM restarts.
    if (chdir(cache))
      return 1;
    uid_t owner = geteuid();
    if (!strcmp(argv[2], "fresh")) {
      int fd = open("restart-check", O_WRONLY | O_CREAT | O_EXCL, 0600);
      if (fd < 0 || write(fd, &owner, sizeof owner) != sizeof owner || close(fd))
        return 1;
    } else if (!strcmp(argv[2], "restarted")) {
      int fd = open("restart-check", O_RDONLY | O_NOFOLLOW);
      uid_t saved;
      if (fd < 0 || read(fd, &saved, sizeof saved) != sizeof saved ||
          saved != owner || close(fd) || unlink("restart-check"))
        return 1;
    } else {
      return 1;
    }
    int flags = personality(0xffffffffUL);
    const char *triton = getenv("TRITON_LIBCUDA_PATH");
    const char *home = getenv("TRITON_HOME");
    if (!home || strcmp(home, owner ? cache : "/tmp"))
      return 1;
    const char *inductor = getenv("TORCHINDUCTOR_CACHE_DIR");
    if (!inductor || strcmp(inductor, "/run/smolvm-cuda-cache/inductor"))
      return 1;
    const char *library = getenv("LIBRARY_PATH");
    if (!triton || strcmp(triton, "/opt/smolvm-nvidia") ||
        !library || strcmp(library, "/opt/smolvm-nvidia:/app/lib") ||
        access("/opt/smolvm-nvidia/libcuda.so", R_OK) ||
        access("/opt/smolvm-nvidia/libnvidia-ml.so", R_OK)) {
      fprintf(stderr, "JIT driver search paths unavailable\n");
      return 1;
    }
    return flags < 0 || !(flags & ADDR_COMPAT_LAYOUT);
  }
  int hold = argc == 2 && !strcmp(argv[1], "--hold");
  int with_worker = argc == 2 && !strcmp(argv[1], "--with-worker");
  int limited = with_worker || (argc == 2 && !strcmp(argv[1], "--two-gib"));
  if (argc != 1 && !limited && !hold)
    return 1;
  CUcontext ctx;
  CUdeviceptr a, b;
  nvmlDevice_t dev;
  const size_t size = 256ULL << 20;
  if (cuInit(0) || cuDevicePrimaryCtxRetain(&ctx, 0) || cuCtxSetCurrent(ctx) ||
      nvmlInit_v2() || nvmlDeviceGetHandleByIndex_v2(0, &dev) ||
      cuMemAlloc(&a, size))
    return 1;
  if (hold) {
    sleep(90);
    return 1;
  }
  size_t total;
  if (cuDeviceTotalMem(&total, 0) ||
      cuMemAlloc(&b, total + size) != CUDA_ERROR_OUT_OF_MEMORY)
    return 1;
  // A detached --hold process already owns a separate allocation. Require
  // two distinct guest PIDs, then check only our own usage delta below.
  if (with_worker) {
    nvmlProcessInfo_t rows[2];
    unsigned count = 2;
    if (nvmlDeviceGetComputeRunningProcesses_v3(dev, &count, rows) ||
        count != 2 || !rows[0].pid || !rows[1].pid || rows[0].pid == rows[1].pid ||
        rows[0].usedGpuMemory < size || rows[1].usedGpuMemory < size ||
        rows[0].usedGpuMemory > total || rows[1].usedGpuMemory > total)
      return 1;
  }
  unsigned long long base = usage(dev);
  size_t before = 0, during, after;
  if (limited && (total != (2ULL << 30) || capacity(dev, total, &before)))
    return 1;
  if (base == ULLONG_MAX || base < size || cuMemAlloc(&b, size))
    return 1;
  if (limited && (capacity(dev, total, &during) || during + size != before))
    return 1;
  if (with_worker) {
    unsigned word = 0;
    if (cuMemsetD32(b, 0xfeed1234, 1) ||
        cuMemcpyDtoH(&word, b, sizeof word) || word != 0xfeed1234)
      return 1;
  }
  unsigned long long peak = usage(dev);
  if (peak == ULLONG_MAX || peak < base + size || cuMemFree(b))
    return 1;
  unsigned long long final = usage(dev);
  if (limited && (capacity(dev, total, &after) || after != before))
    return 1;
  if (final == ULLONG_MAX || final < size || final > peak - size ||
      cuMemFree(a) || cuDevicePrimaryCtxRelease(0) || nvmlShutdown())
    return 1;
  puts("process memory passed");
  return 0;
}
