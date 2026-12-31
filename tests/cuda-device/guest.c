#define _GNU_SOURCE
// Disposable Linux guest only. Requires the smolnv test kernel.
// Probe the virtual device directly, then load the stock driver library.
#include "card.h"
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/klog.h>
#include <sys/personality.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <unistd.h>
#ifdef CHECK_COMPUTE
#include "compute.h"
#endif

#include "device-init.h"

// Exercise both root layouts and close with an outstanding client.
static int lifecycle(void) {
  // Mapping descriptors use a primary connection. Opening them must not
  // consume a broker slot each. Exercise a deferred first use as well.
  int idle[64];
  for (unsigned i = 0; i < 64; i++) {
    idle[i] = open(i % 2 ? "/dev/nvidiactl" : "/dev/nvidia0", O_RDWR | O_CLOEXEC);
    if (idle[i] < 0)
      return 1;
  }
  struct card cards[32] = {0};
  if (ioctl(idle[63], CARDS, cards) || !cards[0].valid)
    return 1;
  for (unsigned i = 0; i < 64; i++)
    if (close(idle[i]))
      return 1;
  // A recycled connection slot must never bring back a previous client's identity.
  uint32_t previous = 0;
  for (int i = 0; i < 208; i++) {
    int fd = open("/dev/nvidiactl", O_RDWR | O_CLOEXEC);
    if (fd < 0)
      return 1;
    uint32_t request[12] = {0};
    unsigned long op =
        i % 2 ? _IOWR('F', 0x2b, uint32_t[8]) : _IOWR('F', 0x2b, uint32_t[12]);
    if (ioctl(fd, op, request) || request[2] <= previous)
      return 1;
    previous = request[2];
    uint32_t release[4] = {request[2], 0, request[2], 0};
    if (i % 3 && ioctl(fd, _IOWR('F', 0x29, uint32_t[4]), release))
      return 1;
    if (close(fd))
      return 1;
  }
  fprintf(stderr, "client lifecycle passed\n");
  return 0;
}
static int discover(void) {
  int fd = -1;
  for (int i = 0; i < 200; i++) {
    fd = open("/dev/nvidiactl", O_RDWR | O_CLOEXEC);
    if (fd >= 0)
      break;
    usleep(10000);
  }
  if (fd < 0) {
    perror("open ctl");
    return 1;
  }
  struct version v = {.cmd = '2'};
  struct card cards[32] = {0};
  if (ioctl(fd, DRIVER_VERSION, &v) || ioctl(fd, CARDS, cards) ||
      v.reply != 1 || !v.str[0] || !cards[0].valid || cards[0].device == 0 ||
      cards[0].vendor != 0x10de || cards[0].reg || cards[0].fb ||
      ioctl(fd, _IOWR('F', 0, int), &v) != -1 || errno != ENOTTY)
    return 1;
  fprintf(stderr, "guest identity %s %04x:%04x, unknown ioctl rejected\n",
          v.str, cards[0].vendor, cards[0].device);
  close(fd);
  if (lifecycle())
    return 1;
  return 0;
}
#ifndef CHECK_CONTEXT
// PyTorch can see zero devices through NVML even after cuInit succeeds.
// Exercise its legacy initialization and v2 enumeration with the stock library.
static int check_nvml(void *cuda, int device) {
  void *lib = dlopen("libnvidia-ml.so.1", RTLD_NOW);
  if (!lib) {
    fprintf(stderr, "%s\n", dlerror());
    return 1;
  }
  int (*init)(void) = dlsym(lib, "nvmlInit");
  int (*count)(unsigned *) = dlsym(lib, "nvmlDeviceGetCount_v2");
  int (*get)(unsigned, void **) = dlsym(lib, "nvmlDeviceGetHandleByIndex_v2");
  int (*uuid)(void *, char *, unsigned) = dlsym(lib, "nvmlDeviceGetUUID");
  int (*shutdown)(void) = dlsym(lib, "nvmlShutdown");
  int (*driver_uuid)(void *, int) = dlsym(cuda, "cuDeviceGetUuid");
  if (!init || !count || !get || !uuid || !shutdown || !driver_uuid || init())
    return 1;
  unsigned n = 0;
  void *handle = NULL;
  char text[96] = {0};
  unsigned char raw[16];
  int failed = count(&n) || n != 1 || get(0, &handle) || !handle ||
               uuid(handle, text, sizeof text) || driver_uuid(raw, device);
  if (shutdown() || failed)
    return 1;
  char expected[41] = "GPU-";
  for (unsigned i = 0, pos = 4; i < 16; i++) {
    if (i == 4 || i == 6 || i == 8 || i == 10)
      expected[pos++] = '-';
    snprintf(expected + pos, 3, "%02x", raw[i]);
    pos += 2;
  }
  if (memcmp(expected, text, sizeof expected))
    return 1;
  fprintf(stderr, "NVML count and UUID matched CUDA\n");
  return 0;
}
#endif
static int properties(const char *path) {
  void *lib = dlopen(path, RTLD_NOW);
  if (!lib) {
    fprintf(stderr, "%s\n", dlerror());
    return 1;
  }
  int (*init)(unsigned) = dlsym(lib, "cuInit");
  int (*count)(int *) = dlsym(lib, "cuDeviceGetCount");
  if (!init || !count)
    return 1;
  int rc = init(0), n = -1;
  fprintf(stderr, "cuInit=%d\n", rc);
  if (!rc) {
    rc = count(&n);
    fprintf(stderr, "cuDeviceGetCount=%d n=%d\n", rc, n);
  }
  int (*get)(int *, int) = dlsym(lib, "cuDeviceGet");
  int (*name)(char *, int, int) = dlsym(lib, "cuDeviceGetName");
  int (*attr)(int *, int, int) = dlsym(lib, "cuDeviceGetAttribute");
  int (*mem)(size_t *, int) = dlsym(lib, "cuDeviceTotalMem_v2");
  int dev, sm, major, minor, ecc;
  size_t bytes;
  char model[256] = {0};
  if (rc || n != 1 || !get || !name || !attr || !mem || get(&dev, 0) ||
      name(model, sizeof model, dev) || attr(&sm, 16, dev) || attr(&ecc, 32, dev) ||
      attr(&major, 75, dev) || attr(&minor, 76, dev) || mem(&bytes, dev) ||
      !bytes || sm <= 0)
    return 1;
  printf("GPU %s SMs=%d compute=%d.%d ecc=%d memory=%zu\n", model, sm, major, minor,
         ecc, bytes);
  fflush(stdout);
#ifdef CHECK_CONTEXT
  void *context = NULL;
  int (*retain)(void **, int) = dlsym(lib, "cuDevicePrimaryCtxRetain");
  int (*release)(int) = dlsym(lib, "cuDevicePrimaryCtxRelease_v2");
  int (*set)(void *) = dlsym(lib, "cuCtxSetCurrent");
  int (*sync)(void) = dlsym(lib, "cuCtxSynchronize");
  if (!retain || !release || !set || !sync)
    return 1;
  rc = retain(&context, dev);
  fprintf(stderr, "cuDevicePrimaryCtxRetain=%d\n", rc);
  if (rc || !context)
    return 1;
  rc = set(context);
  fprintf(stderr, "cuCtxSetCurrent=%d\n", rc);
  if (!rc)
    rc = sync();
#ifdef CHECK_COMPUTE
  int workload = rc ? rc : compute(lib);
#endif
  int clear = set(NULL);
  int drop = release(dev);
  printf("context sync=%d clear=%d release=%d\n", rc, clear, drop);
#ifdef CHECK_COMPUTE
  if (workload)
    return 1;
#endif
  return rc || clear || drop;
#else
  return check_nvml(lib, dev);
#endif
}
int main(int argc, char **argv) {
  if (argc == 1)
    return properties("libcuda.so.1");
  if (strcmp(argv[1], "--guest"))
    return argc == 2 ? properties(argv[1]) : 1;
  if (prepare_devices())
    return 1;
  // Keep diagnostics available on a deliberately unmapped device access.
  pid_t probe = fork();
  if (probe < 0)
    return 1;
  if (!probe && argc > 2) {
    if (prepare_layout())
      return 1;
    execv(argv[2], argv + 2);
    perror("workload");
    return 1;
  }
  if (!probe)
    return discover() || properties("libcuda.so.1");
  int status;
  if (waitpid(probe, &status, 0) != probe)
    return 1;
  int ret = WIFEXITED(status) ? WEXITSTATUS(status) : 1;
  if (WIFSIGNALED(status)) {
    fprintf(stderr, "device probe stopped on signal %d\n", WTERMSIG(status));
    ret = 128 + WTERMSIG(status);
  }
  char log[65536];
  int len = klogctl(3, log, sizeof log - 1);
  if (len > 0) {
    log[len] = 0;
    char *line = strtok(log, "\n");
    while (line) {
      if (strstr(line, "vnv:"))
        fprintf(stderr, "%s\n", line);
      line = strtok(NULL, "\n");
    }
  }
  return ret;
}
