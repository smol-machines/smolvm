// Static entry point for a trusted Linux rootfs. Preserve the workload argv.
#define _GNU_SOURCE
#include "device-init.h"
#include <errno.h>
#include <unistd.h>

#define DRIVER_DIR "/opt/smolvm-nvidia"

static void prepend_driver(const char *name, const char *fallback) {
  const char *old = getenv(name);
  if (!old)
    old = fallback;
  char *path;
  if (asprintf(&path, DRIVER_DIR "%s%s", *old ? ":" : "", old) < 0 ||
      setenv(name, path, 1)) {
    perror(name);
    exit(1);
  }
  free(path);
}

// A directory mounted at ~/.nv is where the user keeps compiled kernels between
// machines. CUDA uses it by default, so leave the default alone.
static int keeps_own_cache(void) {
  const char *home = getenv("HOME");
  char *path;
  struct stat parent, dir;
  if (!home || !*home || asprintf(&path, "%s/.nv", home) < 0)
    return 0;
  int mounted = !stat(home, &parent) && !stat(path, &dir) &&
                S_ISDIR(dir.st_mode) && dir.st_dev != parent.st_dev &&
                !access(path, W_OK | X_OK);
  free(path);
  return mounted;
}

int main(int argc, char **argv) {
  if (argc < 2 || prepare_devices() || prepare_layout()) {
    fputs("virtual NVIDIA device unavailable; check test kernel and VMM\n", stderr);
    return 1;
  }
  // Only use the private cache provided for this workload UID. Older
  // agents and explicit CUDA settings retain the driver defaults.
  const char *cache = "/run/smolvm-cuda-cache";
  struct stat st;
  if (!lstat(cache, &st) &&
      S_ISDIR(st.st_mode) && st.st_uid == geteuid() &&
      (st.st_mode & 07777) == 0700 && !access(cache, W_OK | X_OK)) {
    if (!keeps_own_cache())
      setenv("CUDA_CACHE_PATH", cache, 0);
    // TorchInductor otherwise writes to /tmp, which resets on restart.
    // Keep Triton device-specific subdirectories and explicit overrides.
    setenv("TORCHINDUCTOR_CACHE_DIR", "/run/smolvm-cuda-cache/inductor", 0);
    // Standalone Triton kernels build the launcher under ~/.triton before
    // Inductor can configure a cache. Keep a writable home and any explicit
    // Triton paths. Leave TRITON_CACHE_DIR available for per-device caches.
    const char *home = getenv("HOME");
    if (!home || !*home || access(home, W_OK | X_OK))
      setenv("TRITON_HOME", cache, 0);
  }
  prepend_driver("LD_LIBRARY_PATH", "");
  prepend_driver("LIBRARY_PATH", "");
  // Minimal images can omit ldconfig. Let Triton find the mounted driver
  // without a linker cache, while preserving an explicit user override.
  if (setenv("TRITON_LIBCUDA_PATH", DRIVER_DIR, 0)) {
    perror("TRITON_LIBCUDA_PATH");
    return 1;
  }
  prepend_driver("PATH", "/usr/local/bin:/usr/bin:/bin");
  execvp(argv[1], argv + 1);
  int status = errno == ENOENT ? 127 : 126;
  perror(argv[1]);
  return status;
}
