#pragma once
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/personality.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

static void node(const char *path, int major, int minor) {
  // crun installs these for the resolved workload. The standalone kernel
  // test and older root-only guests have no OCI device setup.
  struct stat st;
  dev_t dev = makedev(major, minor);
  if (!lstat(path, &st)) {
    if (S_ISCHR(st.st_mode) && st.st_rdev == dev &&
        (geteuid() == 0 || st.st_uid == geteuid()))
      return;
    errno = EACCES;
  } else if (errno == ENOENT) {
    if (geteuid() != 0) {
      fprintf(stderr, "%s missing for workload UID %u. Rebuild the guest "
                      "image with the matching smolvm-agent.\n",
              path, (unsigned)geteuid());
      exit(1);
    }
    if (!mknod(path, S_IFCHR | 0600, dev))
      return;
  }
  perror(path);
  exit(1);
}
static int prepare_devices(void) {
  int uvm = 0;
  FILE *devices = fopen("/proc/devices", "r");
  char line[128];
  if (!devices)
    return 1;
  while (fgets(line, sizeof line, devices)) {
    int major;
    if (strstr(line, " smol-uvm-test") && sscanf(line, "%d", &major) == 1)
      uvm = major;
  }
  fclose(devices);
  if (!uvm)
    return 1;
  node("/dev/nvidiactl", 195, 255);
  node("/dev/nvidia0", 195, 0);
  node("/dev/nvidia-uvm", uvm, 0);
  return 0;
}

static int prepare_layout(void) {
  // CUDA reserves anonymous VA before mapping UVM at that exact address.
  // Use randomized bottom-up mmap for the guest workload so it stays clear
  // of the VMM's top-down RAM mappings. Preserve all other personality bits.
  int flags = personality(0xffffffffUL);
  if (flags < 0 || personality(flags | ADDR_COMPAT_LAYOUT) < 0) {
    perror("guest address layout");
    return 1;
  }
  return 0;
}
