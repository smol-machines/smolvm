// Run in a disposable guest. Free RAM includes unrelated kernel activity,
// so report the delta and only gate on successful open, close and reuse.
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/sysinfo.h>
#include <unistd.h>

static long free_kib(void) {
  struct sysinfo info;
  if (sysinfo(&info)) {
    perror("sysinfo");
    exit(1);
  }
  return info.freeram * info.mem_unit / 1024L;
}

int main(void) {
  enum { COUNT = 320 };
  int fd[COUNT];
  for (int round = 0; round < 2; ++round) {
    long before = free_kib();
    for (int i = 0; i < COUNT; ++i) {
      fd[i] = open("/dev/nvidiactl", O_RDWR | O_CLOEXEC);
      if (fd[i] < 0) {
        perror("open");
        return 1;
      }
    }
    usleep(200000);
    printf("round=%d consumed_kib=%ld\n", round, before - free_kib());
    for (int i = 0; i < COUNT; ++i)
      if (close(fd[i])) {
        perror("close");
        return 1;
      }
    usleep(200000);
  }
  return 0;
}
