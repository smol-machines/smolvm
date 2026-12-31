// Exercise the broker policy in a disposable process on the test GPU host.
#define _GNU_SOURCE
#include "broker-policy.h"
#include "queries.h"
#include <stdint.h>
#include <sys/socket.h>

#define CHECK(condition)                                                       \
  do {                                                                         \
    if (!(condition))                                                          \
      return __LINE__;                                                         \
  } while (0)

int main(int argc, char **argv) {
  CHECK(argc == 2);
  const uint64_t gib = 1ULL << 30;
  CHECK(pin_budget(gib) == gib / 8);
  CHECK(pin_budget(8 * gib - 1) == gib / 2);
  CHECK(pin_budget(8 * gib) == gib);
  CHECK(pin_budget(12 * gib) == 2 * gib);
  CHECK(pin_budget(16 * gib) == 3 * gib);
  CHECK(pin_budget(20 * gib) == 4 * gib);
  CHECK(pin_budget(24 * gib) == 24 * gib / 5);
  CHECK(pin_budget(40 * gib) == 8 * gib);
  CHECK(pin_budget(UINT64_MAX) == MAX_PIN_BYTES);
  CHECK(pin_page_limit(MAX_PIN_BYTES) == MAX_PIN_PAGES);
  CHECK(pin_page_limit(pin_budget(4 * gib)) == 65536);
  CHECK(pin_page_limit(pin_budget(8 * gib)) == 262144);
  CHECK(pin_page_limit(pin_budget(20 * gib)) == 1048576);
  CHECK(MAX_PIN_PAGES * PIN_PAGE_BYTES == 8 * gib);
  for (uint64_t ram = 0; ram <= 40 * gib; ram += 1 << 20) {
    CHECK(pin_budget(ram) <= ram / 5);
    CHECK(pin_budget(ram) <= MAX_PIN_BYTES);
    CHECK(pin_budget(ram) <= pin_budget(ram + 1));
  }
  const struct pin_span last = {4096, 4096};
  CHECK(valid_pin_span(PIN_FIRST, 8192, &last));
  CHECK(!valid_pin_span(PIN_FIRST - 1, 8192, &last));
  CHECK(!valid_pin_span(SYSTEM_SLOT, 8192, &last));
  CHECK(!valid_pin_span(PIN_FIRST, 4096, &last));
  const struct pin_span invalid[] = {
      {0, 0}, {1, 4096}, {0, 4095}, {UINT64_MAX - 4095, 4096},
      {4096, UINT64_MAX - 4095}};
  for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i)
    CHECK(!valid_pin_span(PIN_FIRST, 8192, &invalid[i]));
  int fixture = open(argv[1], O_RDWR | O_CLOEXEC);
  CHECK(fixture >= 0);
  CHECK(close(fixture) == 0);
  CHECK(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0);
  CHECK(restrict_files("/dev/nvidia0", 1) < 0);
  CHECK(restrict_files("/dev/null", 3) < 0);
  CHECK(restrict_broker("/dev/nvidia0", 0) == 0);

  CHECK(open(argv[1], O_RDONLY) < 0 && errno == EACCES);
  CHECK(open(argv[1], O_WRONLY) < 0 && errno == EACCES);
  CHECK(open("/dev/null", O_RDWR) < 0 && errno == EACCES);
  CHECK(socket(AF_INET, SOCK_STREAM, 0) < 0 && errno == EPERM);
  CHECK(socket(AF_UNIX, SOCK_STREAM, 0) < 0 && errno == EPERM);
  CHECK(mmap(NULL, 4096, PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) ==
            MAP_FAILED &&
        errno == EPERM);
  void *buffer = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  CHECK(buffer != MAP_FAILED);
  CHECK(munmap(buffer, 4096) == 0);
  int fd = open("/dev/nvidiactl", O_RDWR | O_CLOEXEC);
  CHECK(fd >= 0);
  CHECK(close(fd) == 0);
  return 0;
}
