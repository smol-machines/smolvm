// Each replacement inherits only a control socket. No CUDA state crosses fork.
#include <cuda_runtime_api.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define ROUNDS 24
#define WORDS (16 * 1024 * 1024)
#define CHECK(expr)                                                            \
  do {                                                                         \
    int rc = (expr);                                                           \
    if (rc) {                                                                  \
      fprintf(stderr, "%s failed (%d)\n", #expr, rc);                          \
      return 1;                                                                \
    }                                                                          \
  } while (0)

static uint64_t nanos(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC, &t))
    abort();
  return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static int worker(int fd) {
  cudaIpcMemHandle_t handle;
  if (read(fd, &handle, sizeof handle) != sizeof handle)
    return 1;
  unsigned *ptr, word;
  CHECK(cudaSetDevice(0));
  CHECK(cudaIpcOpenMemHandle((void **)&ptr, handle,
                             cudaIpcMemLazyEnablePeerAccess));
  CHECK(cudaMemcpy(&word, ptr + WORDS - 1, sizeof word, cudaMemcpyDefault));
  ++word;
  CHECK(cudaMemcpy(ptr + WORDS - 1, &word, sizeof word, cudaMemcpyDefault));
  CHECK(cudaDeviceSynchronize());
  if (write(fd, &word, sizeof word) != sizeof word)
    return 1;
  // Keep the import live until the parent terminates us.
  char ch;
  if (read(fd, &ch, 1) != 1)
    return 1;
  CHECK(cudaIpcCloseMemHandle(ptr));
  return 0;
}

int main(void) {
  int sockets[ROUNDS];
  pid_t pids[ROUNDS];
  alarm(90);
  for (unsigned i = 0; i < ROUNDS; ++i) {
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair))
      return 1;
    pids[i] = fork();
    if (pids[i] < 0)
      return 1;
    if (!pids[i]) {
      alarm(90);
      close(pair[0]);
      for (unsigned j = 0; j < i; ++j)
        close(sockets[j]);
      _exit(worker(pair[1]));
    }
    close(pair[1]);
    sockets[i] = pair[0];
  }
  unsigned *data;
  CHECK(cudaSetDevice(0));
  CHECK(cudaMalloc((void **)&data, WORDS * sizeof *data));
  CHECK(cudaMemset(data, 0, WORDS * sizeof *data));
  CHECK(cudaDeviceSynchronize());
  cudaIpcMemHandle_t handle;
  CHECK(cudaIpcGetMemHandle(&handle, data));
  for (unsigned i = 0; i < ROUNDS; ++i) {
    unsigned word = 0;
    int fd = sockets[i], status;
    uint64_t start = nanos();
    if (write(fd, &handle, sizeof handle) != sizeof handle ||
        read(fd, &word, sizeof word) != sizeof word || word != i + 1) {
      fprintf(stderr, "replacement %u failed, word=%u\n", i, word);
      return 1;
    }
    uint64_t ready = nanos();
    int killed = i % 2 == 0;
    if (killed ? kill(pids[i], SIGKILL) != 0 : write(fd, "C", 1) != 1)
      return 1;
    close(fd);
    unsigned checks = 0;
    uint64_t worst = 0;
    pid_t result;
    do {
      unsigned words[2];
      uint64_t begin = nanos();
      CHECK(
          cudaMemcpy(words, data + WORDS - 2, sizeof words, cudaMemcpyDefault));
      if (words[0] || words[1] != word)
        return 1;
      uint64_t elapsed = nanos() - begin;
      if (elapsed > worst)
        worst = elapsed;
      ++checks;
      result = waitpid(pids[i], &status, WNOHANG);
    } while (result == 0);
    if (result != pids[i] ||
        (killed ? !WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL
                : !WIFEXITED(status) || WEXITSTATUS(status)))
      return 1;
    printf("round=%u killed=%d ready_ms=%.2f exit_ms=%.2f checks=%u "
           "max_read_us=%.1f\n",
           i, killed, (ready - start) / 1e6, (nanos() - ready) / 1e6, checks,
           worst / 1e3);
    fflush(stdout);
  }
  CHECK(cudaFree(data));
  puts("IPC replacement passed");
  return 0;
}
