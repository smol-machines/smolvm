// Keep one mapping alive while repeatedly freeing and remapping another.
// A KVM slot may be reused only after the previous mapping has been revoked.
#include <cuda_runtime_api.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>
#define CHECK(expr)                                                            \
  do {                                                                         \
    cudaError_t rc = (expr);                                                   \
    if (rc) {                                                                  \
      fprintf(stderr, "round %u %s: %s\n", i, #expr, cudaGetErrorString(rc));  \
      return 1;                                                                \
    }                                                                          \
  } while (0)
// Exercise both release opcodes with their low eight slot bits identical.
static int wide_pool(void) {
  enum { count = 512, pins = 24, bytes = 2 << 20 };
  uint32_t *managed[count], *host[pins];
  unsigned i;
  for (i = 0; i < pins; i++)
    CHECK(cudaMallocHost((void **)&host[i], bytes));
  for (i = 0; i < count; i++) {
    CHECK(cudaMallocManaged((void **)&managed[i], bytes, cudaMemAttachGlobal));
    host[i % pins][0] = 0x12340000 + i;
    CHECK(cudaMemcpy(managed[i], host[i % pins], sizeof(uint32_t),
                     cudaMemcpyHostToDevice));
  }
  // Replace one mapping while keeping every other allocation live.
  CHECK(cudaFree(managed[count - 1]));
  CHECK(cudaMallocManaged((void **)&managed[count - 1], bytes, cudaMemAttachGlobal));
  CHECK(cudaMemset(managed[count - 1], 0x55, sizeof(uint32_t)));
  CHECK(cudaDeviceSynchronize());
  for (i = 0; i < count; i++) {
    CHECK(cudaMemcpy(host[i % pins], managed[i], sizeof(uint32_t),
                     cudaMemcpyDeviceToHost));
    if (host[i % pins][0] != (i == count - 1 ? 0x55555555U : 0x12340000U + i))
      return 1;
    CHECK(cudaFree(managed[i]));
  }
  for (i = 0; i < pins; i++)
    CHECK(cudaFreeHost(host[i]));
  return 0;
}

static int exercise(unsigned rounds) {
  unsigned i = 0;
  uint32_t *held;
  CHECK(cudaMallocManaged((void **)&held, 4194304, cudaMemAttachGlobal));
  // Report only the address band. The reference need not use the VM layout.
  int lower_half = (uintptr_t)held < (1ULL << 46);
  *held = 0xdeadbeef;
  // Keep the small full-buffer tests. Then map more than twice the
  // physical aperture without requiring a large live working set.
  for (i = 0; i < 96 + rounds; i++) {
    size_t bytes = ((i < 96 ? 4 : 432) + 2 * (i % 4)) << 20;
    unsigned char value = (unsigned char)i;
    unsigned char *p, result;
    CHECK(cudaMallocManaged((void **)&p, bytes, cudaMemAttachGlobal));
    lower_half &= (uintptr_t)p < (1ULL << 46);
    p[0] = value;
    CHECK(cudaMemcpy(&result, p, 1, cudaMemcpyDeviceToHost));
    if (result != value)
      return 2;
    ++value;
    if (i < 96) {
      CHECK(cudaMemset(p, value, bytes));
    } else {
      CHECK(cudaMemset(p, value, 1));
      CHECK(cudaMemset(p + bytes - 1, value, 1));
    }
    CHECK(cudaDeviceSynchronize());
    if (p[0] != value || p[bytes - 1] != value || *held != 0xdeadbeef)
      return 3;
    CHECK(cudaFree(p));
  }
  CHECK(cudaFree(held));
  printf("managed lower half=%d\n", lower_half);
  return 0;
}

int main(void) {
  // Initialize the parent only after the first registration has gone away.
  pid_t child = fork();
  if (child < 0)
    return 1;
  if (!child)
    return exercise(320);
  int status;
  if (waitpid(child, &status, 0) != child || status || exercise(8) || wide_pool())
    return 1;
  puts("managed reuse passed");
}
