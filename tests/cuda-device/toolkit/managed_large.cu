#include <chrono>
#include <cstdio>
#include <cuda_runtime.h>
using Clock = std::chrono::steady_clock;
__global__ void update(unsigned *p) {
  unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
  p[i] += 17;
}
#define CHECK(x)                                                               \
  do {                                                                         \
    int rc = x;                                                                \
    if (rc) {                                                                  \
      printf("%s returned %d\n", #x, rc);                                      \
      return 1;                                                                \
    }                                                                          \
  } while (0)
int main() {
  CHECK(cudaSetDevice(0));
#ifdef PRIVATE_RAM
  // Large private allocations can use a 256 MiB DAX file. Reuse the
  // bounded backing store across more than one window's worth of data.
  const int sizes[] = {4, 16, 64, 128, 256, 128, 256};
#else
  const int sizes[] = {4, 16, 64, 128, 256, 512};
#endif
  for (int n : sizes) {
    size_t bytes = size_t(n) << 20;
    unsigned *p;
    auto begin = Clock::now();
    CHECK(cudaMallocManaged(&p, bytes));
    auto init = Clock::now();
    for (size_t i = 0; i < bytes / sizeof(unsigned); i++)
      p[i] = i;
    update<<<bytes / sizeof(unsigned) / 256, 256>>>(p);
    CHECK(cudaDeviceSynchronize());
    auto start = Clock::now();
    for (int i = 0; i < 8; i++)
      update<<<bytes / sizeof(unsigned) / 256, 256>>>(p);
    CHECK(cudaDeviceSynchronize());
    auto end = Clock::now();
    for (size_t i = 0; i < bytes / sizeof(unsigned); i++)
      if (p[i] != i + 9 * 17)
        return 2;
    printf("mib=%d alloc_ms=%.2f 8passes_ms=%.3f\n", n,
           std::chrono::duration<double, std::milli>(init - begin).count(),
           std::chrono::duration<double, std::milli>(end - start).count());
    // Keep the working set on the GPU for the same eight passes. Report
    // both kernel time and elapsed time including both explicit copies.
    unsigned *device;
    CHECK(cudaMalloc(&device, bytes));
    auto stage = Clock::now();
    CHECK(cudaMemcpy(device, p, bytes, cudaMemcpyDeviceToDevice));
    CHECK(cudaDeviceSynchronize());
    auto gpu = Clock::now();
    for (int j = 0; j < 8; j++)
      update<<<bytes / sizeof(unsigned) / 256, 256>>>(device);
    CHECK(cudaDeviceSynchronize());
    auto done = Clock::now();
    CHECK(cudaMemcpy(p, device, bytes, cudaMemcpyDeviceToDevice));
    CHECK(cudaDeviceSynchronize());
    auto copied = Clock::now();
    for (size_t j = 0; j < bytes / sizeof(unsigned); j++)
      if (p[j] != j + (9 + 8) * 17)
        return 3;
    printf("mib=%d gpu_ms=%.3f roundtrip_ms=%.3f\n", n,
           std::chrono::duration<double, std::milli>(done - gpu).count(),
           std::chrono::duration<double, std::milli>(copied - stage).count());
    CHECK(cudaFree(device));
    CHECK(cudaFree(p));
  }
}
