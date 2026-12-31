// Exercise zero-copy input and output before and after a context handoff.
#include <cstdio>
#include <cstdlib>
#include <cuda.h>
#include <cuda_runtime.h>

#define CHECK(call)                                                            \
  do {                                                                         \
    int code = (call);                                                         \
    if (code) {                                                                \
      fprintf(stderr, "%s returned %d\n", #call, code);                        \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

constexpr unsigned count = 1 << 18;
constexpr size_t bytes = count * sizeof(unsigned);
constexpr unsigned guard = 0xdeadbeef;

__global__ void transform(unsigned *data, unsigned seed) {
  unsigned i = threadIdx.x + blockIdx.x * blockDim.x;
  data[i] = (data[i] ^ seed) + i;
}

static void run(unsigned *host, unsigned seed) {
  unsigned *device = nullptr;
  CHECK(cudaHostGetDevicePointer(&device, host, 0));
  for (unsigned i = 0; i < count; ++i)
    host[i] = i * 7;
  transform<<<count / 256, 256>>>(device, seed);
  CHECK(cudaGetLastError());
  CHECK(cudaDeviceSynchronize());
  for (unsigned i = 0; i < count; ++i) {
    if (host[i] != ((i * 7) ^ seed) + i) {
      fprintf(stderr, "mapped word %u mismatch for seed %u\n", i, seed);
      exit(2);
    }
  }
}

// Gaps keep the CPU tensors disjoint. Exercise the old 1,024-slot boundary
// on both backends and force exhaustion and reuse only on the guest.
static void shards(bool check_limit) {
  constexpr unsigned stride = 8192, page = 4096;
  unsigned limit = check_limit ? 4097 : 1152;
  void *storage;
  if (posix_memalign(&storage, page, limit * stride))
    exit(1);
  auto word = [storage](unsigned i) {
    return reinterpret_cast<unsigned *>(static_cast<char *>(storage) +
                                        i * stride);
  };
  unsigned n = 0;
  for (; n < limit; ++n) {
    *word(n) = n;
    CUresult result =
        cuMemHostRegister(word(n), page, CU_MEMHOSTREGISTER_DEVICEMAP);
    if (check_limit && result == CUDA_ERROR_OUT_OF_MEMORY)
      break;
    CHECK(result);
  }
  if (n < 1152 || (check_limit && n == limit))
    exit(4);
  if (check_limit) {
    // The failed allocation must leave the other tensors usable.
    CHECK(cuMemHostUnregister(word(n - 1)));
    CHECK(cuMemHostRegister(word(n - 1), page, CU_MEMHOSTREGISTER_DEVICEMAP));
    printf("mapped capacity %u recovered\n", n);
  }
  for (unsigned i = 0; i < n; ++i) {
    CUdeviceptr alias;
    CHECK(cuMemHostGetDevicePointer(&alias, word(i), 0));
    CHECK(cuMemsetD32(alias, i + 101, 1));
  }
  CHECK(cuCtxSynchronize());
  while (n) {
    --n;
    if (*word(n) != n + 101)
      exit(5);
    CHECK(cuMemHostUnregister(word(n)));
  }
  free(storage);
}

// Alternating a copy and a kernel must preserve both dependencies. The
// kernel reads the copied value before the next copy overwrites it.
__global__ void sample(const unsigned *input, unsigned *output, unsigned i) {
  output[i] = input[i];
}

__global__ void increment(unsigned *result) { ++*result; }

static void alternating() {
  constexpr unsigned rounds = 512, slices = 16;
  constexpr size_t words = 65536;
  unsigned *host, *device, *result;
  unsigned actual[rounds];
  CHECK(cudaMallocHost(&host, slices * words * sizeof(unsigned)));
  CHECK(cudaMalloc(&device, words * sizeof(unsigned)));
  CHECK(cudaMalloc(&result, sizeof actual));
  for (unsigned j = 0; j < slices * words; ++j)
    host[j] = j + 7;
  for (unsigned i = 0; i < rounds; ++i) {
    CHECK(cudaMemcpyAsync(device, host + i % slices * words,
                          words * sizeof(unsigned), cudaMemcpyHostToDevice));
    sample<<<1, 1>>>(device, result, i);
  }
  // Continue on one channel after switching between two.
  for (unsigned i = 0; i < rounds; ++i)
    increment<<<1, 1>>>(result);
  CHECK(cudaGetLastError());
  CHECK(cudaMemcpy(actual, result, sizeof actual, cudaMemcpyDeviceToHost));
  for (unsigned i = 0; i < rounds; ++i) {
    unsigned expected = i % slices * words + i + 7;
    if (actual[i] != expected + (i == 0 ? rounds : 0))
      exit(6);
  }
  CHECK(cudaFree(result));
  CHECK(cudaFree(device));
  CHECK(cudaFreeHost(host));
}

int main() {
  CHECK(cudaSetDevice(0));
  CUcontext primary;
  CHECK(cuCtxGetCurrent(&primary));
  if (!primary)
    return 1;
  for (unsigned mode = 0; mode < 4; ++mode) {
    unsigned *host, *base = nullptr;
    if (mode == 3) {
      // Span partial pages on both ends. Adjacent words must survive.
      if (posix_memalign((void **)&base, 4096, bytes + 4096))
        return 1;
      host = base + 1;
      base[0] = host[count] = guard;
      CHECK(cudaHostRegister(
          host, bytes, cudaHostRegisterMapped | cudaHostRegisterPortable));
    } else {
      unsigned flags = cudaHostAllocMapped;
      if (mode)
        flags |= cudaHostAllocPortable;
      if (mode == 2)
        flags |= cudaHostAllocWriteCombined;
      CHECK(cudaHostAlloc(&host, bytes, flags));
    }

    run(host, 123 + mode);
    if (mode) {
      CUcontext second;
      CHECK(cuCtxCreate(&second, nullptr, CU_CTX_SCHED_AUTO | CU_CTX_MAP_HOST,
                        0));
      run(host, 456 + mode);
      CHECK(cuCtxDestroy(second));
      CHECK(cuCtxSetCurrent(primary));
      run(host, 789 + mode);
    }

    if (base) {
      CHECK(cudaHostUnregister(host));
      if (base[0] != guard || host[count] != guard)
        return 3;
      free(base);
    } else {
      CHECK(cudaFreeHost(host));
    }
  }
  alternating();
  shards(false);
  if (getenv("CUDA_TEST_PIN_LIMIT"))
    shards(true);
  puts("mapped host memory passed");
}
