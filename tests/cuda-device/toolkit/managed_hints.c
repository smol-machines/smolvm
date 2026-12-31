// Driver and Runtime must see the same per-page policies, including
// subranges spanning a mix of advised and unadvised pages.
#include <cuda.h>
#include <cuda_runtime_api.h>
#include <stdio.h>
#define CHECK(x)                                                               \
  do {                                                                         \
    int rc = (x);                                                              \
    if (rc) {                                                                  \
      fprintf(stderr, "%s returned %d\n", #x, rc);                             \
      return 1;                                                                \
    }                                                                          \
  } while (0)
#if CUDART_VERSION >= 13000
#define GPU                                                                    \
  ((struct cudaMemLocation){.type = cudaMemLocationTypeDevice, .id = 0})
#define HOST                                                                   \
  ((struct cudaMemLocation){.type = cudaMemLocationTypeHost, .id = 0})
#define DRIVER_GPU                                                             \
  ((CUmemLocation){.type = CU_MEM_LOCATION_TYPE_DEVICE, .id = 0})
#define PREFETCH(p, n, loc, s) cudaMemPrefetchAsync(p, n, loc, 0, s)
#else
#define GPU 0
#define HOST cudaCpuDeviceId
#define DRIVER_GPU 0
#define PREFETCH(p, n, loc, s) cudaMemPrefetchAsync(p, n, loc, s)
#endif

static int verify(char *p, size_t n, int read, int preferred, int gpu, int host,
                  int prefetched) {
  int mostly = 99, location = 99, access[3] = {99, 99, 99}, last = 99;
  void *out[] = {&mostly, &location, access, &last};
  size_t sizes[] = {4, 4, 8, 4};
  CUmem_range_attribute attrs[] = {
      CU_MEM_RANGE_ATTRIBUTE_READ_MOSTLY,
      CU_MEM_RANGE_ATTRIBUTE_PREFERRED_LOCATION,
      CU_MEM_RANGE_ATTRIBUTE_ACCESSED_BY,
      CU_MEM_RANGE_ATTRIBUTE_LAST_PREFETCH_LOCATION};
  CHECK(cuMemRangeGetAttributes(out, sizes, attrs, 4, (CUdeviceptr)p, n));
  if (mostly != read || location != preferred || last != prefetched ||
      access[2] != 99)
    return 2;
  int a = gpu ? 0 : (host ? -1 : -2), b = (gpu && host) ? -1 : -2;
  if (!((access[0] == a && access[1] == b) ||
        (access[0] == b && access[1] == a)))
    return 3;
  int single = 99;
  CHECK(cudaMemRangeGetAttribute(&single, sizeof single,
                                 cudaMemRangeAttributePreferredLocation, p, n));
  if (single != preferred)
    return 4;
  return 0;
}
#if CUDART_VERSION >= 13000
static int batch(cudaStream_t stream) {
  char *p;
  CHECK(cudaMallocManaged((void **)&p, 12288, cudaMemAttachGlobal));
  void *ptrs[] = {p, p + 4096, p + 8192};
  size_t sizes[] = {4096, 4096, 4096}, starts[] = {0, 2};
  struct cudaMemLocation locations[] = {GPU, HOST};
  p[0] = 17;
  CHECK(cudaMemPrefetchBatchAsync(ptrs, sizes, 3, locations, starts, 2, 0,
                                  stream));
  CHECK(cudaMemsetAsync(p + 4096, 23, 4096, stream));
  CHECK(cudaStreamSynchronize(stream));
  CHECK(verify(p, 8192, 0, -2, 0, 0, 0));
  CHECK(verify(p + 8192, 4096, 0, -2, 0, 0, -1));
  CHECK(verify(p, 12288, 0, -2, 0, 0, -2));

  CUdeviceptr device[] = {(CUdeviceptr)p, (CUdeviceptr)p + 4096,
                          (CUdeviceptr)p + 8192};
  CUmemLocation host = {.type = CU_MEM_LOCATION_TYPE_HOST};
  CHECK(cuMemPrefetchBatchAsync(device, sizes, 3, &host, starts, 1, 0, stream));
  CHECK(cudaStreamSynchronize(stream));
  CHECK(verify(p, 12288, 0, -2, 0, 0, -1));
  if (p[0] != 17 || p[4096] != 23 || p[8191] != 23)
    return 7;

  starts[1] = 3;
  if (cudaMemPrefetchBatchAsync(ptrs, sizes, 3, locations, starts, 2, 0,
                                stream) != cudaErrorInvalidValue ||
      cudaGetLastError() != cudaErrorInvalidValue)
    return 8;
  if (cuMemPrefetchBatchAsync(device, sizes, 3, &host, starts, 1, 1, stream) !=
          CUDA_ERROR_INVALID_VALUE ||
      cuMemPrefetchBatchAsync(device, sizes, 3, &host, starts, 1, 0,
                              CU_STREAM_LEGACY) != CUDA_ERROR_INVALID_VALUE)
    return 9;

  CUdriverProcAddressQueryResult status;
  void *fn = NULL;
  CHECK(cuGetProcAddress("cuMemPrefetchBatchAsync", &fn, 13000,
                         CU_GET_PROC_ADDRESS_PER_THREAD_DEFAULT_STREAM,
                         &status));
  if (!fn || status != CU_GET_PROC_ADDRESS_SUCCESS)
    return 10;
  CUmemLocation gpu = DRIVER_GPU;
  CHECK(((__typeof__(&cuMemPrefetchBatchAsync))fn)(device, sizes, 3, &gpu,
                                                   starts, 1, 0, NULL));
  CHECK(cudaStreamSynchronize(cudaStreamPerThread));
  CHECK(verify(p, 12288, 0, -2, 0, 0, 0));
  CHECK(cudaFree(p));
  return 0;
}
#endif

int main(void) {
  const size_t size = 16384;
  char *p;
  cudaStream_t stream;
  CHECK(cudaSetDevice(0));
  CHECK(cudaStreamCreateWithFlags(&stream, cudaStreamNonBlocking));
#if CUDART_VERSION >= 13000
  CHECK(batch(stream));
#endif
  CHECK(cudaMallocManaged((void **)&p, size, cudaMemAttachGlobal));
  CHECK(verify(p, size, 0, -2, 0, 0, -2));
  CHECK(cudaMemAdvise(p + 1, 12, cudaMemAdviseSetReadMostly, GPU));
  CHECK(cuMemAdvise((CUdeviceptr)p + 1, 12,
                    CU_MEM_ADVISE_SET_PREFERRED_LOCATION, DRIVER_GPU));
  CHECK(cudaMemAdvise(p + 1, 12, cudaMemAdviseSetAccessedBy, GPU));
  CHECK(verify(p, 4096, 1, 0, 1, 0, -2));
  CHECK(verify(p, size, 0, -2, 0, 0, -2));
  CHECK(cudaMemAdvise(p, size, cudaMemAdviseSetPreferredLocation, HOST));
  CHECK(cudaMemAdvise(p, size, cudaMemAdviseSetAccessedBy, HOST));
  CHECK(PREFETCH(p, 4096, GPU, stream));
  CHECK(cudaMemsetAsync(p, 37, size, stream));
  CHECK(cudaStreamSynchronize(stream));
  CHECK(verify(p, 4096, 1, -1, 1, 1, 0));
  CHECK(verify(p, size, 0, -1, 0, 1, -2));
  CHECK(PREFETCH(p, size, HOST, stream));
  CHECK(cudaStreamSynchronize(stream));
  CHECK(verify(p, size, 0, -1, 0, 1, -1));
  for (size_t i = 0; i < size; i++)
    if (p[i] != 37)
      return 5;
  CHECK(cudaMemAdvise(p, size, cudaMemAdviseUnsetPreferredLocation, GPU));
  CHECK(cudaMemAdvise(p, size, cudaMemAdviseUnsetReadMostly, GPU));
  CHECK(cudaMemAdvise(p, size, cudaMemAdviseUnsetAccessedBy, HOST));
  CHECK(verify(p, 4096, 0, -2, 1, 0, -1));
  if (PREFETCH(p, 0, GPU, stream) != cudaErrorInvalidValue)
    return 6;
  cudaGetLastError();
  CHECK(cudaStreamDestroy(stream));
  CHECK(cudaFree(p));
  printf("CUDA %d managed hints and contents passed\n", CUDART_VERSION);
  return 0;
}
