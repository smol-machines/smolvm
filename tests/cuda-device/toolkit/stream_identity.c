// IDs are assigned by the host driver. Test their relationships, not the
// numbers.
#include <cuda.h>
#include <cuda_runtime_api.h>
#include <stdio.h>
#define CHECK(call)                                                            \
  do {                                                                         \
    int rc = (call);                                                           \
    if (rc) {                                                                  \
      fprintf(stderr, "%s failed (%d)\n", #call, rc);                          \
      return 1;                                                                \
    }                                                                          \
  } while (0)

int main(void) {
  CHECK(cudaSetDevice(0));
  CHECK(cudaFree(NULL));
  cudaStream_t streams[4] = {NULL, cudaStreamPerThread};
  CHECK(cudaStreamCreateWithFlags(&streams[2], cudaStreamNonBlocking));
  CHECK(cuStreamCreate((CUstream *)&streams[3], CU_STREAM_DEFAULT));
  unsigned long long ids[4];
  for (int i = 0; i < 4; ++i) {
    unsigned long long id;
    CHECK(cudaStreamGetId(streams[i], &ids[i]));
    CHECK(cuStreamGetId(streams[i], &id));
    if (id != ids[i])
      return 2;
    for (int j = 0; j < i; ++j)
      if (id == ids[j])
        return 3;
#if CUDA_VERSION >= 12080
    int device = -1;
    CUdevice ordinal = -1;
    CHECK(cudaStreamGetDevice(streams[i], &device));
    CHECK(cuStreamGetDevice(streams[i], &ordinal));
    if (device != 0 || ordinal != device)
      return 4;
#endif
  }
  void *proc = NULL;
  CHECK(cuGetProcAddress("cuStreamGetId", &proc, 12000,
                         CU_GET_PROC_ADDRESS_PER_THREAD_DEFAULT_STREAM, NULL));
  if (!proc)
    return 5;
  unsigned long long per_thread;
  CHECK(
      ((CUresult (*)(CUstream, unsigned long long *))proc)(NULL, &per_thread));
  if (per_thread != ids[1])
    return 6;
  CHECK(cudaStreamDestroy(streams[2]));
  CHECK(cuStreamDestroy(streams[3]));
  puts("Stream identity and device passed");
  return 0;
}
