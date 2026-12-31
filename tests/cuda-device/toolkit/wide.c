// Map both ends of a large CUDA address range with only 4 MiB of VRAM.
#include <cuda.h>
#include <stdint.h>
#include <stdio.h>
#define CHECK(call)                                                            \
  do {                                                                         \
    CUresult rc = (call);                                                      \
    if (rc != CUDA_SUCCESS) {                                                  \
      fprintf(stderr, "%s failed (%d)\n", #call, rc);                          \
      return 1;                                                                \
    }                                                                          \
  } while (0)
int main(void) {
  CUcontext ctx;
  CUmemAllocationProp prop = {
      .type = CU_MEM_ALLOCATION_TYPE_PINNED,
      .location = {.type = CU_MEM_LOCATION_TYPE_DEVICE, .id = 0}};
  CUmemAccessDesc access = {.location = prop.location,
                            .flags = CU_MEM_ACCESS_FLAGS_PROT_READWRITE};
  CHECK(cuInit(0));
  CHECK(cuDevicePrimaryCtxRetain(&ctx, 0));
  CHECK(cuCtxSetCurrent(ctx));
  size_t total, free_bytes, heap;
  CHECK(cuDeviceTotalMem(&total, 0));
  CHECK(cuMemGetInfo(&free_bytes, &heap));
  if (!total || total != heap || free_bytes > heap)
    return 1;
  printf("physical bytes=%zu\n", total);
  CUdeviceptr denied;
  if (cuMemAlloc(&denied, total + (1ULL << 30)) != CUDA_ERROR_OUT_OF_MEMORY)
    return 1;
  const size_t span = 96ULL << 30, size = 2U << 20;
  CUdeviceptr base;
  CUmemGenericAllocationHandle handles[2];
  CHECK(cuMemAddressReserve(&base, span, 0, 0, 0));
  for (int i = 0; i < 2; ++i) {
    CUdeviceptr address = base + i * (span - size);
    CHECK(cuMemCreate(&handles[i], size, &prop, 0));
    CHECK(cuMemMap(address, size, 0, handles[i], 0));
    CHECK(cuMemSetAccess(address, size, &access, 1));
    CHECK(cuMemsetD32(address, 11 + i, size / 4));
  }
  for (int i = 0; i < 2; ++i) {
    CUdeviceptr address = base + i * (span - size);
    unsigned first, last;
    CHECK(cuMemcpyDtoH(&first, address, sizeof first));
    CHECK(cuMemcpyDtoH(&last, address + size - sizeof last, sizeof last));
    if (first != 11U + i || last != first)
      return 1;
    CHECK(cuMemUnmap(address, size));
    CHECK(cuMemRelease(handles[i]));
  }
  CHECK(cuMemAddressFree(base, span));
  CHECK(cuDevicePrimaryCtxRelease(0));
  puts("96 GiB sparse GPU address range passed");
  return 0;
}
