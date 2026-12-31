// Measure expandable segment operations separately from GPU work and readback.
#include <cuda.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>

#define CHECK(call)                                                            \
  do {                                                                         \
    CUresult rc = (call);                                                      \
    if (rc != CUDA_SUCCESS) {                                                  \
      fprintf(stderr, "%s failed (%d)\n", #call, rc);                          \
      return 1;                                                                \
    }                                                                          \
  } while (0)

static unsigned long long us(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000ULL + t.tv_nsec / 1000;
}

int main(void) {
  enum { max_blocks = 1024 };
  CUcontext ctx;
  CUmemAllocationProp prop = {
      .type = CU_MEM_ALLOCATION_TYPE_PINNED,
      .location = {.type = CU_MEM_LOCATION_TYPE_DEVICE, .id = 0}};
  CUmemAccessDesc access = {.location = prop.location,
                            .flags = CU_MEM_ACCESS_FLAGS_PROT_READWRITE};
  CHECK(cuInit(0));
  CHECK(cuDevicePrimaryCtxRetain(&ctx, 0));
  CHECK(cuCtxSetCurrent(ctx));

  for (unsigned round = 0; round <= 6; round++) {
    // Keep the six timing rounds comparable. The final 2 GiB heap used to
    // exhaust the handle table halfway through despite ample free VRAM.
    const int blocks = round == 6 ? max_blocks : 28;
    const size_t size = (round == 6 ? 2U : 20U) << 20;
    CUmemGenericAllocationHandle handles[max_blocks];
    CUdeviceptr ptr;
    unsigned long long start = us();
    CHECK(cuMemAddressReserve(&ptr, blocks * size, 0, 0, 0));
    unsigned long long reserved = us();
    for (int i = 0; i < blocks; i++)
      CHECK(cuMemCreate(&handles[i], size, &prop, 0));
    unsigned long long created = us();
    for (int i = 0; i < blocks; i++)
      CHECK(cuMemMap(ptr + i * size, size, 0, handles[i], 0));
    unsigned long long mapped = us();
    CHECK(cuMemSetAccess(ptr, size * blocks, &access, 1));
    unsigned long long accessible = us();
    CHECK(cuMemsetD8(ptr, round + 1, size * blocks));
    CHECK(cuCtxSynchronize());
    unsigned long long filled = us();

    // Distinct stamps detect accidental aliasing. Sample the fill at the far
    // end.
    for (int i = 0; i < blocks; i++)
      CHECK(cuMemsetD32(ptr + i * size, 128 + i, 1));
    for (int i = 0; i < blocks; i++) {
      uint32_t first;
      uint8_t last;
      CHECK(cuMemcpyDtoH(&first, ptr + i * size, sizeof first));
      CHECK(cuMemcpyDtoH(&last, ptr + (i + 1) * size - 1, 1));
      if (first != 128U + i || last != round + 1) {
        fprintf(stderr, "round %u block %d read %u/%u\n", round, i, first,
                last);
        return 1;
      }
    }
    unsigned long long verified = us();
    for (int i = 0; i < blocks; i++)
      CHECK(cuMemUnmap(ptr + i * size, size));
    unsigned long long unmapped = us();
    for (int i = 0; i < blocks; i++)
      CHECK(cuMemRelease(handles[i]));
    CHECK(cuMemAddressFree(ptr, blocks * size));
    if (round == 6) {
      puts("1024 VMM allocations passed");
      continue;
    }
    printf("vmm_us round=%u reserve=%llu create=%llu map=%llu access=%llu "
           "fill=%llu unmap=%llu release=%llu\n",
           round, reserved - start, created - reserved, mapped - created,
           accessible - mapped, filled - accessible, unmapped - verified,
           us() - unmapped);
  }
  CHECK(cuDevicePrimaryCtxRelease(0));
  puts("VMM pool passed");
  return 0;
}
