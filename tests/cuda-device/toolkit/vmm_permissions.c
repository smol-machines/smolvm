// Verify permissions using the driver rather than relying on successful calls.

#include <cuda.h>
#include <stdio.h>
#define CHECK(call)                                                            \
  do {                                                                         \
    int rc = (call);                                                           \
    if (rc) {                                                                  \
      fprintf(stderr, "%s returned %d\n", #call, rc);                          \
      return 1;                                                                \
    }                                                                          \
  } while (0)
int main(void) {
  CUcontext ctx;
  CUmemAllocationProp p = {
      .type = CU_MEM_ALLOCATION_TYPE_PINNED,
      .location = {.type = CU_MEM_LOCATION_TYPE_DEVICE, .id = 0}};
  CUmemAllocationProp props = {0};
  CUmemAccessDesc access = {.location = p.location};
  CUdeviceptr ptr;
  CUmemGenericAllocationHandle h;
  size_t size;
  unsigned long long flags = 9;
  CHECK(cuInit(0));
  CHECK(cuDevicePrimaryCtxRetain(&ctx, 0));
  CHECK(cuCtxSetCurrent(ctx));
  CHECK(cuMemGetAllocationGranularity(&size, &p,
                                      CU_MEM_ALLOC_GRANULARITY_MINIMUM));
  CHECK(cuMemAddressReserve(&ptr, size, 0, 0, 0));
  CHECK(cuMemCreate(&h, size, &p, 0));
  CHECK(cuMemGetAllocationPropertiesFromHandle(&props, h));
  if (props.type != p.type || props.location.type != p.location.type ||
      props.location.id != 0 || props.requestedHandleTypes ||
      props.win32HandleMetaData)
    return 2;
  CHECK(cuMemMap(ptr, size, 0, h, 0));
  CHECK(cuMemGetAccess(&flags, &p.location, ptr));
  if (flags != CU_MEM_ACCESS_FLAGS_PROT_NONE)
    return 3;
  int modes[] = {CU_MEM_ACCESS_FLAGS_PROT_READWRITE,
                 CU_MEM_ACCESS_FLAGS_PROT_READ, CU_MEM_ACCESS_FLAGS_PROT_NONE,
                 CU_MEM_ACCESS_FLAGS_PROT_READWRITE};
  for (int i = 0; i < 4; ++i) {
    access.flags = modes[i];
    CHECK(cuMemSetAccess(ptr, size, &access, 1));
    CHECK(cuMemGetAccess(&flags, &p.location, ptr + 8));
    if (flags != (unsigned)modes[i])
      return 5;
    if (i == 0) {
      CHECK(cuMemsetD32(ptr, 0x12345678, 1));
      CHECK(cuCtxSynchronize());
    }
    if (flags) {
      unsigned x = 0;
      CHECK(cuMemcpyDtoH(&x, ptr, 4));
      if (x != 0x12345678)
        return 4;
    }
  }
  CUmemGenericAllocationHandle again, third;
  CHECK(cuMemRetainAllocationHandle(&again, (void *)(ptr + size - 1)));
  if (again != h)
    return 6;
  CHECK(cuMemRelease(h));
  CHECK(cuMemGetAllocationPropertiesFromHandle(&props, again));
  CHECK(cuMemRelease(again));
  CHECK(cuMemRetainAllocationHandle(&third, (void *)(ptr + 8)));
  if (third != h)
    return 7;
  CHECK(cuMemUnmap(ptr, size));
  CHECK(cuMemMap(ptr, size, 0, third, 0));
  CHECK(cuMemSetAccess(ptr, size, &access, 1));
  CHECK(cuMemRelease(third));
  unsigned value = 0;
  CHECK(cuMemcpyDtoH(&value, ptr, 4));
  if (value != 0x12345678)
    return 8;
  CHECK(cuMemUnmap(ptr, size));
  CHECK(cuMemAddressFree(ptr, size));
  // Grow a GPU pool incrementally, then tear it down with one range
  // unmap, as llama.cpp does. Reuse the reservation and verify each
  // mapping's independent backing survived until the last unmap.
  CHECK(cuMemAddressReserve(&ptr, size * 3, 0, 0, 0));
  for (int round = 0; round < 2; ++round) {
    // NCCL requests POSIX-capable backing even for a single local rank.
    if (round == 1)
      p.requestedHandleTypes = CU_MEM_HANDLE_TYPE_POSIX_FILE_DESCRIPTOR;
    for (int i = 0; i < 3; ++i) {
      CHECK(cuMemCreate(&h, size, &p, 0));
      CHECK(cuMemGetAllocationPropertiesFromHandle(&props, h));
      if (props.requestedHandleTypes != p.requestedHandleTypes)
        return 11;
      CHECK(cuMemMap(ptr + i * size, size, 0, h, 0));
      CHECK(cuMemRelease(h));
      CHECK(cuMemSetAccess(ptr + i * size, size, &access, 1));
      CHECK(cuMemsetD32(ptr + i * size, 10 * round + i, 1));
    }
    for (int i = 0; i < 3; ++i) {
      CHECK(cuMemcpyDtoH(&value, ptr + i * size, sizeof(value)));
      if (value != (unsigned)(10 * round + i))
        return 9;
    }
    CHECK(cuMemUnmap(ptr, 3 * size));
  }
  CHECK(cuMemAddressFree(ptr, size * 3));
  // One physical allocation backs a sparse set of logical pages. Map
  // out of order, replace a middle entry and verify the remaining aliases.
  enum { ALIASES = 1024 };
  p.requestedHandleTypes = 0;
  CHECK(cuMemAddressReserve(&ptr, size * ALIASES, 0, 0, 0));
  CHECK(cuMemCreate(&h, size, &p, 0));
  for (unsigned i = 0; i < ALIASES; ++i) {
    CUdeviceptr base = ptr + ((i * 257) % ALIASES) * size;
    CHECK(cuMemMap(base, size, 0, h, 0));
    CHECK(cuMemSetAccess(base, size, &access, 1));
  }
  CUdeviceptr middle = ptr + size * (ALIASES / 2);
  CHECK(cuMemUnmap(middle, size));
  CHECK(cuMemsetD32(ptr, 0xabcd, 1));
  CHECK(cuCtxSynchronize());
  CHECK(cuMemMap(middle, size, 0, h, 0));
  access.flags = CU_MEM_ACCESS_FLAGS_PROT_READ;
  CHECK(cuMemSetAccess(middle, size, &access, 1));
  CHECK(cuMemRelease(h));
  for (unsigned i = 0; i < ALIASES; ++i) {
    CHECK(cuMemcpyDtoH(&value, ptr + i * size, sizeof(value)));
    if (value != 0xabcd)
      return 12;
  }
  CHECK(cuMemUnmap(ptr, size * ALIASES));
  CHECK(cuMemAddressFree(ptr, size * ALIASES));
  CHECK(cuDevicePrimaryCtxRelease(0));
  puts("retain OK");
  return 0;
}
