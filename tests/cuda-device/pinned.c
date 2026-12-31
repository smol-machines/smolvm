// Compare driver-allocated pinned memory with application-owned registrations.
#define _GNU_SOURCE
#include <cuda.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define CHECK(call)                                                            \
  do {                                                                         \
    CUresult rc = (call);                                                      \
    if (rc) {                                                                  \
      fprintf(stderr, "%s returned %d\n", #call, rc);                          \
      return 1;                                                                \
    }                                                                          \
  } while (0)

static uint64_t nanos(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC, &t))
    abort();
  return t.tv_sec * 1000000000ULL + t.tv_nsec;
}

int main(void) {
  CUcontext ctx;
  CUstream stream;
  CUdeviceptr device;
  CHECK(cuInit(0));
  CHECK(cuDevicePrimaryCtxRetain(&ctx, 0));
  CHECK(cuCtxSetCurrent(ctx));
  CHECK(cuStreamCreate(&stream, CU_STREAM_NON_BLOCKING));
  CHECK(cuMemAlloc(&device, 256U << 20));
#ifdef SUSTAINED
  const unsigned sizes[] = {256};
  const unsigned repeats = 16;
#else
  const unsigned sizes[] = {64, 65, 128, 256, 96};
  const unsigned repeats = 1;
#endif
  for (unsigned pass = 0; pass < 2; pass++) {
    for (unsigned i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
      size_t size = sizes[i] << 20;
      void *ptr = NULL;
      if (pass && posix_memalign(&ptr, 4096, size))
        return 1;
      uint64_t start = nanos();
      if (pass) {
        CHECK(cuMemHostRegister(ptr, size, 0));
      } else {
        CHECK(cuMemAllocHost(&ptr, size));
      }
      uint64_t pin = nanos() - start;
      uint32_t *words = ptr;
      for (unsigned round = 0; round < repeats; round++) {
        unsigned seed = (pass << 24) | (round << 16) | sizes[i];
        for (unsigned j = 0; j < size / 4; j++)
          words[j] = j ^ seed;
        start = nanos();
        CHECK(cuMemcpyHtoDAsync(device, ptr, size, stream));
        CHECK(cuStreamSynchronize(stream));
        uint64_t upload = nanos() - start;
        memset(ptr, 0, size);
        start = nanos();
        CHECK(cuMemcpyDtoHAsync(ptr, device, size, stream));
        CHECK(cuStreamSynchronize(stream));
        uint64_t download = nanos() - start;
        for (unsigned j = 0; j < size / 4; j++)
          if (words[j] != (j ^ seed)) {
            fprintf(stderr, "mismatch at word %u of %u MiB\n", j, sizes[i]);
            return 1;
          }
        printf("pinned %s mib=%u pin_ms=%.3f upload_ms=%.3f download_ms=%.3f "
               "round=%u\n",
               pass ? "register" : "alloc", sizes[i], pin / 1e6, upload / 1e6,
               download / 1e6, round);
      }
      if (pass) {
        CHECK(cuMemHostUnregister(ptr));
        free(ptr);
      } else {
        CHECK(cuMemFreeHost(ptr));
      }
    }
  }
#ifndef SUSTAINED
  // PyTorch can register an ordinary malloc buffer, with partial pages
  // at both ends. Check the page offsets and the two untouched margins.
  const size_t bytes = 2U << 20;
  void *allocation = NULL;
  if (posix_memalign(&allocation, 4096, bytes + 4096))
    return 1;
  uint8_t *base = allocation;
  const unsigned offsets[] = {16, 1, 4095};
  for (unsigned i = 0; i < sizeof offsets / sizeof offsets[0]; ++i) {
    uint8_t *data = base + offsets[i];
    memset(base, 0xa5, bytes + 4096);
    for (size_t j = 0; j < bytes; ++j)
      data[j] = (uint8_t)(j ^ (j >> 8) ^ (j >> 16));
    CHECK(cuMemHostRegister(data, bytes, 0));
    CHECK(cuMemcpyHtoDAsync(device, data, bytes, stream));
    CHECK(cuStreamSynchronize(stream));
    memset(data, 0, bytes);
    CHECK(cuMemcpyDtoHAsync(data, device, bytes, stream));
    CHECK(cuStreamSynchronize(stream));
    CHECK(cuMemHostUnregister(data));
    for (size_t j = 0; j < bytes + 4096; ++j) {
      size_t k = j - offsets[i];
      uint8_t expected = k < bytes ? (uint8_t)(k ^ (k >> 8) ^ (k >> 16)) : 0xa5;
      if (base[j] != expected) {
        fprintf(stderr, "offset %u mismatch at byte %zu\n", offsets[i], j);
        return 1;
      }
    }
  }
  puts("unaligned registration passed");
  // Model loaders can register a view into a read-only memory-mapped file.
  int supported;
  CHECK(cuDeviceGetAttribute(
      &supported, CU_DEVICE_ATTRIBUTE_READ_ONLY_HOST_REGISTER_SUPPORTED, 0));
  if (supported) {
    int fd = memfd_create("weights", MFD_CLOEXEC);
    if (fd < 0 || write(fd, base, bytes + 4096) != (ssize_t)(bytes + 4096))
      return 1;
    uint8_t *file = mmap(NULL, bytes + 4096, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    if (file == MAP_FAILED)
      return 1;
    for (unsigned offset = 0; offset <= 1; ++offset) {
      CUdeviceptr alias;
      CHECK(cuMemHostRegister(file + offset, bytes,
                              CU_MEMHOSTREGISTER_READ_ONLY | CU_MEMHOSTREGISTER_DEVICEMAP));
      CHECK(cuMemHostGetDevicePointer(&alias, file + offset, 0));
      CHECK(cuMemcpyDtoDAsync(device, alias, bytes, stream));
      CHECK(cuStreamSynchronize(stream));
      CHECK(cuMemHostUnregister(file + offset));
      // The next registration can reuse the slot with write access.
      memset(base, 0, bytes);
      CHECK(cuMemHostRegister(base, bytes, 0));
      CHECK(cuMemcpyDtoHAsync(base, device, bytes, stream));
      CHECK(cuStreamSynchronize(stream));
      CHECK(cuMemHostUnregister(base));
      if (memcmp(file + offset, base, bytes))
        return 1;
    }
    if (munmap(file, bytes + 4096))
      return 1;
    puts("read-only file registration passed");
  } else
    puts("read-only file registration unsupported");
  free(allocation);
#endif
  CHECK(cuMemFree(device));
  CHECK(cuStreamDestroy(stream));
  CHECK(cuDevicePrimaryCtxRelease(0));
  puts("pinned transfers passed");
  return 0;
}
