// Exercise stream ordering, pool identity, attribute widths and device properties.
#include <cuda_runtime_api.h>
#include <stdint.h>
#include <stdio.h>
#define CHECK(call)                                                                                \
    do {                                                                                           \
        cudaError_t e = (call);                                                                    \
        if (e != cudaSuccess) {                                                                    \
            fprintf(stderr, "%s returned %d\n", #call, e);                                         \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)
#define EXPECT(x)                                                                                  \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            fprintf(stderr, "expected %s\n", #x);                                                  \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

int main(void) {
    struct cudaDeviceProp prop;
    EXPECT(cudaGetDeviceProperties(&prop, -1) == cudaErrorInvalidDevice);
    cudaGetLastError();
    CHECK(cudaGetDeviceProperties(&prop, 0));
    int bus, supported;
    CHECK(cudaDeviceGetAttribute(&bus, cudaDevAttrPciBusId, 0));
    CHECK(cudaDeviceGetAttribute(&supported, cudaDevAttrMemoryPoolsSupported, 0));
    EXPECT(prop.pciBusID == bus && prop.memoryPoolsSupported == supported);
    if (!supported) {
        puts("device has no stream-ordered allocator");
        return 0;
    }
    cudaMemPool_t initial, current, pool;
    CHECK(cudaDeviceGetDefaultMemPool(&initial, 0));
    CHECK(cudaDeviceGetMemPool(&current, 0));
    EXPECT(initial == current);
    struct cudaMemPoolProps props = {0};
    props.allocType = cudaMemAllocationTypePinned;
    props.location.type = cudaMemLocationTypeDevice;
    CHECK(cudaMemPoolCreate(&pool, &props));
    uint64_t threshold = 1ull << 33, readback = 0;
    CHECK(cudaMemPoolSetAttribute(pool, cudaMemPoolAttrReleaseThreshold, &threshold));
    CHECK(cudaMemPoolGetAttribute(pool, cudaMemPoolAttrReleaseThreshold, &readback));
    EXPECT(readback == threshold);
    int flag[2] = {-1, 42};
    CHECK(cudaMemPoolGetAttribute(pool, cudaMemPoolReuseFollowEventDependencies, flag));
    EXPECT(flag[0] == 1 && flag[1] == 42);
    CHECK(cudaDeviceSetMemPool(0, pool));
    CHECK(cudaDeviceGetMemPool(&current, 0));
    EXPECT(current == pool);
    cudaStream_t stream;
    CHECK(cudaStreamCreateWithFlags(&stream, cudaStreamNonBlocking));
    void *a, *b;
    unsigned char data[4096];
    CHECK(cudaMallocAsync(&a, sizeof(data), stream));
    CHECK(cudaMallocFromPoolAsync(&b, sizeof(data), pool, stream));
    CHECK(cudaMemsetAsync(a, 0x3a, sizeof(data), stream));
    CHECK(cudaMemcpyAsync(b, a, sizeof(data), cudaMemcpyDeviceToDevice, stream));
    CHECK(cudaFreeAsync(a, stream));
    CHECK(cudaMemcpyAsync(data, b, sizeof(data), cudaMemcpyDeviceToHost, stream));
    CHECK(cudaFreeAsync(b, stream));
    CHECK(cudaStreamSynchronize(stream));
    for (unsigned i = 0; i < sizeof(data); ++i)
        EXPECT(data[i] == 0x3a);
    CHECK(cudaMemPoolGetAttribute(pool, cudaMemPoolAttrUsedMemHigh, &readback));
    EXPECT(readback >= 2 * sizeof(data));
    CHECK(cudaDeviceSetMemPool(0, initial));
    CHECK(cudaStreamDestroy(stream));
    CHECK(cudaMemPoolTrimTo(pool, 0));
    CHECK(cudaMemPoolDestroy(pool));
    puts("stream-ordered pools PASS");
    return 0;
}
