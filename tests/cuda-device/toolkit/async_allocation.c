// Isolate the cost of an allocation/free pair as the model's live tensor count grows.
#include <cuda_runtime_api.h>
#include <stdio.h>
#include <time.h>

#define CHECK(op) do { int rc = (op); if (rc) { \
    fprintf(stderr, "%s returned %d\n", #op, rc); return 1; } } while (0)

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec * 1e-3;
}

int main(void) {
    enum { MAX_LIVE = 8192, REPS = 4096 };
    void *live[MAX_LIVE];
    cudaStream_t stream;
    CHECK(cudaStreamCreate(&stream));
    int count = 0;
    for (int n = 0; n <= MAX_LIVE; n = n ? 4 * n : 128) {
        while (count < n) {
            CHECK(cudaMallocAsync(&live[count], 256, stream));
            count++;
        }
        // Prime the pool before timing steady-state buffer reuse.
        void *ptr;
        CHECK(cudaMallocAsync(&ptr, 1024, stream));
        CHECK(cudaFreeAsync(ptr, stream));
        CHECK(cudaStreamSynchronize(stream));
        const double start = now_us();
        for (int i = 0; i < REPS; ++i) {
            CHECK(cudaMallocAsync(&ptr, 1024, stream));
            CHECK(cudaFreeAsync(ptr, stream));
        }
        CHECK(cudaStreamSynchronize(stream));
        printf("async_alloc_free_%d_live_us=%.3f\n", count, (now_us() - start) / REPS);
    }
    for (int i = 0; i < count; ++i)
        CHECK(cudaFreeAsync(live[i], stream));
    CHECK(cudaStreamSynchronize(stream));
    CHECK(cudaStreamDestroy(stream));
    puts("PASS");
    return 0;
}
