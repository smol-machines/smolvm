// Dense FP16 inputs with an exact FP32 result for every output element.
// Keep this small enough for a shared development GPU.
#include <cublas_v2.h>
#include <cuda_fp16.h>
#include <cuda_runtime.h>
#include <cstdio>
#include <vector>

#define CHECK(op) do { int status = (op); if (status) { \
    std::fprintf(stderr, "%s returned %d\n", #op, status); return 1; } } while (0)

int main() {
    constexpr int n = 1024, count = n * n, repeats = 100;
    std::vector<__half> a(count), b(count);
    std::vector<float> c(count);
    for (int j = 0; j < n; ++j) {
        for (int i = 0; i < n; ++i) {
            a[i + n * j] = __float2half(float((i % 7) - 3 + j % 2));
            b[i + n * j] = __float2half(float((j % 5) + 1 + i % 2));
        }
    }
    __half *x, *y;
    float *z;
    cublasHandle_t h;
    CHECK(cublasCreate(&h));
    CHECK(cudaMalloc(&x, count * sizeof(*x)));
    CHECK(cudaMalloc(&y, count * sizeof(*y)));
    CHECK(cudaMalloc(&z, count * sizeof(*z)));
    CHECK(cudaMemcpy(x, a.data(), count * sizeof(*x), cudaMemcpyHostToDevice));
    CHECK(cudaMemcpy(y, b.data(), count * sizeof(*y), cudaMemcpyHostToDevice));
    float alpha = 1, beta = 0;
    auto multiply = [&] {
        return cublasGemmEx(h, CUBLAS_OP_N, CUBLAS_OP_N, n, n, n, &alpha,
                            x, CUDA_R_16F, n, y, CUDA_R_16F, n, &beta, z,
                            CUDA_R_32F, n, CUBLAS_COMPUTE_32F, CUBLAS_GEMM_DEFAULT);
    };
    CHECK(multiply());
    CHECK(cudaDeviceSynchronize());
    cudaEvent_t start, end;
    CHECK(cudaEventCreate(&start));
    CHECK(cudaEventCreate(&end));
    CHECK(cudaEventRecord(start));
    for (int i = 0; i < repeats; ++i) CHECK(multiply());
    CHECK(cudaEventRecord(end));
    CHECK(cudaEventSynchronize(end));
    float ms;
    CHECK(cudaEventElapsedTime(&ms, start, end));
    CHECK(cudaMemcpy(c.data(), z, count * sizeof(*z), cudaMemcpyDeviceToHost));
    for (int j = 0; j < n; ++j) {
        for (int i = 0; i < n; ++i) {
            int u = i % 7 - 3, v = j % 5 + 1;
            if (c[i + n * j] != (n / 2) * (u * v + (u + 1) * (v + 1))) {
                std::fprintf(stderr, "GEMM mismatch at (%d, %d)\n", i, j);
                return 1;
            }
        }
    }
    CHECK(cudaEventDestroy(start));
    CHECK(cudaEventDestroy(end));
    CHECK(cudaFree(x));
    CHECK(cudaFree(y));
    CHECK(cudaFree(z));
    CHECK(cublasDestroy(h));
    std::printf("FP16 GEMM %d verified, %.3f us per multiply\n", n, 1000 * ms / repeats);
}
