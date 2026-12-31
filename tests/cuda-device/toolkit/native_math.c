// Run the guest's own CUDA math libraries, including their embedded runtimes.
// Report each failure independently so one missing library API cannot mask another.
#include <cuda_runtime_api.h>
#include <curand.h>
#include <cusolverDn.h>
#include <cusparse.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { int code = (expr); if (code) { \
    fprintf(stderr, "%s returned %d\n", #expr, code); return 1; } } while (0)

static int random_numbers(void) {
    curandGenerator_t g;
    unsigned *out, values[1024], repeat[1024];
    CHECK(curandCreateGenerator(&g, CURAND_RNG_PSEUDO_DEFAULT));
    CHECK(cudaMalloc((void **)&out, sizeof(values)));
    for (int i = 0; i < 2; ++i) {
        CHECK(curandSetPseudoRandomGeneratorSeed(g, 777));
        CHECK(curandSetGeneratorOffset(g, 0));
        CHECK(curandGenerate(g, out, 1024));
        CHECK(cudaMemcpy(i ? repeat : values, out, sizeof(values), cudaMemcpyDeviceToHost));
    }
    CHECK(curandDestroyGenerator(g));
    CHECK(cudaFree(out));
    uint32_t sum = 0;
    for (int i = 0; i < 1024; ++i) sum += values[i];
    printf("curand sum=%u\n", sum);
    return !sum || memcmp(values, repeat, sizeof(values)) != 0;
}

static int sparse_product(void) {
    cusparseHandle_t h;
    cusparseSpMatDescr_t a;
    cusparseDnVecDescr_t x, y;
    int rows[] = {0, 2, 3}, cols[] = {0, 1, 1}, *r, *c;
    float data[] = {2, 3, 4, 5, 6, 0, 0}, *d;
    CHECK(cusparseCreate(&h));
    CHECK(cudaMalloc((void **)&r, sizeof(rows)));
    CHECK(cudaMalloc((void **)&c, sizeof(cols)));
    CHECK(cudaMalloc((void **)&d, sizeof(data)));
    CHECK(cudaMemcpy(r, rows, sizeof(rows), cudaMemcpyHostToDevice));
    CHECK(cudaMemcpy(c, cols, sizeof(cols), cudaMemcpyHostToDevice));
    CHECK(cudaMemcpy(d, data, sizeof(data), cudaMemcpyHostToDevice));
    CHECK(cusparseCreateCsr(&a, 2, 2, 3, r, c, d, CUSPARSE_INDEX_32I,
                            CUSPARSE_INDEX_32I, CUSPARSE_INDEX_BASE_ZERO, CUDA_R_32F));
    CHECK(cusparseCreateDnVec(&x, 2, d + 3, CUDA_R_32F));
    CHECK(cusparseCreateDnVec(&y, 2, d + 5, CUDA_R_32F));
    float alpha = 1, beta = 0;
    size_t size;
    void *work = NULL;
    CHECK(cusparseSpMV_bufferSize(h, CUSPARSE_OPERATION_NON_TRANSPOSE, &alpha,
        a, x, &beta, y, CUDA_R_32F, CUSPARSE_SPMV_ALG_DEFAULT, &size));
    if (size) CHECK(cudaMalloc(&work, size));
    CHECK(cusparseSpMV(h, CUSPARSE_OPERATION_NON_TRANSPOSE, &alpha,
        a, x, &beta, y, CUDA_R_32F, CUSPARSE_SPMV_ALG_DEFAULT, work));
    CHECK(cudaMemcpy(data, d, sizeof(data), cudaMemcpyDeviceToHost));
    if (work) CHECK(cudaFree(work));
    CHECK(cusparseDestroyDnVec(x));
    CHECK(cusparseDestroyDnVec(y));
    CHECK(cusparseDestroySpMat(a));
    CHECK(cusparseDestroy(h));
    CHECK(cudaFree(r));
    CHECK(cudaFree(c));
    CHECK(cudaFree(d));
    printf("cusparse y=%g,%g\n", data[5], data[6]);
    return data[5] != 28 || data[6] != 24;
}

static int solve(void) {
    cusolverDnHandle_t h;
    float data[] = {4, 2, 2, 5, 8, 12}, *d, *work;
    int size, *info, status[2];
    CHECK(cusolverDnCreate(&h));
    CHECK(cudaMalloc((void **)&d, sizeof(data)));
    CHECK(cudaMalloc((void **)&info, sizeof(status)));
    CHECK(cudaMemcpy(d, data, sizeof(data), cudaMemcpyHostToDevice));
    CHECK(cusolverDnSpotrf_bufferSize(h, CUBLAS_FILL_MODE_LOWER, 2, d, 2, &size));
    CHECK(cudaMalloc((void **)&work, sizeof(float) * (size ? size : 1)));
    CHECK(cusolverDnSpotrf(h, CUBLAS_FILL_MODE_LOWER, 2, d, 2, work, size, info));
    CHECK(cusolverDnSpotrs(h, CUBLAS_FILL_MODE_LOWER, 2, 1, d, 2, d + 4, 2, info + 1));
    CHECK(cudaMemcpy(status, info, sizeof(status), cudaMemcpyDeviceToHost));
    CHECK(cudaMemcpy(data, d, sizeof(data), cudaMemcpyDeviceToHost));
    CHECK(cudaFree(work));
    CHECK(cudaFree(d));
    CHECK(cudaFree(info));
    CHECK(cusolverDnDestroy(h));
    printf("cusolver x=%g,%g\n", data[4], data[5]);
    return status[0] || status[1] || data[4] != 1 || data[5] != 2;
}

int main(void) {
    CHECK(cudaSetDevice(0));
    int failed = random_numbers();
    failed |= sparse_product();
    failed |= solve();
    return failed;
}
