// Link against the same CUDA runtime and cuDNN used by ONNX Runtime.
#include <dlfcn.h>
#include <stdio.h>
#include <stddef.h>

int cudaSetDevice(int);
int cudaStreamCreate(void **);
int cudaStreamDestroy(void *);
int cudnnCreate(void **);
int cudnnSetStream(void *, void *);
int cudnnGetStream(void *, void **);
int cudnnDestroy(void *);
size_t cudnnGetVersion(void);

#define CHECK(call) do {                          \
    int status = (call);                          \
    if (status) {                                 \
        fprintf(stderr, #call " = %d\n", status); \
        return 1;                                 \
    }                                             \
} while (0)

int main(void) {
    if (!dlsym(RTLD_DEFAULT, "cudnnLRNCrossChannelForward")) {
        fputs("missing cudnnLRNCrossChannelForward\n", stderr);
        return 1;
    }
    void *stream = NULL, *handle = NULL, *returned = NULL;
    CHECK(cudaSetDevice(0));
    CHECK(cudaStreamCreate(&stream));
    CHECK(cudnnCreate(&handle));
    CHECK(cudnnSetStream(handle, stream));
    CHECK(cudnnGetStream(handle, &returned));
    if (!stream || returned != stream) {
        fputs("cuDNN did not return the CUDA stream\n", stderr);
        return 1;
    }
    CHECK(cudnnDestroy(handle));
    CHECK(cudaStreamDestroy(stream));
    printf("cuDNN %zu stream round trip passed\n", cudnnGetVersion());
    return 0;
}
