// cc -O2 -I/opt/cuda/include stream_priority_probe.c -L/opt/cuda/lib64 -lcudart -o runtime
#include <cuda_runtime_api.h>
#include <stdio.h>

#define CHECK(op)                                                                                  \
    do {                                                                                           \
        cudaError_t rc = (op);                                                                     \
        if (rc != cudaSuccess) {                                                                   \
            fprintf(stderr, "%s returned %d\n", #op, rc);                                          \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

int main(void) {
    cudaStream_t stream;
    cudaEvent_t event;
    cudaGraph_t graph;
    int low, high, priority;
    unsigned flags;
    size_t nodes;
    CHECK(cudaSetDevice(0));
    CHECK(cudaDeviceGetStreamPriorityRange(&low, &high));
    CHECK(cudaStreamCreateWithPriority(&stream, cudaStreamNonBlocking, high));
    CHECK(cudaStreamGetFlags(stream, &flags));
    CHECK(cudaStreamGetPriority(stream, &priority));
    printf("priority_range=%d..%d priority=%d flags=%u\n", low, high, priority, flags);
    if (flags != cudaStreamNonBlocking || priority != high)
        return 1;

    CHECK(cudaEventCreate(&event));
    CHECK(cudaStreamBeginCapture(stream, cudaStreamCaptureModeGlobal));
    CHECK(cudaEventRecordWithFlags(event, stream, cudaEventRecordExternal));
    CHECK(cudaStreamEndCapture(stream, &graph));
    CHECK(cudaGraphGetNodes(graph, NULL, &nodes));
    if (nodes != 1) {
        fprintf(stderr, "expected one external event node, got %zu\n", nodes);
        return 1;
    }
    CHECK(cudaGraphDestroy(graph));
    CHECK(cudaEventDestroy(event));
    CHECK(cudaStreamDestroy(stream));
    puts("PASS");
}
