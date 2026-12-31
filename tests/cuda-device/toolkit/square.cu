#include <cooperative_groups.h>
#include <cuda_runtime.h>
#include <stdio.h>
#include <time.h>
#define CHECK(call)                                                                                \
    do {                                                                                           \
        cudaError_t rc = (call);                                                                   \
        if (rc != cudaSuccess) {                                                                   \
            fprintf(stderr, "%s failed %d: %s\n", #call, (int)rc, cudaGetErrorString(rc));         \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)
__global__ void square(int *a) {
    int i = threadIdx.x + blockIdx.x * blockDim.x;
    a[i] *= a[i];
}
__global__ void increment(int *a) { ++a[threadIdx.x]; }
static double now() {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec * 1e-9;
}
// The second block publishes a value that the first reads only after a
// grid-wide barrier. A plain kernel launch cannot provide this guarantee.
__global__ void exchange(int *a) {
    if (blockIdx.x == 1)
        a[1] = 73;
    cooperative_groups::this_grid().sync();
    if (blockIdx.x == 0)
        a[0] = a[1] + 5;
}
// Runs of identical work straddle the host's batch limit. A changed
// argument, a different kernel and a synchronous read are all boundaries.
__global__ void append_digit(unsigned *p, unsigned digit) { *p = *p * 31u + digit; }
__global__ void invert(unsigned *p) { *p = ~*p; }

static int launch_order(cudaStream_t stream) {
    unsigned *p, observed, expected = 0;
    CHECK(cudaMalloc(&p, sizeof(unsigned)));
    CHECK(cudaMemsetAsync(p, 0, sizeof(unsigned), stream));
    for (int capture = 0; capture < 2; ++capture) {
        if (capture)
            CHECK(cudaStreamBeginCapture(stream, cudaStreamCaptureModeGlobal));
        for (unsigned digit = 1; digit <= 9; ++digit) {
            for (unsigned i = 0; i < digit * 7; ++i) {
                append_digit<<<1, 1, 0, stream>>>(p, digit);
                expected = expected * 31u + digit;
            }
            if (digit % 3 == 0) {
                invert<<<1, 1, 0, stream>>>(p);
                expected = ~expected;
            }
        }
        if (capture) {
            cudaGraph_t g;
            cudaGraphExec_t exec;
            size_t count = 0;
            CHECK(cudaStreamEndCapture(stream, &g));
            CHECK(cudaGraphGetNodes(g, nullptr, &count));
            if (count != 318)
                return 1;
            CHECK(cudaGraphInstantiateWithFlags(&exec, g, 0));
            CHECK(cudaGraphLaunch(exec, stream));
            CHECK(cudaGraphExecDestroy(exec));
            CHECK(cudaGraphDestroy(g));
        }
        CHECK(cudaStreamSynchronize(stream));
        CHECK(cudaMemcpy(&observed, p, sizeof(unsigned), cudaMemcpyDeviceToHost));
        if (observed != expected)
            return 1;
    }
    CHECK(cudaFree(p));
    return 0;
}
int main() {
    int a[1024], *p;
    for (int i = 0; i < 1024; i++)
        a[i] = i;
    CHECK(cudaMalloc(&p, sizeof(a)));
    CHECK(cudaMemcpy(p, a, sizeof(a), cudaMemcpyHostToDevice));
    square<<<4, 256>>>(p);
    CHECK(cudaGetLastError());
    CHECK(cudaDeviceSynchronize());
    CHECK(cudaMemcpy(a, p, sizeof(a), cudaMemcpyDeviceToHost));
    for (int i = 0; i < 1024; i++)
        if (a[i] != i * i)
            return 1;
    int resident, limited;
    CHECK(cudaOccupancyMaxActiveBlocksPerMultiprocessor(&resident, increment, 128, 0));
    CHECK(cudaOccupancyMaxActiveBlocksPerMultiprocessorWithFlags(&limited, increment, 128, 49152, 0));
    printf("runtime_blocks=%d shared_48k=%d\n", resident, limited);
    size_t available = 0;
    CHECK(cudaOccupancyAvailableDynamicSMemPerBlock(&available, increment, 4, 128));
    printf("runtime_smem=%zu\n", available);
    int active;
    CHECK(cudaOccupancyMaxActiveBlocksPerMultiprocessor(&active, increment, 128, available));
    if (!available || active < 4) return 1;
    if (resident <= limited || limited < 0) return 1;
    cudaStream_t stream;
    CHECK(cudaStreamCreateWithFlags(&stream, cudaStreamNonBlocking));
    increment<<<1, 256, 0, stream>>>(p);
    CHECK(cudaStreamSynchronize(stream));
    const double start = now();
    for (int i = 0; i < 2000; i++)
        increment<<<1, 256, 0, stream>>>(p);
    const double submitted = now();
    CHECK(cudaGetLastError());
    CHECK(cudaStreamSynchronize(stream));
    const double completed = now();
    printf("runtime_launch_us=%.3f\n", (completed - start) * 1e6 / 2000);
    // Submission includes any backpressure during the loop. Drain is the
    // remaining host wait for the entire batch, not total GPU execution time.
    printf("runtime_submit_us=%.3f batch_drain_us=%.3f\n",
           (submitted - start) * 1e6 / 2000, (completed - submitted) * 1e6);
    CHECK(cudaMemcpy(a, p, sizeof(a), cudaMemcpyDeviceToHost));
    for (int i = 0; i < 1024; i++)
        if (a[i] != i * i + (i < 256 ? 2001 : 0))
            return 1;
    cudaGraph_t graph;
    cudaGraphExec_t exec;
    CHECK(cudaStreamBeginCapture(stream, cudaStreamCaptureModeGlobal));
    for (int i = 0; i < 16; i++)
        increment<<<1, 256, 0, stream>>>(p);
    CHECK(cudaStreamEndCapture(stream, &graph));
    size_t count = 0;
    CHECK(cudaGraphGetNodes(graph, nullptr, &count));
    if (count != 16)
        return 1;
    cudaGraphNode_t node;
    cudaGraphNodeType kind;
    count = 1;
    CHECK(cudaGraphGetNodes(graph, &node, &count));
    CHECK(cudaGraphNodeGetType(node, &kind));
    if (count != 1 || kind != cudaGraphNodeTypeKernel)
        return 1;
    unsigned long long flags = 0;
    if (cudaGraphInstantiate(&exec, graph, 32) != cudaErrorInvalidValue)
        return 1;
    (void)cudaGetLastError();
    CHECK(cudaGraphInstantiate(&exec, graph, cudaGraphInstantiateFlagAutoFreeOnLaunch));
    CHECK(cudaGraphExecGetFlags(exec, &flags));
    // CUDA 12.8 reports zero for this kernel-only graph on H100.
    // Compare the exact result with nvproxy, including the zero case.
    printf("runtime_graph_flags=%llu\n", flags);
    if (flags != cudaGraphInstantiateFlagAutoFreeOnLaunch &&
        !(CUDART_VERSION == 12080 && flags == 0))
        return 1;
    CHECK(cudaGraphExecDestroy(exec));
    CHECK(cudaGraphInstantiateWithFlags(&exec, graph, 0));
    CHECK(cudaGraphUpload(exec, stream));
    CHECK(cudaStreamSynchronize(stream));
    CHECK(cudaMemcpy(a, p, sizeof(a), cudaMemcpyDeviceToHost));
    for (int i = 0; i < 1024; i++)
        if (a[i] != i * i + (i < 256 ? 2001 : 0))
            return 1;
    for (int i = 0; i < 3; i++)
        CHECK(cudaGraphLaunch(exec, stream));
    CHECK(cudaStreamSynchronize(stream));
    const double replay = now();
    for (int i = 0; i < 500; i++)
        CHECK(cudaGraphLaunch(exec, stream));
    CHECK(cudaStreamSynchronize(stream));
    printf("graph_16_us=%.3f\n", (now() - replay) * 1e6 / 500);
    CHECK(cudaMemcpy(a, p, sizeof(a), cudaMemcpyDeviceToHost));
    for (int i = 0; i < 1024; i++)
        if (a[i] != i * i + (i < 256 ? 2001 + 16 * 503 : 0))
            return 1;
    CHECK(cudaGraphExecDestroy(exec));
    CHECK(cudaGraphDestroy(graph));
    if (launch_order(stream)) return 1;
    int cooperative;
    CHECK(cudaDeviceGetAttribute(&cooperative, cudaDevAttrCooperativeLaunch, 0));
    if (cooperative) {
        void *args[] = {&p};
        cudaLaunchAttribute attr = {};
        attr.id = cudaLaunchAttributeCooperative;
        attr.val.cooperative = 1;
        cudaLaunchConfig_t config = {};
        config.gridDim = dim3(2);
        config.blockDim = dim3(1);
        config.stream = stream;
        config.attrs = &attr;
        config.numAttrs = 1;
        for (int i = 0; i < 2; i++) {
            CHECK(cudaMemsetAsync(p, 0, 2 * sizeof(int), stream));
            if (i == 0)
                CHECK(cudaLaunchCooperativeKernel((const void *)exchange, dim3(2), dim3(1), args, 0,
                                                  stream));
            else
                CHECK(cudaLaunchKernelExC(&config, (const void *)exchange, args));
            CHECK(cudaStreamSynchronize(stream));
            CHECK(cudaMemcpy(a, p, 2 * sizeof(int), cudaMemcpyDeviceToHost));
            if (a[0] != 78 || a[1] != 73)
                return 1;
        }
    }
    CHECK(cudaStreamDestroy(stream));
    CHECK(cudaFree(p));
    puts("PASS");
}
