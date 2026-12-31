// Allocation and release inside a captured graph share device counters
// between the Driver and Runtime.
#include <cuda.h>
#include <cuda_runtime_api.h>
#include <stdio.h>

#define CHECK(expr)                                                            \
  do {                                                                         \
    int status = (expr);                                                       \
    if (status) {                                                              \
      fprintf(stderr, "%s failed %d\n", #expr, status);                        \
      return 1;                                                                \
    }                                                                          \
  } while (0)
int main(void) {
  cudaGraph_t graph;
  cudaGraphExec_t exec;
  cudaStream_t stream;
  void *data;
  size_t size = 8u << 20;
  CHECK(cudaSetDevice(0));
  CHECK(cudaStreamCreateWithFlags(&stream, cudaStreamNonBlocking));
  CHECK(cudaStreamBeginCapture(stream, cudaStreamCaptureModeGlobal));
  CHECK(cudaMallocAsync(&data, size, stream));
  CHECK(cudaMemsetAsync(data, 17, size, stream));
  CHECK(cudaFreeAsync(data, stream));
  CHECK(cudaStreamEndCapture(stream, &graph));
  CHECK(cudaGraphInstantiate(&exec, graph, 0));
  CHECK(cudaGraphLaunch(exec, stream));
  CHECK(cudaStreamSynchronize(stream));
  for (int attr = 0; attr < 4; ++attr) {
    unsigned long long drv = 0, rt = 0;
    CHECK(cuDeviceGetGraphMemAttribute(0, (CUgraphMem_attribute)attr, &drv));
    CHECK(cudaDeviceGetGraphMemAttribute(
        0, (enum cudaGraphMemAttributeType)attr, &rt));
    printf("attr=%d driver=%llu runtime=%llu\n", attr, drv, rt);
    if (drv != rt || (attr % 2 && rt < size))
      return 2;
  }
  CHECK(cudaGraphExecDestroy(exec));
  CHECK(cudaGraphDestroy(graph));
  CHECK(cudaStreamDestroy(stream));
  CHECK(cudaDeviceGraphMemTrim(0));
  CHECK(cuDeviceGraphMemTrim(0));
  unsigned long long zero = 0;
  CHECK(
      cuDeviceSetGraphMemAttribute(0, CU_GRAPH_MEM_ATTR_USED_MEM_HIGH, &zero));
  CHECK(cudaDeviceSetGraphMemAttribute(0, cudaGraphMemAttrReservedMemHigh,
                                       &zero));
  for (int attr = 1; attr < 4; attr += 2) {
    unsigned long long current = 1, high = 2;
    CHECK(cuDeviceGetGraphMemAttribute(0, (CUgraphMem_attribute)(attr - 1),
                                       &current));
    CHECK(cudaDeviceGetGraphMemAttribute(
        0, (enum cudaGraphMemAttributeType)attr, &high));
    if (current != high)
      return 3;
  }
  // The address is returned by node creation, before a launch has
  // materialized the allocation. Only use it in dependent graph nodes.
  CHECK(cudaMalloc(&data, 4096));
  CHECK(cudaStreamCreateWithFlags(&stream, cudaStreamNonBlocking));
  for (int driver = 0; driver < 2; driver++) {
    cudaGraphNode_t alloc, fill, copy, release;
    CHECK(cudaGraphCreate(&graph, 0));
    void *address;
    if (driver) {
      CUDA_MEM_ALLOC_NODE_PARAMS params = {0};
      params.poolProps.allocType = CU_MEM_ALLOCATION_TYPE_PINNED;
      params.poolProps.location.type = CU_MEM_LOCATION_TYPE_DEVICE;
      params.bytesize = 4096;
      CHECK(cuGraphAddMemAllocNode(&alloc, graph, NULL, 0, &params));
      address = (void *)params.dptr;
    } else {
      struct cudaMemAllocNodeParams params = {0};
      params.poolProps.allocType = cudaMemAllocationTypePinned;
      params.poolProps.location.type = cudaMemLocationTypeDevice;
      params.bytesize = 4096;
      CHECK(cudaGraphAddMemAllocNode(&alloc, graph, NULL, 0, &params));
      address = params.dptr;
    }
    if (!address)
      return 4;
    struct cudaMemsetParams set = {0};
    set.dst = address;
    set.value = 41 + driver;
    set.width = 4096;
    set.height = set.elementSize = 1;
    CHECK(cudaGraphAddMemsetNode(&fill, graph, &alloc, 1, &set));
    CHECK(cudaGraphAddMemcpyNode1D(&copy, graph, &fill, 1, data, address, 4096,
                                   cudaMemcpyDeviceToDevice));
    if (driver) {
      CHECK(cudaGraphAddMemFreeNode(&release, graph, &copy, 1, address));
    } else {
      CHECK(cuGraphAddMemFreeNode(&release, graph, &copy, 1,
                                  (CUdeviceptr)address));
    }
    CUDA_MEM_ALLOC_NODE_PARAMS drv = {0};
    struct cudaMemAllocNodeParams rt = {0};
    CHECK(cuGraphMemAllocNodeGetParams(alloc, &drv));
    CHECK(cudaGraphMemAllocNodeGetParams(alloc, &rt));
    if (rt.dptr != address || drv.dptr != (CUdeviceptr)address ||
        rt.bytesize != 4096 || drv.bytesize != 4096 ||
        rt.poolProps.location.id || drv.poolProps.location.id ||
        rt.accessDescCount || drv.accessDescCount)
      return 6;
    CUdeviceptr freed = 0;
    void *rt_freed = NULL;
    CHECK(cuGraphMemFreeNodeGetParams(release, &freed));
    CHECK(cudaGraphMemFreeNodeGetParams(release, &rt_freed));
    if (freed != (CUdeviceptr)address || rt_freed != address)
      return 7;
    CHECK(cudaGraphInstantiate(&exec, graph, 0));
    CHECK(cudaGraphDestroy(graph));
    for (int pass = 0; pass < 2; pass++) {
      unsigned char result[4096];
      CHECK(cudaMemsetAsync(data, 0, sizeof(result), stream));
      CHECK(cudaGraphLaunch(exec, stream));
      CHECK(cudaStreamSynchronize(stream));
      CHECK(cudaMemcpy(result, data, sizeof(result), cudaMemcpyDeviceToHost));
      for (int i = 0; i < sizeof(result); i++)
        if (result[i] != set.value)
          return 5;
    }
    CHECK(cudaGraphExecDestroy(exec));
  }
  CHECK(cudaStreamDestroy(stream));
  CHECK(cudaFree(data));
  puts("graph memory OK");
  return 0;
}
