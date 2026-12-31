#include <cuda.h>
#include <cuda_runtime_api.h>
#include <stdio.h>

#define CHECK(call)                                                            \
  do {                                                                         \
    int status = (call);                                                       \
    if (status) {                                                              \
      fprintf(stderr, "%s failed (%d)\n", #call, status);                      \
      return 1;                                                                \
    }                                                                          \
  } while (0)

int main(void) {
  cudaStream_t producer, consumer;
  cudaEvent_t ready, done, alternate_ready, alternate_done;
  unsigned char *memory;
  CHECK(cudaSetDevice(0));
  CHECK(cudaMalloc((void **)&memory, 4096));
  CHECK(cudaStreamCreateWithFlags(&producer, cudaStreamNonBlocking));
  CHECK(cudaStreamCreateWithFlags(&consumer, cudaStreamNonBlocking));
  CHECK(cudaEventCreate(&ready));
  CHECK(cudaEventCreate(&done));
  CHECK(cudaEventCreate(&alternate_ready));
  CHECK(cudaEventCreate(&alternate_done));
  for (int driver = 0; driver < 2; ++driver) {
    cudaGraph_t graph;
    cudaGraphExec_t exec;
    cudaGraphNode_t wait, record;
    CHECK(cudaGraphCreate(&graph, 0));
    if (driver) {
      CHECK(cuGraphAddEventWaitNode(&wait, graph, NULL, 0, ready));
      CHECK(cudaGraphAddEventRecordNode(&record, graph, &wait, 1, done));
    } else {
      CHECK(cudaGraphAddEventWaitNode(&wait, graph, NULL, 0, ready));
      CHECK(cuGraphAddEventRecordNode(&record, graph, &wait, 1, done));
    }
    cudaEvent_t observed = NULL;
    CHECK(cuGraphEventWaitNodeGetEvent(wait, &observed));
    if (observed != ready)
      return 6;
    CHECK(cudaGraphEventRecordNodeGetEvent(record, &observed));
    if (observed != done)
      return 7;
    CHECK(cudaGraphEventWaitNodeGetEvent(wait, &observed));
    if (observed != ready)
      return 8;
    CHECK(cuGraphEventRecordNodeGetEvent(record, &observed));
    if (observed != done)
      return 9;
    enum cudaGraphNodeType kind;
    CHECK(cudaGraphNodeGetType(wait, &kind));
    if (kind != cudaGraphNodeTypeWaitEvent)
      return 2;
    CHECK(cudaGraphNodeGetType(record, &kind));
    if (kind != cudaGraphNodeTypeEventRecord)
      return 3;
    if (driver) {
      CHECK(cuGraphEventWaitNodeSetEvent(wait, alternate_ready));
      CHECK(cuGraphEventRecordNodeSetEvent(record, alternate_done));
    } else {
      CHECK(cudaGraphEventWaitNodeSetEvent(wait, alternate_ready));
      CHECK(cudaGraphEventRecordNodeSetEvent(record, alternate_done));
    }
    CHECK(cudaGraphEventWaitNodeGetEvent(wait, &observed));
    if (observed != alternate_ready)
      return 14;
    CHECK(cuGraphEventRecordNodeGetEvent(record, &observed));
    if (observed != alternate_done)
      return 15;
#if CUDART_VERSION >= 12000
    exec = NULL;
    if (driver) {
      CUDA_GRAPH_INSTANTIATE_PARAMS p = {.flags = 0x8000, .hErrNode_out = wait};
      if (cuGraphInstantiateWithParams(&exec, graph, &p) != CUDA_ERROR_INVALID_VALUE ||
          p.hErrNode_out || p.result_out != CUDA_GRAPH_INSTANTIATE_ERROR || exec)
        return 10;
      p.flags = CUDA_GRAPH_INSTANTIATE_FLAG_UPLOAD;
      p.hUploadStream = consumer;
      CHECK(cuGraphInstantiateWithParams(&exec, graph, &p));
      if (p.result_out != CUDA_GRAPH_INSTANTIATE_SUCCESS || p.hErrNode_out)
        return 11;
    } else {
      cudaGraphInstantiateParams p = {.flags = cudaGraphInstantiateFlagUpload,
                                      .uploadStream = consumer, .errNode_out = wait};
      CHECK(cudaGraphInstantiateWithParams(&exec, graph, &p));
      if (p.result_out != cudaGraphInstantiateSuccess || p.errNode_out)
        return 12;
    }
    unsigned long long flags = 99;
    CHECK(cudaGraphExecGetFlags(exec, &flags));
    if (flags != 0)
      return 13;
#else
    CHECK(cudaGraphInstantiateWithFlags(&exec, graph, 0));
#endif
    // A handle query alone would not catch a guest-only change.
    CHECK(cudaEventRecord(alternate_ready, producer));
    CHECK(cudaGraphLaunch(exec, consumer));
    CHECK(cudaStreamSynchronize(consumer));
    float first = -1;
    CHECK(cudaEventElapsedTime(&first, alternate_ready, alternate_done));
    if (!(first >= 0))
      return 18;
    // Editing the executable doesn't change the source graph's bindings.
    if (driver) {
      CHECK(cudaGraphExecEventWaitNodeSetEvent(exec, wait, ready));
      CHECK(cudaGraphExecEventRecordNodeSetEvent(exec, record, done));
    } else {
      CHECK(cuGraphExecEventWaitNodeSetEvent(exec, wait, ready));
      CHECK(cuGraphExecEventRecordNodeSetEvent(exec, record, done));
    }
    CHECK(cuGraphEventWaitNodeGetEvent(wait, &observed));
    if (observed != alternate_ready)
      return 16;
    CHECK(cudaGraphEventRecordNodeGetEvent(record, &observed));
    if (observed != alternate_done)
      return 17;
    CHECK(cudaGraphDestroy(graph));
    for (int i = 1; i <= 3; i++) {
      CHECK(cudaMemsetAsync(memory, i, 4096, producer));
      CHECK(cudaEventRecord(ready, producer));
      CHECK(cudaGraphLaunch(exec, consumer));
      CHECK(cudaEventSynchronize(done));
      float elapsed = -1;
      CHECK(cudaEventElapsedTime(&elapsed, ready, done));
      if (!(elapsed >= 0))
        return 4;
      unsigned char bytes[4096];
      CHECK(cudaMemcpy(bytes, memory, 4096, cudaMemcpyDeviceToHost));
      for (size_t j = 0; j < sizeof(bytes); j++)
        if (bytes[j] != i)
          return 5;
    }
    CHECK(cudaGraphExecDestroy(exec));
  }
  CHECK(cudaEventDestroy(alternate_done));
  CHECK(cudaEventDestroy(alternate_ready));
  CHECK(cudaEventDestroy(done));
  CHECK(cudaEventDestroy(ready));
  CHECK(cudaStreamDestroy(consumer));
  CHECK(cudaStreamDestroy(producer));
  CHECK(cudaFree(memory));
  puts("graph event ordering verified");
  return 0;
}
