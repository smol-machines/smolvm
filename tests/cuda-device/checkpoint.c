// Exercise CUDA's in-process checkpoint API. This is not a VM snapshot.
#include <cuda.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define CUDA(call) do {                                                       \
    CUresult result = (call);                                                 \
    if (result != CUDA_SUCCESS) {                                             \
      const char *name = "unknown";                                           \
      cuGetErrorName(result, &name);                                          \
      fprintf(stderr, "%s failed: %s (%d)\n", #call, name, result);           \
      return 1;                                                               \
    }                                                                         \
  } while (0)

static const char ptx[] =
    ".version 8.0\n.target sm_80\n.address_size 64\n"
    ".visible .entry increment(.param .u64 addr) {\n"
    ".reg .b64 p; .reg .b32 x; ld.param.u64 p, [addr];\n"
    "ld.global.u32 x, [p]; add.u32 x, x, 1; st.global.u32 [p], x; ret; }\n";

int main(void) {
  const size_t bytes = 64U << 20;
  uint32_t *words = malloc(bytes);
  if (!words)
    return 1;
  CUcontext ctx;
  CUdeviceptr ptr;
  CUDA(cuInit(0));
  CUDA(cuDevicePrimaryCtxRetain(&ctx, 0));
  CUDA(cuCtxSetCurrent(ctx));
  CUDA(cuMemAlloc(&ptr, bytes));
  CUmodule module;
  CUfunction increment;
  CUDA(cuModuleLoadData(&module, ptx));
  CUDA(cuModuleGetFunction(&increment, module, "increment"));
  void *args[] = {&ptr};
  int pid = getpid();
  for (unsigned round = 1; round <= 2; round++) {
    for (size_t i = 0; i < bytes / sizeof(*words); i++)
      words[i] = (uint32_t)i * 2654435761U + round;
    CUDA(cuMemcpyHtoD(ptr, words, bytes));
    CUDA(cuCtxSynchronize());
    CUcheckpointLockArgs lock = {.timeoutMs = 3000};
    CUDA(cuCheckpointProcessLock(pid, &lock));
    CUDA(cuCheckpointProcessCheckpoint(pid, NULL));
    CUprocessState state;
    CUDA(cuCheckpointProcessGetState(pid, &state));
    if (state != CU_PROCESS_STATE_CHECKPOINTED)
      return 1;
    // R620 can omit the boost request after an idle checkpoint.
    if (round == 2)
      sleep(4);
    CUDA(cuCheckpointProcessRestore(pid, NULL));
    CUDA(cuCheckpointProcessUnlock(pid, NULL));
    CUDA(cuCheckpointProcessGetState(pid, &state));
    if (state != CU_PROCESS_STATE_RUNNING)
      return 1;
    CUDA(cuLaunchKernel(increment, 1, 1, 1, 1, 1, 1, 0, NULL, args, NULL));
    CUDA(cuCtxSynchronize());
    memset(words, 0, bytes);
    CUDA(cuMemcpyDtoH(words, ptr, bytes));
    for (size_t i = 0; i < bytes / sizeof(*words); i++) {
      if (words[i] != (uint32_t)i * 2654435761U + round + (i == 0)) {
        fprintf(stderr, "round %u mismatch at word %zu\n", round, i);
        return 1;
      }
    }
    printf("checkpoint %u restored 64 MiB\n", round);
    fflush(stdout);
  }
  CUDA(cuModuleUnload(module));
  CUDA(cuMemFree(ptr));
  CUDA(cuDevicePrimaryCtxRelease(0));
  free(words);
  return 0;
}
