// Verify CUDA handles and data across two checkpoints, optionally pausing the VM.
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

// The host controls the pause test through a private, temporary mount.
static int signal_and_wait(const char *signal, const char *gate) {
  FILE *file = fopen(signal, "w");
  if (!file || fclose(file))
    return 1;
  for (int i = 0; i < 1200; i++) {
    if (!access(gate, F_OK))
      return 0;
    usleep(100000);
  }
  return 1;
}

// The operator supplies the next physical UUID in the resume signal.
// Check the source and the actual device independently through CUDA.
static int read_uuid(const char *path, CUuuid *uuid) {
  FILE *f = fopen(path, "rb");
  if (!f) return 1;
  int ok = fread(uuid->bytes, 1, 16, f) == 16 && fgetc(f) == EOF;
  fclose(f);
  return !ok;
}

int main(int argc, char **argv) {
  int pause_vm = argc == 2 && !strcmp(argv[1], "--pause");
  const size_t bytes = 64U << 20;
  uint32_t *words = malloc(bytes);
  if (!words)
    return 1;
  CUcontext ctx;
  CUdeviceptr ptr;
  CUDA(cuInit(0));
  CUcheckpointGpuPair pair = {0};
  CUuuid observed;
  if (pause_vm) {
    CUDA(cuDeviceGetUuid(&observed, 0));
    if (read_uuid("/sync/source", &pair.oldUuid) ||
        memcmp(&pair.oldUuid, &observed, sizeof observed)) return 1;
  }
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
    if (pause_vm && round == 1 && signal_and_wait("/sync/live", "/sync/save"))
      return 1;
    CUcheckpointLockArgs lock = {.timeoutMs = 3000};
    CUDA(cuCheckpointProcessLock(pid, &lock));
    CUDA(cuCheckpointProcessCheckpoint(pid, NULL));
    CUprocessState state;
    CUDA(cuCheckpointProcessGetState(pid, &state));
    if (state != CU_PROCESS_STATE_CHECKPOINTED)
      return 1;
    const char *gate = round == 1 ? "/sync/resume1" : "/sync/resume2";
    if (pause_vm && (signal_and_wait(round == 1 ? "/sync/idle1" : "/sync/idle2", gate)
                     || read_uuid(gate, &pair.newUuid)))
      return 1;
    // R620 can omit the boost request after an idle checkpoint.
    if (round == 2)
      sleep(4);
    CUcheckpointRestoreArgs remap = {.gpuPairs = &pair, .gpuPairsCount = 1};
    CUDA(cuCheckpointProcessRestore(pid, pause_vm ? &remap : NULL));
    CUDA(cuCheckpointProcessUnlock(pid, NULL));
    if (pause_vm) {
      CUDA(cuDeviceGetUuid(&observed, 0));
      if (memcmp(&observed, &pair.newUuid, sizeof observed)) return 1;
      pair.oldUuid = observed;
    }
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
  return pause_vm && signal_and_wait("/sync/pass", "/sync/done");
}
