// NCCL queries system settings and the local GPU even for a one-rank job.
#include <nvml.h>
#include <stdio.h>

int main(void) {
  nvmlDevice_t device;
  unsigned count;
  if (nvmlInit_v2() != NVML_SUCCESS ||
      nvmlDeviceGetCount_v2(&count) != NVML_SUCCESS || count != 1 ||
      nvmlDeviceGetHandleByIndex_v2(0, &device) != NVML_SUCCESS)
    return 1;
  nvmlSystemConfComputeSettings_t cfg = {
      .version = nvmlSystemConfComputeSettings_v1};
  nvmlReturn_t settings = nvmlSystemGetConfComputeSettings(&cfg);
  if (settings != NVML_SUCCESS) {
    fprintf(stderr, "NVML system settings failed: %s\n", nvmlErrorString(settings));
    return 1;
  }
  printf("cc_settings env=%u feature=%u debug=%u multi=%u\n", cfg.environment,
         cfg.ccFeature, cfg.devToolsMode, cfg.multiGpuMode);
  for (int i = 0; i < NVML_P2P_CAPS_INDEX_UNKNOWN; ++i) {
    nvmlGpuP2PStatus_t status;
    nvmlReturn_t rc = nvmlDeviceGetP2PStatus(device, device, i, &status);
    if (rc != NVML_SUCCESS) {
      fprintf(stderr, "GPU self query %d failed with %s\n", i, nvmlErrorString(rc));
      return 1;
    }
    printf("self_p2p index=%d status=%d\n", i, status);
  }
  return nvmlShutdown() != NVML_SUCCESS;
}
