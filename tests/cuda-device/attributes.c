// Compare driver-visible capabilities before creating a CUDA context.
#include <cuda.h>
#include <stdio.h>

int main(void) {
  CUdevice device;
  if (cuInit(0) || cuDeviceGet(&device, 0))
    return 1;
  for (int id = 1; id < CU_DEVICE_ATTRIBUTE_MAX; ++id) {
    int value = 0;
    CUresult rc = cuDeviceGetAttribute(&value, (CUdevice_attribute)id, device);
    // Drivers can reject newer IDs. Only successful results define a value.
    printf("attribute %d status=%d value=%d\n", id, rc, rc ? 0 : value);
    if ((id == CU_DEVICE_ATTRIBUTE_CLOCK_RATE ||
         id == CU_DEVICE_ATTRIBUTE_MEMORY_CLOCK_RATE) &&
        (rc || value <= 0))
      return 1;
  }
  puts("device attributes passed");
  return 0;
}
