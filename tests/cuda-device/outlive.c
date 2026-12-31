// The workload ends while another process of the machine still holds GPU
// memory and a pinned host buffer. The machine must still end cleanly.
#include <cuda.h>
#include <stdio.h>
#include <unistd.h>

int main(void) {
  int ready[2];
  char done = 0;
  if (pipe(ready))
    return 1;
  pid_t child = fork();
  if (child < 0)
    return 1;
  if (!child) {
    CUdevice device;
    CUcontext context;
    CUdeviceptr memory;
    void *host;
    close(ready[0]);
    if (cuInit(0) || cuDeviceGet(&device, 0) ||
        cuDevicePrimaryCtxRetain(&context, device) ||
        cuCtxSetCurrent(context) || cuMemAlloc(&memory, 256 << 20) ||
        cuMemAllocHost(&host, 16 << 20) ||
        cuMemsetD8(memory, 7, 256 << 20) || cuCtxSynchronize() ||
        write(ready[1], "1", 1) != 1)
      _exit(1);
    for (;;)
      pause();
  }
  close(ready[1]);
  if (read(ready[0], &done, 1) != 1) {
    fputs("the GPU process did not start\n", stderr);
    return 1;
  }
  puts("left a GPU process running");
  return 0;
}
