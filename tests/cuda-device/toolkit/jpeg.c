// Exercise the GPU-assisted baseline JPEG path (interleaved scans, >50 images).
#include <cuda_runtime_api.h>
#include <nvjpeg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

#define CHECK(expr)                                                            \
  do {                                                                         \
    int code = (expr);                                                         \
    if (code) {                                                                \
      fprintf(stderr, "%s returned %d\n", #expr, code);                        \
      return 1;                                                                \
    }                                                                          \
  } while (0)

enum { batch = 64, width = 512, height = 512, bytes = 3 * width * height };
static unsigned char input[bytes], output[bytes];
static void pattern(unsigned index) {
  for (unsigned y = 0; y < height; y++)
    for (unsigned x = 0; x < width; x++) {
      unsigned char *p = input + 3 * (y * width + x);
      p[0] = (x + index * 3) % 256;
      p[1] = (y + index * 7) % 256;
      p[2] = (x + y + index * 13) % 256;
    }
}
static long us(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return t.tv_sec * 1000000L + t.tv_nsec / 1000;
}
static int run(int device) {
  cudaEvent_t begin, end;
  CHECK(cudaEventCreate(&begin));
  CHECK(cudaEventCreate(&end));
  cudaStream_t stream;
  nvjpegHandle_t handle;
  nvjpegJpegState_t state;
  nvjpegEncoderState_t encoder;
  nvjpegEncoderParams_t params;
  nvjpegImage_t images[batch] = {0};
  const unsigned char *data[batch];
  size_t lengths[batch] = {0};
  CHECK(cudaStreamCreateWithFlags(&stream, cudaStreamNonBlocking));
  CHECK(nvjpegCreateEx(device ? NVJPEG_BACKEND_GPU_HYBRID_DEVICE
                              : NVJPEG_BACKEND_GPU_HYBRID,
                       NULL, NULL, 0, &handle));
  CHECK(nvjpegJpegStateCreate(handle, &state));
  CHECK(nvjpegEncoderStateCreate(handle, &encoder, stream));
  CHECK(nvjpegEncoderParamsCreate(handle, &params, stream));
  CHECK(nvjpegEncoderParamsSetQuality(params, 90, stream));
  CHECK(nvjpegEncoderParamsSetSamplingFactors(params, NVJPEG_CSS_420, stream));
  for (unsigned i = 0; i < batch; i++) {
    pattern(i);
    images[i].pitch[0] = width * 3;
    CHECK(cudaMalloc((void **)&images[i].channel[0], bytes));
    CHECK(cudaMemcpyAsync(images[i].channel[0], input, bytes,
                          cudaMemcpyHostToDevice, stream));
    CHECK(nvjpegEncodeImage(handle, encoder, params, &images[i],
                            NVJPEG_INPUT_RGBI, width, height, stream));
    CHECK(nvjpegEncodeRetrieveBitstream(handle, encoder, NULL, &lengths[i],
                                        stream));
    CHECK(cudaStreamSynchronize(stream));
    unsigned char *jpeg = malloc(lengths[i]);
    if (!jpeg)
      return 1;
    CHECK(nvjpegEncodeRetrieveBitstream(handle, encoder, jpeg, &lengths[i],
                                        stream));
    CHECK(cudaStreamSynchronize(stream));
    if (device) {
      unsigned char *gpu;
      CHECK(cudaMalloc((void **)&gpu, lengths[i]));
      CHECK(cudaMemcpy(gpu, jpeg, lengths[i], cudaMemcpyHostToDevice));
      free(jpeg);
      data[i] = gpu;
    } else {
      data[i] = jpeg;
    }
  }
  CHECK(nvjpegDecodeBatchedInitialize(handle, state, batch, 1,
                                      NVJPEG_OUTPUT_RGBI));
  for (int r = 0; r < 11; r++) {
    for (unsigned i = 0; i < batch; i++)
      CHECK(cudaMemsetAsync(images[i].channel[0], 0, bytes, stream));
    CHECK(cudaStreamSynchronize(stream));
    int repeats = r >= 6 ? 32 : 1;
    long start = us();
    CHECK(cudaEventRecord(begin, stream));
    for (int k = 0; k < repeats; k++)
      CHECK(nvjpegDecodeBatched(handle, state, data, lengths, images, stream));
    CHECK(cudaEventRecord(end, stream));
    CHECK(cudaStreamSynchronize(stream));
    long elapsed = us() - start;
    float ms;
    CHECK(cudaEventElapsedTime(&ms, begin, end));
    printf("decode_us %s %d %d %ld stream_us %.0f\n",
           device ? "device" : "host", r, repeats, elapsed / repeats,
           ms * 1000 / repeats);
    uint64_t checksum = 0;
    for (unsigned i = 0; i < batch; i++) {
      pattern(i);
      CHECK(cudaMemcpy(output, images[i].channel[0], bytes,
                       cudaMemcpyDeviceToHost));
      uint64_t error = 0;
      for (unsigned j = 0; j < bytes; j++) {
        error += abs((int)output[j] - input[j]);
        checksum = checksum * 31 + output[j];
      }
      if (error > 5 * bytes) {
        fprintf(stderr, "image %u error %lu\n", i, error);
        return 1;
      }
    }
    printf("pixels %s %d %016lx\n", device ? "device" : "host", r, checksum);
  }
  for (int i = 0; i < batch; i++) {
    CHECK(cudaFree(images[i].channel[0]));
    if (device)
      CHECK(cudaFree((void *)data[i]));
    else
      free((void *)data[i]);
  }
  CHECK(nvjpegEncoderParamsDestroy(params));
  CHECK(nvjpegEncoderStateDestroy(encoder));
  CHECK(nvjpegJpegStateDestroy(state));
  CHECK(nvjpegDestroy(handle));
  CHECK(cudaEventDestroy(begin));
  CHECK(cudaEventDestroy(end));
  CHECK(cudaStreamDestroy(stream));
  return 0;
}
int main(void) { return run(0) || run(1); }
