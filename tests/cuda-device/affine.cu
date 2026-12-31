// Exact arithmetic for the same compiled kernel on all three paths.
extern "C" __global__ void affine(unsigned *values) {
    unsigned i = blockIdx.x * blockDim.x + threadIdx.x;
    values[i] = values[i] * 3u + i;
}
