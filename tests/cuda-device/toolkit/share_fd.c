// Fork before CUDA initialization. Transfer actual descriptors via SCM_RIGHTS.
#include <cuda.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHECK(call)                                                            \
  do {                                                                         \
    CUresult rc = (call);                                                      \
    if (rc) {                                                                  \
      fprintf(stderr, "%s returned %d\n", #call, rc);                          \
      return 1;                                                                \
    }                                                                          \
  } while (0)

static const CUmemAllocationHandleType kind = CU_MEM_HANDLE_TYPE_POSIX_FILE_DESCRIPTOR;
static const CUmemLocation gpu = {.type = CU_MEM_LOCATION_TYPE_DEVICE, .id = 0};
static const size_t bytes = 4U << 20;
static const uint32_t marker = 0x73564d31;

static int transfer(int sock, int *fd, CUmemPoolPtrExportData *payload, int send_fd) {
  union {
    struct cmsghdr align;
    char buf[CMSG_SPACE(sizeof(int))];
  } control = {0};
  struct iovec vec = {payload, sizeof(*payload)};
  struct msghdr msg = {.msg_iov = &vec, .msg_iovlen = 1,
                       .msg_control = control.buf, .msg_controllen = sizeof control};
  if (send_fd) {
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), fd, sizeof(int));
    return sendmsg(sock, &msg, MSG_NOSIGNAL) != sizeof(*payload);
  }
  if (recvmsg(sock, &msg, MSG_WAITALL) != sizeof(*payload) ||
      (msg.msg_flags & MSG_CTRUNC))
    return 1;
  struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
  if (!c || c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS ||
      c->cmsg_len != CMSG_LEN(sizeof(int)))
    return 1;
  memcpy(fd, CMSG_DATA(c), sizeof(int));
  return 0;
}

static int allocation(int sock, int producer) {
  CUmemAllocationProp prop = {.type = CU_MEM_ALLOCATION_TYPE_PINNED,
                              .location = gpu, .requestedHandleTypes = kind};
  CUmemAccessDesc access = {.location = gpu, .flags = CU_MEM_ACCESS_FLAGS_PROT_READWRITE};
  CUmemGenericAllocationHandle h;
  CUmemPoolPtrExportData payload = {0};
  CUdeviceptr ptr;
  int fd;
  if (producer) {
    CHECK(cuMemCreate(&h, bytes, &prop, 0));
    CHECK(cuMemExportToShareableHandle(&fd, h, kind, 0));
  } else {
    if (transfer(sock, &fd, &payload, 0))
      return 1;
    CHECK(cuMemImportFromShareableHandle(&h, (void *)(intptr_t)fd, kind));
    close(fd);
  }
  CHECK(cuMemAddressReserve(&ptr, bytes, 0, 0, 0));
  CHECK(cuMemMap(ptr, bytes, 0, h, 0));
  CHECK(cuMemSetAccess(ptr, bytes, &access, 1));
  CHECK(cuMemRelease(h));
  if (producer) {
    CHECK(cuMemsetD32(ptr, marker, bytes / 4));
    CHECK(cuCtxSynchronize());
  } else {
    uint32_t word;
    CHECK(cuMemcpyDtoH(&word, ptr + bytes - 4, 4));
    if (word != marker)
      return 1;
  }
  CHECK(cuMemUnmap(ptr, bytes));
  CHECK(cuMemAddressFree(ptr, bytes));
  // The producer has dropped both the mapping and the allocation handle.
  if (producer) {
    if (transfer(sock, &fd, &payload, 1))
      return 1;
    close(fd);
  }
  return 0;
}

static uint64_t now_ns(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

// Keep one pair of pool descriptors alive while the producer drops and
// republishes memory. Only the first pointer needs a descriptor transfer.
static int pool(int sock, int producer, const size_t *sizes, unsigned count,
                unsigned cycles) {
  const size_t stride = 32U << 20;
  CUmemPoolProps props = {.allocType = CU_MEM_ALLOCATION_TYPE_PINNED,
                          .handleTypes = kind, .location = gpu};
  CUmemPoolPtrExportData payload = {0};
  CUmemoryPool pool;
  int fd;
  if (producer) {
    CHECK(cuMemPoolCreate(&pool, &props));
    CHECK(cuMemPoolExportToShareableHandle(&fd, pool, kind, 0));
  } else {
    if (transfer(sock, &fd, &payload, 0))
      return 1;
    CHECK(cuMemPoolImportFromShareableHandle(&pool, (void *)(intptr_t)fd, kind, 0));
    close(fd);
  }
  for (unsigned round = 0; round < count * cycles; ++round) {
    const size_t length = sizes[round % count];
    const uint64_t start = now_ns();
    const uint32_t base = marker + 1024 * round;
    CUdeviceptr ptr;
    if (producer) {
      CHECK(cuMemAllocFromPoolAsync(&ptr, length, pool, 0));
      for (size_t off = 0; off < length; off += stride)
        CHECK(cuMemsetD32(ptr + off, base + off / stride, 1));
      CHECK(cuCtxSynchronize());
      CHECK(cuMemPoolExportPointer(&payload, ptr));
      if (!round) {
        if (transfer(sock, &fd, &payload, 1))
          return 1;
        close(fd);
      } else if (write(sock, &payload, sizeof payload) != sizeof payload) {
        return 1;
      }
      char ack;
      if (read(sock, &ack, 1) != 1 || ack != 'Y')
        return 1;
    } else {
      if (round && recv(sock, &payload, sizeof payload, MSG_WAITALL) != sizeof payload)
        return 1;
      CHECK(cuMemPoolImportPointer(&ptr, pool, &payload));
    }
    for (size_t off = 0; off < length; off += stride) {
      uint32_t word;
      CHECK(cuMemcpyDtoH(&word, ptr + off, 4));
      if (word != base + off / stride + producer)
        return 1;
      if (!producer)
        CHECK(cuMemsetD32(ptr + off, word + 1, 1));
    }
    CHECK(cuCtxSynchronize());
    CHECK(cuMemFree(ptr));
    if (producer) {
      CHECK(cuMemPoolTrimTo(pool, 0));
      if (round >= count)
        printf("pool_round_ns=%llu\n", (unsigned long long)(now_ns() - start));
    } else if (write(sock, "Y", 1) != 1) {
      return 1;
    }
  }
  CHECK(cuMemPoolDestroy(pool));
  return 0;
}

static int run(int sock, int producer) {
  CUcontext ctx;
  CHECK(cuInit(0));
  CHECK(cuDevicePrimaryCtxRetain(&ctx, 0));
  CHECK(cuCtxSetCurrent(ctx));
  const size_t sizes[] = {bytes, 130U << 20, 66U << 20, bytes, 130U << 20};
  if (allocation(sock, producer) || pool(sock, producer, sizes, sizeof sizes / sizeof *sizes, 21))
    return 1;
#ifdef LARGE_POOL
  const size_t large[] = {(size_t)130 << 25, bytes};
  if (pool(sock, producer, large, 2, 1))
    return 1;
#endif
  CHECK(cuDevicePrimaryCtxRelease(0));
  return 0;
}

int main(void) {
  int sockets[2], status;
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets))
    return 1;
  pid_t child = fork();
  if (child < 0)
    return 1;
  alarm(60);
  int producer = child != 0;
  int sock = sockets[producer];
  close(sockets[1 - producer]);
  int rc = run(sock, producer);
  close(sock);
  if (!child)
    _exit(rc);
  if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) || rc)
    return 1;
  puts("CUDA allocation and pool descriptor sharing passed");
  return 0;
}
