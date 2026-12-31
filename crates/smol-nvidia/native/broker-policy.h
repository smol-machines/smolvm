// Host process confinement for the dedicated Linux x86-64 test broker.
// This restricts the broker process. GPU command buffers still require trust.
#pragma once
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/syscall.h>
#include <unistd.h>

// Ubuntu 22.04 can run a newer kernel with pre-ABI-3 userspace headers.
// Use the kernel UAPI values and still require ABI 3 at runtime.
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif

static int restrict_files(const char *gpu, unsigned gpu_minor) {
  // Require ABI 3 so truncation is mediated too. Device commands are
  // checked separately by the broker's typed request handlers.
  int abi = syscall(SYS_landlock_create_ruleset, NULL, 0,
                    LANDLOCK_CREATE_RULESET_VERSION);
  if (abi < 3) {
    if (abi >= 0)
      errno = ENOTSUP;
    return -1;
  }
  struct landlock_ruleset_attr rules = {
      .handled_access_fs =
          LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
          LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
          LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
          LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
          LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
          LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
          LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_REFER |
          LANDLOCK_ACCESS_FS_TRUNCATE};
  int fd = syscall(SYS_landlock_create_ruleset, &rules, sizeof rules, 0);
  if (fd < 0)
    return -1;
  const char *const nodes[] = {"/dev/nvidiactl", gpu,
                               "/dev/nvidia-uvm"};
  int rc = -1;
  for (size_t i = 0; i < sizeof nodes / sizeof *nodes; i++) {
    int node = open(nodes[i], O_PATH | O_CLOEXEC | O_NOFOLLOW);
    if (node < 0)
      goto out;
    struct stat st;
    struct landlock_path_beneath_attr rule = {
        .allowed_access =
            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_WRITE_FILE,
        .parent_fd = node,
    };
    int ok = fstat(node, &st) == 0 && S_ISCHR(st.st_mode) &&
             (nodes[i] != gpu ||
              (major(st.st_rdev) == 195 && minor(st.st_rdev) == gpu_minor)) &&
             syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH,
                     &rule, 0) == 0;
    close(node);
    if (!ok)
      goto out;
  }
  rc = syscall(SYS_landlock_restrict_self, fd, 0);
out:
  close(fd);
  return rc;
}

static int restrict_broker(const char *gpu, unsigned gpu_minor) {
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
      prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) || restrict_files(gpu, gpu_minor))
    return -1;
  // Listeners already exist. Permit servicing them and passing descriptors
  // to the VMM, but no new sockets, process creation, or program execution.
#define ALLOW(name)                                                            \
  BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_##name, 0, 1),                       \
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
  struct sock_filter filter[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
      ALLOW(poll),
      ALLOW(epoll_ctl),
      ALLOW(epoll_wait),
      ALLOW(read),
      ALLOW(write),
      ALLOW(ioctl),
      ALLOW(recvfrom),
      ALLOW(sendto),
      ALLOW(sendmsg),
      ALLOW(accept),
      ALLOW(setsockopt),
      ALLOW(eventfd2),
      ALLOW(openat),
      ALLOW(close),
      ALLOW(memfd_create),
      ALLOW(ftruncate),
      ALLOW(fcntl),
      ALLOW(munmap),
      ALLOW(brk),
      ALLOW(madvise),
      ALLOW(futex),
      ALLOW(clock_gettime),
      ALLOW(rt_sigreturn),
      ALLOW(exit),
      ALLOW(exit_group),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_mmap, 0, 3),
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
               offsetof(struct seccomp_data, args[2])),
      BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, PROT_EXEC, 1, 0),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
      BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
  };
#undef ALLOW
  struct sock_fprog program = {.len = sizeof filter / sizeof *filter,
                               .filter = filter};
  return syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program);
}
