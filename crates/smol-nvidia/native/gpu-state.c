// Move the GPU memory of every CUDA process in this container into system
// memory, or back. `machine pause` runs `save` before it stops the VM and
// `machine resume` runs `restore`. A process that was already saved by its own
// code is left alone both times.
#define _GNU_SOURCE
#include <dirent.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// The driver's checkpoint ABI, so a build host needs no CUDA headers.
enum { RUNNING, LOCKED, CHECKPOINTED };
struct lock_args {
  unsigned timeout_ms, reserved0;
  unsigned long long reserved1[7];
};
_Static_assert(sizeof(struct lock_args) == 64, "CUcheckpointLockArgs");
static int (*get_state)(int, int *);
static int (*lock_process)(int, struct lock_args *);
static int (*checkpoint)(int, void *), (*restore)(int, void *), (*unlock)(int, void *);
static int (*error_name)(int, const char **);

// Kept in the VM's memory, so it is saved and restored with the processes.
#define SAVED "/dev/shm/.smolvm-gpu-saved"
#define MAX_PROCESSES 1024

struct process {
  int pid;
  unsigned long long started;
};

static const char *text(int code) {
  const char *name = NULL;
  return !error_name(code, &name) && name ? name : "unknown CUDA error";
}

// A start time tells a process from a later one that got the same pid.
static unsigned long long start_time(int pid) {
  char path[64], line[1024];
  snprintf(path, sizeof path, "/proc/%d/stat", pid);
  FILE *f = fopen(path, "re");
  if (!f)
    return 0;
  char *end = fgets(line, sizeof line, f) ? strrchr(line, ')') : NULL;
  fclose(f);
  unsigned long long started = 0;
  if (!end || sscanf(end + 1, " %*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u"
                              " %*u %*u %*d %*d %*d %*d %*d %*d %llu", &started) != 1)
    return 0;
  return started;
}

static bool holds_gpu(int pid) {
  char dir[64], path[384], target[64];
  snprintf(dir, sizeof dir, "/proc/%d/fd", pid);
  DIR *fds = opendir(dir);
  bool found = false;
  for (struct dirent *e; fds && !found && (e = readdir(fds));) {
    snprintf(path, sizeof path, "%s/%s", dir, e->d_name);
    ssize_t n = readlink(path, target, sizeof target - 1);
    if (n > 0) {
      target[n] = 0;
      found = !strncmp(target, "/dev/nvidia", 11);
    }
  }
  if (fds)
    closedir(fds);
  return found;
}

static int put_back(struct process p) {
  int state = -1, code = get_state(p.pid, &state);
  // A process that has ended meanwhile has nothing left to restore.
  if (start_time(p.pid) != p.started)
    return 0;
  if (!code && state == CHECKPOINTED && !(code = restore(p.pid, NULL)))
    state = LOCKED;
  if (!code && state == LOCKED)
    code = unlock(p.pid, NULL);
  if (code)
    fprintf(stderr, "cannot restore the GPU memory of process %d: %s\n", p.pid, text(code));
  return code;
}

static int save_all(void) {
  static struct process saved[MAX_PROCESSES];
  unsigned count = 0;
  int failed = 0;
  DIR *proc = opendir("/proc");
  if (!proc) {
    perror("/proc");
    return 1;
  }
  for (struct dirent *e; !failed && (e = readdir(proc));) {
    int pid = atoi(e->d_name), state = -1;
    if (pid <= 0 || pid == getpid() || !holds_gpu(pid))
      continue;
    // Not a CUDA process, such as nvidia-smi. The VMM refuses the pause while
    // it holds the device.
    if (get_state(pid, &state) || state == CHECKPOINTED)
      continue;
    struct process p = {pid, start_time(pid)};
    if (state != RUNNING || count == MAX_PROCESSES) {
      fprintf(stderr, "process %d is already being checkpointed\n", pid);
      failed = 1;
      break;
    }
    // Waits for the GPU work already submitted.
    struct lock_args args = {.timeout_ms = 30000};
    int code = lock_process(pid, &args);
    if (!code) {
      saved[count++] = p;
      code = checkpoint(pid, NULL);
    }
    if (code && start_time(pid) == p.started) {
      fprintf(stderr, "cannot save the GPU memory of process %d: %s\n", pid, text(code));
      failed = 1;
    }
  }
  closedir(proc);
  if (!failed) {
    unlink(SAVED);
    int fd = open(SAVED, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    ssize_t size = count * sizeof *saved;
    if (fd < 0 || write(fd, saved, size) != size) {
      perror(SAVED);
      failed = 1;
    }
    if (fd >= 0)
      close(fd);
  }
  if (failed)
    while (count)
      put_back(saved[--count]);
  return failed;
}

static int restore_all(void) {
  static struct process saved[MAX_PROCESSES];
  int fd = open(SAVED, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0)
    return 0;
  struct stat st;
  ssize_t size = !fstat(fd, &st) && !st.st_uid ? read(fd, saved, sizeof saved) : -1;
  close(fd);
  if (size < 0 || size % sizeof *saved) {
    fputs("the list of saved GPU processes is not readable\n", stderr);
    return 1;
  }
  int failed = 0;
  for (size_t i = 0; i < size / sizeof *saved; i++)
    failed |= put_back(saved[i]);
  // Keep the list on failure, so that another resume can try again.
  if (!failed)
    unlink(SAVED);
  return !!failed;
}

int main(int argc, char **argv) {
  bool save = argc == 2 && !strcmp(argv[1], "save");
  if (!save && (argc != 2 || strcmp(argv[1], "restore"))) {
    fputs("usage: gpu-state save|restore\n", stderr);
    return 2;
  }
  void *cuda = dlopen("libcuda.so.1", RTLD_NOW);
  if (!cuda) {
    fprintf(stderr, "%s\n", dlerror());
    return 1;
  }
  struct {
    const char *name;
    void *function;
  } calls[] = {{"cuCheckpointProcessGetState", &get_state}, {"cuCheckpointProcessLock", &lock_process},
               {"cuCheckpointProcessCheckpoint", &checkpoint}, {"cuCheckpointProcessRestore", &restore},
               {"cuCheckpointProcessUnlock", &unlock}, {"cuGetErrorName", &error_name}};
  for (size_t i = 0; i < sizeof calls / sizeof *calls; i++)
    if (!(*(void **)calls[i].function = dlsym(cuda, calls[i].name))) {
      fprintf(stderr, "this NVIDIA driver has no %s\n", calls[i].name);
      return 1;
    }
  return save ? save_all() : restore_all();
}
