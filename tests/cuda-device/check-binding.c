// Exercise the private broker state machine with synthetic sessions and no GPU.
#define main broker_main
#include "broker.c"
#undef main
#include <assert.h>

static void check_gpu_assignment(void) {
  // The card table index, device instance, and /dev/nvidiaN need not agree.
  struct card cards[32] = {
      [0] = {.valid = 1, .vendor = 0x10de, .id = 10, .minor = 0},
      [7] = {.valid = 1, .vendor = 0x10de, .id = 42, .minor = 3}};
  assert(bind_card(cards, 43, 2, 0) < 0);
  assert(bind_card(cards, 42, 32, 0) < 0);
  assert(bind_card(cards, 42, 2, 1) < 0);
  cards[1] = cards[7];
  assert(bind_card(cards, 42, 2, 0) < 0);
  cards[1].id = 99;
  assert(bind_card(cards, 42, 2, 0) < 0);
  cards[1].valid = 0;
  assert(!bind_card(cards, 42, 2, 0));
  assert(assigned.instance == 2 && !strcmp(assigned.node, "/dev/nvidia3"));

  uint32_t ids[96] = {10, 42, 99, [32] = 123, [64] = 1, 2, 3};
  filter_ids(ids, true);
  assert(ids[0] == 42 && ids[64] == 2);
  for (int i = 1; i < 64; ++i)
    assert(ids[i] == UINT32_MAX);
  for (int i = 65; i < 96; ++i)
    assert(!ids[i]);
  ids[0] = 10;
  filter_ids(ids, false);
  assert(ids[0] == UINT32_MAX);

  uint32_t active[769] = {2, 10, 0, 1, 42, UINT32_MAX, UINT32_MAX};
  uint32_t reply[4] = {0};
  assert(!active_device(active, reply) && reply[0] == 1 && reply[1] == 42);
  memset(reply, 0, sizeof reply);
  active[5] = 1;
  assert(active_device(active, reply) < 0);
  active[0] = 257;
  assert(active_device(active, reply) < 0);
  uint32_t info[8] = {42, 0, 2, 0, 0, 0, 7, 0};
  assert(!guest_instances(info, info + 6) && !info[2] && !info[6]);
  assert(guest_instances(info, info + 6) < 0);
  memset(&assigned, 0, sizeof assigned);
}

// The last slot can invalidate a whole batch. Check this over the actual
// socket framing, before any RM operation or allocation accounting change.
static void check_descriptor_batch(void) {
  struct session receiver = {.id = 3, .root = 4, .ctl = -1};
  receiver.handles[DEVICE_SLOT] = 5;
  receiver.objects = calloc(1, sizeof(*receiver.objects));
  assert(receiver.objects);
  struct session *file = &sessions[0];
  assert(!opened && !file->share);
  opened = 1;
  file->share_id = 7;
  file->share = calloc(1, sizeof(*file->share) + 2 * sizeof(struct share_entry));
  assert(file->share);
  file->share->capacity = 2;
  struct allocation a = {.refs = 1, .bytes = LOCAL_BYTES};
  file->share->entries[0].backing = &a;
  file->share->entries[1].backing = &a;
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  uint32_t next = 9;
  struct share_request q = {.id = 7, .op = SHARE_RECEIVE, .count = 2};
  for (int i = 0; i < 5; ++i) {
    uint16_t slots[] = {1, 2};
    if (i == 0) slots[1] = slots[0];
    if (i == 1) slots[1] = PIN_FIRST;
    if (i == 2) q.index = 1;
    if (i == 3) file->share->entries[1].backing = NULL;
    if (i == 4) live_handles = PIN_FIRST - 1;
    assert(write(pair[0], (char *)&q + 1, sizeof q - 1) == sizeof q - 1);
    assert(write(pair[0], slots, sizeof slots) == sizeof slots);
    assert(!share_request(&receiver, pair[1], false, &next));
    struct share_reply reply[2];
    assert(recv(pair[0], reply, sizeof reply, MSG_WAITALL) == sizeof reply);
    assert(reply[0].status == (i == 4 ? RM_NO_MEMORY : 0x56));
    assert(!reply[1].bytes && !reply[1].value && !receiver.objects->local[1]);
    assert(!receiver.objects->backing[1] && a.refs == 1);
    q.index = 0;
    file->share->entries[1].backing = &a;
    live_handles = 0;
  }
  q.count = SHARE_IMPORT_MAX + 1;
  assert(write(pair[0], (char *)&q + 1, sizeof q - 1) == sizeof q - 1);
  assert(share_request(&receiver, pair[1], false, &next) == -1);
  close(pair[0]);
  close(pair[1]);
  free(file->share);
  *file = (struct session){0};
  opened = 0;
  clear_local(&receiver);
}

static void check_descriptor_lifetime(void) {
  struct session source = {.id = 8}, file = {0}, receiver = {0};
  source.objects = calloc(1, sizeof(*source.objects));
  receiver.objects = calloc(1, sizeof(*receiver.objects));
  assert(source.objects && receiver.objects);
  source.objects->bytes[0] = LOCAL_BYTES;
  source.objects->local[0] = 1;
  retain_allocation(&source, 0, NULL);
  uint16_t slot = 0;
  struct share_request q = {.capacity = 65535, .count = 1};
  assert(publish_share(&source, &file, &q, &slot));
  q.capacity = 1;
  source.objects->imported[0] = true;
  assert(publish_share(&source, &file, &q, &slot));
  source.objects->imported[0] = false;
  assert(!file.share && live_handles == 1);
  // A bad final source slot must leave the descriptor unpublished.
  uint16_t slots[2] = {0, 1};
  struct share_request batch = {.capacity = 384, .index = 383, .count = 2};
  assert(publish_share(&source, &file, &batch, slots) == 0x56);
  batch.index = 382;
  assert(publish_share(&source, &file, &batch, slots) == 0x56);
  assert(!file.share && live_handles == 1);

  // Model a successful export without requiring a host driver.
  file.share = calloc(1, sizeof(*file.share) + sizeof(struct share_entry));
  assert(file.share);
  file.share->capacity = 1;
  file.share->owner = source.id;
  q.capacity = 0;
  q.index = 1;
  assert(publish_share(&source, &file, &q, &slot));
  q.index = 0;
  source.id++;
  assert(publish_share(&source, &file, &q, &slot));
  source.id--;
  struct allocation *a = source.objects->backing[0];
  hold_allocation(a);
  file.share->entries[0].backing = a;
  assert(publish_share(&source, &file, &q, &slot));
  clear_local(&source);
  assert(live_handles == 1 && live_bytes == LOCAL_BYTES);
  retain_allocation(&receiver, 0, a);
  release_share(&file);
  assert(!file.share && live_handles == 1 && live_bytes == LOCAL_BYTES);
  clear_local(&receiver);
  assert(!live_handles && !live_bytes);
}

static struct share_reply compare_handles(struct session *s, uint16_t a, uint16_t b) {
  struct share_request q = {.op = SHARE_COMPARE, .slot = a, .index = b};
  struct share_reply result;
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  assert(write(pair[0], (const char *)&q + 1, sizeof q - 1) == sizeof q - 1);
  assert(!share_request(s, pair[1], false, NULL));
  assert(recv(pair[0], &result, sizeof result, MSG_WAITALL) == sizeof result);
  close(pair[0]);
  close(pair[1]);
  return result;
}

static void check_pool_reuse(void) {
  struct session owner = {.id = 7, .ctl = -1}, reader = {.root = 8}, file = {0};
  owner.objects = calloc(1, sizeof(*owner.objects));
  reader.objects = calloc(1, sizeof(*reader.objects));
  file.share = calloc(1, sizeof(*file.share) + 2 * sizeof(struct share_entry));
  assert(owner.objects && reader.objects && file.share);
  file.share->owner = owner.id;
  file.share->capacity = 2;
  struct share_entry *entry = file.share->entries;
  for (unsigned i = 0; i < 2; i++) {
    owner.objects->bytes[i] = LOCAL_BYTES;
    owner.objects->local[i] = 10 + i;
    owner.objects->pooled[i] = true;
    retain_allocation(&owner, i, NULL);
  }
  struct allocation *old = owner.objects->backing[1];
  struct allocation *next = owner.objects->backing[0];
  set_share_entry(entry, old, true);
  set_share_entry(entry, old, true);
  assert(old->refs == 2 && live_handles == 3);
  retain_allocation(&reader, 0, old);
  retain_allocation(&reader, 1, old);
  struct share_reply same = compare_handles(&reader, 0, 1);
  assert(!same.status && same.value);
  assert(compare_handles(&reader, 0, PIN_FIRST).status);
  assert(compare_handles(&reader, 0, 2).status);
  struct share_request q = {.count = 1};
  uint16_t slot = 0;
  // The producer still holds the original object.
  errno = 0;
  assert(publish_share(&owner, &file, &q, &slot) == 0x56);
  assert(!errno);
  drop_allocation(&owner, 1);
  owner.objects->local[1] = 0;
  // The driver call fails on the synthetic descriptor. Preserve the prior
  // descriptor reference, then simulate the successful replacement.
  assert(publish_share(&owner, &file, &q, &slot));
  assert(errno == EBADF);
  assert(entry->backing == old && old->refs == 3);
  set_share_entry(entry, next, true);
  assert(old->refs == 2 && next->refs == 2 && live_handles == 4);
  retain_allocation(&reader, 2, next);
  struct share_reply distinct = compare_handles(&reader, 0, 2);
  assert(!distinct.status && !distinct.value);
  release_share(&file);
  clear_local(&owner);
  assert(live_bytes == 2 * LOCAL_BYTES && live_handles == 3);
  drop_allocation(&reader, 0);
  assert(live_bytes == 2 * LOCAL_BYTES);
  drop_allocation(&reader, 1);
  assert(live_bytes == LOCAL_BYTES);
  clear_local(&reader);
  assert(!live_bytes && !live_handles);
}

static void check_reservations(void) {
  assert(!opened && !live_bytes && !live_handles);
  opened = GPU_WORKERS;
  struct session *first = &sessions[0];
  assert(!reservation_fits(first, 0));
  assert(!reservation_fits(first, UINT64_MAX));
  assert(reservation_fits(first, MAX_RESERVATION_BYTES));
  first->reserved_bytes = MAX_RESERVATION_BYTES - 4096;
  assert(reservation_fits(first, 4096));
  assert(!reservation_fits(first, 8192));
  first->reserved_bytes = 0;
  for (int i = 0; i < opened; ++i) {
    assert(reservation_fits(&sessions[i], WORKER_LOW_STRIDE));
    sessions[i].reserved_bytes = WORKER_LOW_STRIDE;
  }
  assert(!reservation_fits(first, 4096));
  sessions[opened - 1].reserved_bytes -= 4096;
  assert(reservation_fits(first, 4096));
  assert(!reservation_fits(first, 8192));
  for (int i = 0; i < opened; ++i)
    sessions[i].reserved_bytes = 0;
  opened = 0;
  assert(!live_bytes && !live_handles);
}

static void check_wide_budget(void) {
  const uint64_t gib = 1ULL << 30;
  assert(MAX_DEVICE_BYTES == 256 * gib && device_limit == DEFAULT_DEVICE_BYTES);
  struct session owner = {.root = 1};
  owner.handles[DEVICE_SLOT] = 2;
  owner.objects = calloc(1, sizeof(*owner.objects));
  assert(owner.objects);
  device_limit = 80 * gib;
  owner.objects->bytes[0] = 63 * gib;
  retain_allocation(&owner, 0, NULL);
  assert(device_free() == 17 * gib && device_capacity(17 * gib));
  assert(framebuffer_value(0x07, 96 << 20) == 80 << 20);
  assert(framebuffer_value(0x07, 48 << 20) == 48 << 20);
  assert(framebuffer_value(0x16, 96 << 20) == 17 << 20);

  // The high word and the final byte both matter to the rounded quota.
  uint64_t bytes = 17 * gib + 1;
  uint8_t request[11] = {ALLOC_LOCAL, 1};
  memcpy(request + 3, &bytes, sizeof bytes);
  uint32_t result[7] = {0};
  assert(!memory_call(&owner, request, result) && result[0] == RM_NO_MEMORY);
  assert(device_free() == 17 * gib && live_handles == 1);
  clear_local(&owner);
  assert(!live_handles && !live_bytes && device_free() == device_limit);
  device_limit = DEFAULT_DEVICE_BYTES;
}

static void check_device_handles(void) {
  struct session *owner = &sessions[0], *importer = &sessions[1];
  // One physical allocation, many references. Alias exhaustion must not
  // charge extra bytes or release the backing while an importer is alive.
  assert(PIN_FIRST == 8192);
  assert(device_capacity(LOCAL_BYTES));
  owner->objects = calloc(1, sizeof(*owner->objects));
  importer->objects = calloc(1, sizeof(*importer->objects));
  assert(owner->objects && importer->objects);
  owner->objects->bytes[0] = LOCAL_BYTES;
  retain_allocation(owner, 0, NULL);
  for (unsigned i = 0; i < PIN_FIRST - 1; ++i) {
    assert(device_capacity(0));
    retain_allocation(importer, i, owner->objects->backing[0]);
  }
  assert(!device_capacity(0) && live_bytes == LOCAL_BYTES);
  // Releasing a device drops its table while imported references survive.
  clear_local(owner);
  assert(!owner->objects);
  assert(device_capacity(0) && live_bytes == LOCAL_BYTES);
  assert(!device_capacity(device_limit));
  drop_allocation(importer, 0);
  assert(live_handles == PIN_FIRST - 2 && live_bytes == LOCAL_BYTES);
  clear_local(importer);
  assert(!importer->objects);
  assert(!live_handles && !live_bytes && device_capacity(device_limit));
  clear_local(owner);
  clear_local(importer);
}

static void check_diagnostic_owner(void) {
  struct session *s = &sessions[0];
  *s = (struct session){.hello_bytes = sizeof smolnv_hello, .root = 1, .ctl = -1};
  s->handles[SUBDEVICE_SLOT] = 2;
  // Another session owns a diagnostic object. Its handle cannot be borrowed.
  sessions[1].handles[DIAG_SLOT] = 3;
  size_t i = 0;
  while (i < sizeof monitoring / sizeof *monitoring &&
         monitoring[i].cmd != VERIFY_INFOROM_CMD)
    i++;
  assert(i < sizeof monitoring / sizeof *monitoring);
  unsigned char request[] = {MONITOR_TAG, (unsigned char)i};
  uint32_t next = 100;
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  assert(write(pair[0], request, sizeof request) == sizeof request);
  assert(answer(s, pair[1], &next) == -1);
  close(pair[0]);
  close(pair[1]);
}

static void check_poll_turn(void) {
  struct pollfd fds[WATCHES + 1];
  for (int i = 0; i <= WATCHES; ++i)
    fds[i] = (struct pollfd){.fd = -1, .events = POLLIN};
  int watch = eventfd(0, EFD_NONBLOCK), listener = eventfd(0, EFD_NONBLOCK);
  assert(watch >= 0 && listener >= 0);
  fds[WATCHES].fd = watch;
  fds[LISTENER].fd = listener;
  struct poll_turn turn = {.fds = fds, .count = WATCHES + 1};
  assert(can_continue(&turn));
  assert(!eventfd_write(watch, 1) && !eventfd_write(listener, 1));
  assert(!can_continue(&turn));
  // Simulate a driver that consumes the edge during poll. A second
  // poll would report only the listener and strand the CUDA callback.
  eventfd_t value;
  assert(!eventfd_read(watch, &value) && value == 1);
  assert(!can_continue(&turn));
  assert(next_ready(&turn) == 2);
  assert(fds[WATCHES].revents == POLLIN && fds[LISTENER].revents == POLLIN);
  turn.count = 0; // A mixed turn still has a pending accept.
  assert(!can_continue(&turn) && !turn.ready && fds[LISTENER].revents == POLLIN);
  turn.count = WATCHES + 1;
  assert(next_ready(&turn) == 1 && !fds[WATCHES].revents);
  close(watch);
  close(listener);
}

static void check_watcher(void) {
  struct session *watch = &sessions[0], *owner = &sessions[1];
  opened = 2;
  *watch = (struct session){.hello_bytes = sizeof smolnv_hello};
  *owner = (struct session){.id = 99, .events = {[2] = true}};
  owner->devices[2] = 43;
  int f[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, f));
  unsigned char request[6] = {WATCH_EVENT, 2}, ok;
  memcpy(request + 2, &owner->id, sizeof owner->id);
  assert(write(f[0], request, sizeof request) == sizeof request);
  uint32_t next = 100;
  assert(!answer(watch, f[1], &next));
  assert(read(f[0], &ok, 1) == 1 && ok == 1);
  assert(event_fd(watch) == 42);
  struct pollfd events[3], *by_slot[3];
  opened = 3;
  sessions[2] = *watch;
  assert(collect_watches(events, by_slot) == 2);
  assert(by_slot[0] == events && !by_slot[1] && by_slot[2] == events + 1);
  assert(by_slot[2]->fd == 42 && by_slot[2]->events == (POLLIN | POLLPRI));
  watch->pending = true;
  assert(event_fd(watch) == -1);
  assert(collect_watches(events, by_slot) == 1);
  assert(!by_slot[0] && !by_slot[1] && by_slot[2] == events);
  sessions[2] = (struct session){0};
  unsigned char ack = ACK_EVENT;
  assert(write(f[0], &ack, 1) == 1);
  assert(!answer(watch, f[1], &next));
  assert(event_fd(watch) == 42);
  assert(collect_watches(events, by_slot) == 1);
  assert(by_slot[0] == events && !by_slot[2]);
  owner->events[2] = false;
  assert(event_fd(watch) == -1);
  owner->devices[2] = 52;
  owner->events[2] = true;
  assert(event_fd(watch) == 51);
  // Even the same device slot and descriptor cannot revive a stale client.
  owner->id = next;
  assert(event_fd(watch) == -1);
  assert(!collect_watches(events, by_slot));
  assert(!by_slot[0] && !by_slot[1] && !by_slot[2]);
  opened = 2;
  close(f[0]);
  close(f[1]);
}

static int confirm_pair(struct session *owner, uint64_t id) {
  int f[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, f));
  unsigned char tag = MEMORY_PAIR, ok = 255;
  assert(write(f[0], &tag, 1) == 1);
  assert(write(f[0], &id, 8) == 8);
  uint32_t next = 0;
  assert(!answer(owner, f[1], &next));
  assert(read(f[0], &ok, 1) == 1);
  close(f[0]);
  close(f[1]);
  return ok;
}

static void check_context_selectors(void) {
  uint16_t bad[][2] = {
      {CLOSE_GPU, GPU_FDS}, {SYSTEM_CHECK, GPU_CONTEXTS},
      {GROUP_CONFIG_TAG, GPU_CONTEXTS}, {EXCEPTION_MASK_TAG, GPU_CONTEXTS},
      {rm_classes[GROUP_SLOT].alloc, GPU_CONTEXTS},
      {rm_classes[CHANNEL_SLOT].release, CHANNEL_COUNT},
      {MAP_USER_SUBDEVICE, WINDOW_COUNT}, {SCHEDULE_ON, SLOT_COUNT}, {PREEMPT_TAG, context_slot(3, CONTEXT_SLOT)},
  };
  for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; i++) {
    struct session s = {.ctl = -1, .root = 1, .hello_bytes = sizeof smolnv_hello};
    int f[2];
    uint32_t next = 0;
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, f));
    uint8_t msg[] = {bad[i][0], bad[i][1], bad[i][1] >> 8};
    assert(write(f[0], msg, sizeof msg) == sizeof msg);
    assert(!shutdown(f[0], SHUT_WR));
    assert(answer(&s, f[1], &next) < 0);
    close(f[0]);
    close(f[1]);
  }
}

static void check_channel_candidates(void) {
  assert(!opened);
  struct submission batch = {0};
  struct session *s = &sessions[0];
  opened = 1;
  assert(!notify_channel(1, &batch) && candidates_valid);
  uint32_t next = 0;
  assert(answer(s, -1, &next) < 0 && !candidates_valid);
  // Simulate a validated notification batch with an ordinary RAM doorbell.
  uint32_t doorbell[CHANNEL_NOTIFY_OFFSET / 4 + 1] = {0};
  opened = 3;
  *s = (struct session){.id = 1, .root = 2, .ctl = -1};
  s->windows = calloc(WINDOW_COUNT, sizeof(*s->windows));
  assert(s->windows);
  s->windows[LOCAL_INDEX].installed = true;
  s->windows[1].unmap.object = s->handles[BAR1_SLOT] = 3;
  s->windows[1].unmap.client = s->root;
  s->windows[1].user_ptr = doorbell;
  s->issued[0] = s->scheduled[GROUP_SLOT] = true;
  s->issued_end = 1;
  s->tokens[0] = 4;
  s->handles[GROUP_SLOT] = 5;
  s->handles[CHANNEL_SLOT] = 6;
  s->handles[CHANNEL_SLOT + 1] = 7;
  s->windows[memory_window(NOTIFY_SLOT)].installed = true;
  struct session *binding = &sessions[1];
  binding->binding = s->id;
  binding->registrations[0].root = s->root;
  binding->registrations[0].channel = s->handles[CHANNEL_SLOT];
  batch = (struct submission){s, 4, 1, UINT64_MAX};
  assert(notify_channel(4, &batch) && candidates_valid);
  assert(doorbell[CHANNEL_NOTIFY_OFFSET / 4] == 4);
  s->scheduled[GROUP_SLOT] = false;
  assert(!notify_channel(4, &batch));
  s->scheduled[GROUP_SLOT] = true;
  binding->registrations[0].channel++;
  assert(!notify_channel(4, &batch));
  binding->registrations[0].channel--;
  // A second context cannot reuse another context's notifier or binding.
  int k = CHANNEL_COUNT - CONTEXT_CHANNELS;
  int group = group_for(k), slot = channel_slot(k);
  s->issued[k] = s->scheduled[group] = true;
  s->issued_end = k + 1;
  s->tokens[k] = 4;
  s->handles[group] = 8;
  s->handles[slot] = 9;
  s->handles[slot + 1] = 10;
  binding->registrations[k].root = s->root;
  binding->registrations[k].channel = 9;
  s->windows[local_index(GPU_CONTEXTS - 1)].installed = true;
  s->scheduled[GROUP_SLOT] = false;
  assert(!notify_channel(4, &batch));
  s->windows[memory_window(notifier_buffer(k))].installed = true;
  s->scheduled[GROUP_SLOT] = true;
  assert(!notify_channel(4, &batch)); // Ambiguous live token.
  s->windows[LOCAL_INDEX].installed = false;
  assert(notify_channel(4, &batch));
  s->windows[LOCAL_INDEX].installed = true;
  s->issued[k] = false;
  // After a control request, a newly added duplicate must be visible.
  assert(answer(&sessions[2], -1, &next) < 0 && !candidates_valid);
  sessions[2] = *binding;
  assert(!notify_channel(4, &batch) && candidates_valid);
  assert(s->notifications == 2);
  // Two roots with identical local handles and distinct UVM bindings.
  // Force a mask collision, then change the other token after a control turn.
  assert(answer(&sessions[2], -1, &next) < 0 && !candidates_valid);
  opened = 4;
  sessions[2] = *s;
  sessions[2].id = 3;
  sessions[3] = *binding;
  sessions[3].binding = 3;
  const uint32_t collision = 93;
  assert(token_bit(collision) == token_bit(4));
  assert(token_bit(5) != token_bit(4));
  sessions[2].tokens[0] = collision;
  assert(notify_channel(4, &batch));
  batch = (struct submission){&sessions[2], collision, 1, UINT64_MAX};
  assert(notify_channel(collision, &batch));
  assert(doorbell[CHANNEL_NOTIFY_OFFSET / 4] == collision);
  assert(answer(&sessions[2], -1, &next) < 0 && !candidates_valid);
  sessions[2].tokens[0] = 5;
  batch = (struct submission){s, 4, 1, UINT64_MAX};
  assert(!notify_channel(collision, &batch));
  assert(notify_channel(4, &batch));
  assert(answer(&sessions[2], -1, &next) < 0 && !candidates_valid);
  sessions[2].tokens[0] = 4;
  assert(!notify_channel(4, &batch));
  free(s->windows);
  memset(sessions, 0, opened * sizeof(*s));
  *s = (struct session){.ctl = -1, .secondary = -1, .uvm = -1, .gpu_session = -1};
  cleanup(s, false);
  assert(!candidates_valid);
  opened = 0;
}

static void check_retiring_channel(void) {
  assert(!opened && !mailbox && notify_fd == -1);
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  notify_fd = pair[1];
  struct notification m = {.state = SUBMITTED, .token = 42};
  mailbox = &m;
  struct session *s = &sessions[0], *peer = &sessions[1];
  // Another VM may share this GPU, but only a live local peer can use
  // this mailbox. A lone closing worker must leave the kick untouched.
  opened = 1;
  *s = (struct session){.root = 1, .id = 1, .issued_end = 1,
                        .ctl = -1, .uvm = -1, .secondary = -1, .gpu_session = -1};
  s->handles[CHANNEL_SLOT] = 10;
  assert(send(pair[0], "N", 1, 0) == 1);
  cleanup(s, true);
  assert(!s->root && notify_fd == pair[1] && atomic_load(&m.state) == SUBMITTED);
  char kick;
  assert(recv(notify_fd, &kick, 1, MSG_DONTWAIT) == 1 && kick == 'N');
  opened = 2;
  *s = (struct session){.root = 1, .id = 1, .issued_end = 1,
                        .ctl = -1, .uvm = -1, .secondary = -1, .gpu_session = -1};
  s->windows = calloc(WINDOW_COUNT, sizeof *s->windows);
  assert(s->windows);
  for (int i = 0; i < WINDOW_COUNT; ++i)
    s->windows[i].user_fd = -1;
  s->handles[CHANNEL_SLOT] = 10;
  // A UVM binding for this same root is not an independent worker.
  *peer = (struct session){.binding = 1, .uvm = 7};
  assert(!other_channel_live(s) && !other_channel_live(peer));
  *peer = (struct session){.id = 2, .root = 2, .issued_end = 1};
  assert(other_channel_live(s));
  // An empty socket after a consumed kick must not stall or drop the VMM.
  struct pollfd stale = {.fd = notify_fd, .revents = POLLIN};
  alarm(5);
  struct poll_turn turn = {.fds = &stale, .count = 1};
  assert(!serve_notifications(&turn));
  alarm(0);
  assert(send(pair[0], "N", 1, 0) == 1);
  cleanup(s, true);
  assert(!s->root && !s->windows && notify_fd == -1);
  assert(atomic_load(&m.state) == REJECTED);
  close(pair[0]);
  mailbox = NULL;
  *peer = (struct session){0};
  candidates_valid = false;
  opened = 0;
}

static void check_ordered_pair(void) {
  const uint32_t first = 0, second = UINT32_MAX;
  const uint64_t tokens = (uint64_t)second << 32 | first;
  const uint64_t armed = (7ULL << 32) | PAIR_ARMED | 1;
  assert(!append_channel(0, tokens, first));
  assert(!append_channel(armed_channel(first), tokens, first));
  assert(!append_channel(armed, tokens, 42));
  assert(pair_length(armed, armed) == 0);
  assert(pair_length(armed - 1, armed) < 0);
  assert(pair_length(armed ^ (1ULL << 32), armed) < 0);
  assert(pair_length(armed | COUNTER_ARMED, armed) < 0);
  for (unsigned pattern = 0; pattern < 256; ++pattern) {
    uint64_t word = armed;
    for (unsigned i = 0; i < 29; ++i) {
      unsigned token = (pattern >> (i % 8)) & 1 ? second : first;
      word = append_channel(word, tokens, token);
      assert(pair_length(word, armed) == (int)i + 1);
      for (unsigned j = 0; j <= i; ++j) {
        unsigned want = (pattern >> (j % 8)) & 1 ? second : first;
        assert(pair_token(tokens, word, i + 1 - j) == want);
      }
    }
    assert(!append_channel(word, tokens, first));
    assert(!append_channel(word, tokens, second));
  }
}

static void check_submission_streak(void) {
  // Sparse mailbox traffic must not build up across counter-heavy windows.
  for (int i = 0; i < 12; i++) {
    for (int j = 0; j < 3; j++) {
      assert(!record_candidate(12, 1, false));
      assert(!record_candidate(12, 31, true));
    }
  }
  // Eight isolated posts in 96 launches. Only the mailbox can arm KVM.
  for (int i = 0; i < 8; i++) {
    assert(!record_candidate(12, 1, false));
    assert(!record_candidate(12, 11, true));
  }
  assert(record_candidate(12, 1, false));
  assert(!record_candidate(13, 1, false));
  assert(!record_candidate(12, 1, false));
  assert(candidate_count == 1);
  // A control request resets the streak even if the token stays the same.
  for (int i = 0; i < 7; i++)
    assert(!record_candidate(12, 1, false));
  candidate_count = 0;
  for (int i = 0; i < 3; i++) {
    assert(!record_candidate(12, 1, false));
    assert(!record_candidate(12, 32, true));
  }
  for (int i = 0; i < 95; i++)
    assert(!record_candidate(12, 1, false));
  assert(record_candidate(12, 1, false));
  // A different worker cannot use the shared counter during handoff.
  fastfd = 1;
  assert(!record_candidate(13, 7, false));
  assert(record_candidate(13, 1, false));
  fast_token = 13;
  for (unsigned i = 0; i < HANDOFF_LIMIT - 1; i++) {
    assert(!mailbox_contended(13));
    assert(!mailbox_contended(14 + i % 2));
  }
  assert(mailbox_contended(15));
  fastfd = -1;
  assert(!mailbox_contended(14));
  candidate_count = competing = 0;
}

static int single_memory(struct session *s) {
  struct memory_batch batch = {0};
  return queue_memory(&batch, s) || serve_memory(&batch, &(uint32_t){0x40000000U}) ? -1 : 0;
}

// Simulate a socket-bound burst followed by coalesced eventfd wakeups.
static void check_memory_resume(struct session *owner, struct session *uvm) {
  static _Alignas(128) unsigned char page[4096];
  counter = (void *)page;
  memoryfd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
  assert(memoryfd >= 0);
  unsigned lane = memory_lane(owner->id);
  struct memory_box *box = (void *)(page + memory_offset(lane));
  uint32_t *mask = (void *)(page + MEMORY_MASK_OFFSET);
  struct memory_batch batch = {0};
  for (int direction = 0; direction < 2; direction++) {
    struct session *first = direction ? uvm : owner;
    assert(!queue_memory(&batch, first));
    batch.pending = 0;
    box->state = MEMORY_PEER;
    *mask = (1U << lane) | (1U << 31);
    assert(!eventfd_write(memoryfd, 2));
    resume_memory(&batch);
    assert(!*mask && batch.pending == (1U << lane));
    assert(batch.lanes[lane].owner == first && batch.lanes[lane].count);
    // Never overwrite a request already queued from the socket.
    *mask = 1U << lane;
    assert(!eventfd_write(memoryfd, 1));
    uint64_t generation = uvm->generation++;
    resume_memory(&batch);
    assert(box->state == MEMORY_PEER && batch.pending == (1U << lane));
    batch.pending = 0;
    // Even a newly confirmed pair in the same slots needs a socket kick.
    owner->paired_generation = uvm->generation;
    assert(memory_peer(owner) == uvm);
    *mask = 1U << lane;
    assert(!eventfd_write(memoryfd, 1));
    resume_memory(&batch);
    assert(!batch.pending && box->state == MEMORY_FAILED);
    uvm->generation = owner->paired_generation = generation;
  }
  close(memoryfd);
  memoryfd = -1;
  counter = NULL;
}

static void check_close_scheduling(void) {
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  struct session s = {.root = 1, .id = 7, .uvm = -1};
  struct memory_activity active = {.last = 100, .sole_owner = 3};
  uint8_t tag = MEMORY_KICK;
  assert(send(pair[0], &tag, 1, 0) == 1);
  assert(!defer_close(&s, pair[1], active, 101));
  assert(recv(pair[1], &tag, 1, 0) == 1 && tag == MEMORY_KICK);
  tag = END_SESSION;
  assert(send(pair[0], &tag, 1, 0) == 1);
  assert(!defer_close(&s, pair[1], active, 8000100));
  active.sole_owner = s.id;
  assert(!defer_close(&s, pair[1], active, 101));
  active.sole_owner = 0;
  assert(defer_close(&s, pair[1], active, 101));
  active.last = 100000100;
  assert(defer_close(&s, pair[1], active, active.last));
  assert(!defer_close(&s, pair[1], active, active.last + 1));
  assert(recv(pair[1], &tag, 1, 0) == 1 && tag == END_SESSION);
  close(pair[0]);
  s.close_deadline = 0;
  assert(!defer_close(&s, pair[1], active, active.last));
  close(pair[1]);
}

static void check_pin_lane(void) {
  static _Alignas(128) unsigned char page[4096];
  struct notification m = {0};
  int pair[2];
  assert(!opened && !mailbox && bridge_fd == -1);
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  bridge_fd = pair[1];
  counter = (void *)page;
  mailbox = &m;
  struct session s = {.id = 1, .root = 2, .uvm = -1};
  s.handles[DEVICE_SLOT] = 3;
  s.objects = calloc(1, sizeof(*s.objects));
  assert(s.objects);
  struct memory_box *box = (void *)(page + memory_offset(1));
  unsigned char run[] = {PIN_REQUEST, 7, 0, 0, 2, 2, 0, 0, 0,
                         255, 255, 255, 255};
  memcpy(box->request, run, sizeof run);
  s.devices[0] = pair[0] + 1;
  box->state = MEMORY_POSTED;
  assert(single_memory(&s) < 0); // page number wraps
  memset(box->request + 10, 0, 3);
  s.devices[0] = 0;
  box->state = MEMORY_POSTED;
  assert(single_memory(&s) < 0);
  s.devices[0] = pair[0] + 1;
  atomic_store(&m.pin_limit, PIN_PAGE_BYTES);
  box->state = MEMORY_POSTED;
  assert(!single_memory(&s) && box->reply[0] == RM_NO_MEMORY);
  assert(!s.objects->pin_end && !s.lane_pins);

  // A successful bridge reply must install the expanded list exactly once.
  atomic_store(&m.pin_limit, 2 * PIN_PAGE_BYTES);
  uint32_t status = 0;
  assert(send(pair[0], &status, 4, 0) == 4);
  box->state = MEMORY_POSTED;
  assert(!single_memory(&s) && !box->reply[0] && s.lane_pins == 1);
  unsigned char command[3];
  uint32_t payload[7];
  assert(recv(pair[0], command, 3, MSG_DONTWAIT) == 3);
  assert(recv(pair[0], payload, sizeof payload, MSG_DONTWAIT) == sizeof payload);
  const uint32_t expected[] = {2, 3, 0x40000000U, 2, 2, 255, 256};
  assert(!memcmp(payload, expected, sizeof expected));
  unsigned lease = command[1] | (command[2] << 8);
  assert(command[0] == BRIDGE_INSTALL && lease == PIN_BRIDGE);
  assert(s.objects->pin_lease[7] == lease && s.objects->pin_read_only[7]);
  box->state = MEMORY_POSTED;
  assert(single_memory(&s) < 0 && s.lane_pins == 1);
  installed[lease] = false;
  bindings[1] = (struct memory_binding){0};
  free(s.objects);
  close(pair[0]);
  close(pair[1]);
  bridge_fd = -1;
  mailbox = NULL;
  counter = NULL;
}

static void check_memory_lanes(void) {
  static _Alignas(128) unsigned char page[4096];
  counter = (void *)page;
  atomic_store(counter, 77);
  assert(MEMORY_LANES == 31 && memory_offset(30) == 3968);
  struct session a = {.id = 1, .root = 2, .started = true, .uvm = -1,
                      .hello_bytes = sizeof smolnv_hello};
  a.handles[DEVICE_SLOT] = 3;
  a.objects = calloc(1, sizeof(*a.objects));
  assert(a.objects);
  a.objects->local[0] = 4;
  struct session b = a;
  b.objects = calloc(1, sizeof(*b.objects));
  assert(b.objects);
  b.objects->local[0] = 4;
  b.id += MEMORY_LANES;
  struct memory_box *box = (void *)(page + memory_offset(1));
  struct memory_box *next = (void *)(page + memory_offset(2));
  next->state = MEMORY_POSTED;
  uint32_t key[] = {a.id, 42};
  box->request[0] = IPC_LOCAL;
  memcpy(box->request + 3, key, sizeof key);
  box->state = MEMORY_PEER;
  assert(single_memory(&a) == -1);
  box->state = MEMORY_POSTED;
  assert(!single_memory(&a) && box->state == MEMORY_IDLE && !box->reply[0]);
  assert(a.objects->exports[0] == 42 && !b.objects->exports[0]);
  // A collision never confers ownership of the previous export.
  box->state = MEMORY_POSTED;
  assert(!single_memory(&b) && box->reply[0] == 0x56 && !b.objects->exports[0]);
  key[0] = b.id;
  key[1]++;
  memcpy(box->request + 3, key, sizeof key);
  box->state = MEMORY_POSTED;
  assert(!single_memory(&b) && !box->reply[0] && b.objects->exports[0] == 43);
  assert(a.objects->exports[0] == 42 && next->state == MEMORY_POSTED);

  // The VMM publishes before sending its kick. Keep serving memory while
  // the byte is outstanding, even if the VMM has been descheduled.
  struct notification m = {.state = SUBMITTED, .token = 42};
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  mailbox = &m;
  notify_fd = pair[1];
  struct timeval timeout = {.tv_usec = 100000};
  assert(!setsockopt(notify_fd, SOL_SOCKET, SO_RCVTIMEO, &timeout,
                     sizeof timeout));
  box->state = MEMORY_POSTED;
  assert(!single_memory(&b) && box->state == MEMORY_IDLE);
  assert(notify_fd == pair[1] && atomic_load(&m.state) == SUBMITTED);
  // Invalid auxiliary kicks never acknowledge the primary writer.
  assert(send(pair[0], "Q", 1, 0) == 1 && serve_notifications(NULL) < 0);
  atomic_store(&m.waiting, 1U << 31);
  assert(send(pair[0], "Q", 1, 0) == 1 && serve_notifications(NULL) < 0);
  atomic_store(&m.waiting, 1);
  assert(send(pair[0], "Q", 1, 0) == 1 && serve_notifications(NULL) < 0);
  m.extra[0].token = 42;
  atomic_store(&m.extra[0].state, SUBMITTED);
  atomic_store(&m.waiting, 1);
  assert(send(pair[0], "Q", 1, 0) == 1 && serve_notifications(NULL) < 0);
  assert(atomic_load(&m.extra[0].state) == REJECTED && !atomic_load(&m.waiting));
  assert(atomic_load(&m.state) == SUBMITTED);
  assert(send(pair[0], "N", 1, 0) == 1);

  // Queue two different lanes and reject a second kick on an occupied one.
  // A malformed opener must not redirect the other worker or lose its reply.
  struct memory_batch batch = {0};
  struct session c = {.id = 2, .uvm = -1};
  box->state = MEMORY_POSTED;
  next->state = MEMORY_PEER;
  assert(!queue_memory(&batch, &b));
  assert(queue_memory(&batch, &a) == -1);
  assert(!queue_memory(&batch, &c));
  assert(serve_memory(&batch, &(uint32_t){0x40000000U}) == (1U << 2));
  assert(!batch.pending && batch.lanes[1].owner == &b);
  assert(box->state == MEMORY_IDLE && !box->reply[0]);
  assert(next->state == MEMORY_FAILED && !c.objects);
  assert(a.objects->exports[0] == 42 && b.objects->exports[0] == 43);
  assert(atomic_load(counter) == 77);
  // Failed batches defer notifications until cleanup. The next clean pass
  // consumes the pending byte and rejects the unregistered channel.
  assert(notify_fd == pair[1] && atomic_load(&m.state) == SUBMITTED);
  box->state = MEMORY_POSTED;
  assert(!single_memory(&b) && box->state == MEMORY_IDLE);
  assert(notify_fd == -1 && atomic_load(&m.state) == REJECTED);
  close(pair[0]);
  mailbox = NULL;
  counter = NULL;

  // Socket fallback uses the same validation and exact reply length.
  uint32_t reply[3], id = 0;
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  for (int i = 0; i < 2; ++i) {
    memcpy(box->request + 3, key, sizeof key);
    assert(write(pair[0], box->request, 11) == 11);
    assert(!answer(&b, pair[1], &id));
    assert(recv(pair[0], reply, 12, MSG_DONTWAIT) == 12);
    assert(reply[0] == (i ? 0x56U : 0U) && !reply[1] && !reply[2]);
    key[1]++;
  }
  close(pair[0]);
  close(pair[1]);
  clear_local(&a);
  clear_local(&b);
  assert(!a.objects && !b.objects);
}

static void check_migration_transport(void) {
  struct session uvm = {.hello_bytes = sizeof smolnv_hello, .started = true,
                        .uvm = -1, .binding = 1};
  struct memory_box box = {.request = {UVM_RANGE_OP, 51}};
  assert(memory_call(&uvm, box.request, box.reply) < 0);
  uvm.uvm = 77;
  uvm.binding = 0;
  assert(memory_call(&uvm, box.request, box.reply) < 0);
  uvm.binding = 1;
  // An empty range fails before ioctl. Both transports must agree and
  // a following short frame must stay aligned on the fallback socket.
  assert(!memory_call(&uvm, box.request, box.reply));
  assert(box.reply[0] == 0x56 && !uvm.migrations);
  int f[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, f));
  assert(write(f[0], box.request, 58) == 58);
  box.request[1] = 42;
  assert(memory_call(&uvm, box.request, box.reply) < 0);
  assert(write(f[0], box.request, 38) == 38);
  for (int i = 0; i < 2; ++i) {
    uint32_t status = 0, next = 0;
    assert(!answer(&uvm, f[1], &next));
    assert(read(f[0], &status, 4) == 4 && status == 0x56);
  }
  close(f[0]);
  close(f[1]);
}

int main(void) {
  check_migration_transport();
  check_close_scheduling();
  check_pin_lane();
  check_memory_lanes();
  check_gpu_assignment();
  check_context_selectors();
  check_channel_candidates();
  check_retiring_channel();
  check_ordered_pair();
  check_submission_streak();
  check_wide_budget();
  check_reservations();
  check_descriptor_lifetime();
  check_descriptor_batch();
  check_pool_reuse();
  check_device_handles();
  check_diagnostic_owner();
  check_poll_turn();
  check_watcher();
  struct session *owner = &sessions[0], *uvm = &sessions[1],
                 *other = &sessions[2];
  opened = 3;
  *owner = (struct session){.hello_bytes = sizeof smolnv_hello,
                            .started = true,
                            .id = 1,
                            .root = 11,
                            .uvm = -1,
                            .pending_generation = 10};
  owner->handles[VA_SLOT] = 123;
  *other = *owner;
  other->id = 2;
  *uvm = (struct session){.uvm = 77, .binding = 1, .generation = 10};
  assert(!memory_peer(uvm) && !memory_peer(owner));
  assert(!confirm_pair(owner, 0) && !confirm_pair(other, 10) &&
         !confirm_pair(owner, 9));
  assert(confirm_pair(owner, 10) && !confirm_pair(owner, 10));
  assert(memory_peer(owner) == uvm && memory_peer(uvm) == owner &&
         !memory_peer(other));
  check_memory_resume(owner, uvm);
  // Reusing the same UVM slot still requires a fresh registration and
  // confirmation.
  uvm->generation = 11;
  assert(!memory_peer(owner) && !memory_peer(uvm) && !confirm_pair(owner, 11));
  owner->pending_generation = 11;
  assert(confirm_pair(owner, 11));
  // Releasing the VA or replacing the root invalidates both directions.
  owner->handles[VA_SLOT] = 0;
  assert(!memory_peer(owner) && !memory_peer(uvm));
  owner->handles[VA_SLOT] = 123;
  owner->id = 4;
  assert(!memory_peer(owner) && !memory_peer(uvm));
  *owner = (struct session){0};
  assert(!memory_peer(owner) && !memory_peer(uvm));
  puts("binding, acknowledgement, generation and slot reuse passed");
}
