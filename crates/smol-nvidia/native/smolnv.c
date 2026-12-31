// SPDX-License-Identifier: GPL-2.0
// Enabled by the GPU VMM only. CPU guests never map device memory.
#include <linux/moduleparam.h>
#include <linux/fs.h>
#include <linux/delay.h>
#include <linux/pid_namespace.h>
#include <linux/io.h>
#include <linux/mman.h>
#include <linux/ptrace.h>
#include <asm/insn-eval.h>
#include <linux/poll.h>
#include "queries.h"
#include <linux/file.h>
#include <linux/net.h>
#include <linux/vm_sockets.h>
#include <linux/uaccess.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>
#include <asm/msr.h>
#include <linux/unaligned.h>
#include <linux/workqueue.h>
#include <net/sock.h>
#include <linux/userfaultfd_k.h>

static int uvm_major;

/*
 * The 620 driver asks for the same low VA ranges in independent processes.
 * UVM needs each guest VA in a single VMM address space. Steer additional
 * workers' anonymous mmap hints past the first worker's preferred ranges.
 * Track the mm across discovery opens and closes. Reassigning on close
 * could move two workers to the same layout before cuInit finishes.
 * Keep a bounded number of mm_struct references, never the user mappings themselves.
 */
static DEFINE_MUTEX(layout_lock);
static struct mm_struct *layouts[GPU_WORKERS];
/* An exec can leave two unrelated processes with different mmap_base
 * values but the same next free address. Compare the actual bottom-up
 * allocation candidates, including any previous steering reservations.
 * The broker remains responsible for rejecting overlapping mappings.
 */
static unsigned long anon_start[GPU_WORKERS];

static void steer_anonymous(int slot, unsigned long flags)
{
	const unsigned long spacing = 8UL << 30;
	unsigned long base, next;

	anon_start[slot] = 0;
	mmap_read_lock(current->mm);
	base = get_unmapped_area(NULL, 0, spacing, 0, MAP_PRIVATE | MAP_ANONYMOUS);
	mmap_read_unlock(current->mm);
	if (IS_ERR_VALUE(base))
		return;
	next = base;
	/* Each step passes at least one live worker. The guest launcher
	 * selects bottom-up allocation with ADDR_COMPAT_LAYOUT.
	 */
	for (int pass = 0; pass < GPU_WORKERS; pass++) {
		unsigned long prev = next;

		for (int i = 0; i < GPU_WORKERS; i++) {
			unsigned long other = anon_start[i];

			if (layouts[i] && other && next < other + spacing &&
			    other < next + spacing)
				next = other + spacing;
		}
		if (prev == next)
			break;
	}
	if (next != base &&
	    vm_mmap(NULL, base, next - base, PROT_NONE, flags, 0) != base) {
		pr_warn_ratelimited("vnv: anonymous layout unavailable\n");
		return;
	}
	anon_start[slot] = next;
}


/* Only a successful control handshake installs a layout for this mm. */
static bool known_layout(void)
{
	if (!current->mm)
		return false;
	guard(mutex)(&layout_lock);
	for (int i = 0; i < ARRAY_SIZE(layouts); i++)
		if (layouts[i] == current->mm)
			return true;
	return false;
}

static void select_layout(void)
{
	struct mm_struct *mm = current->mm;
	unsigned long flags = MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED_NOREPLACE |
			      MAP_NORESERVE;
	unsigned long low, high;
	int slot = -1;

	mutex_lock(&layout_lock);
	for (int i = 0; i < ARRAY_SIZE(layouts); i++) {
		if (layouts[i] == mm)
			goto out;
		if (layouts[i] && !atomic_read(&layouts[i]->mm_users)) {
			mmdrop(layouts[i]);
			layouts[i] = NULL;
		}
		if (!layouts[i] && slot < 0)
			slot = i;
	}
	if (slot < 0)
		goto out;
	mmgrab(mm);
	layouts[slot] = mm;
	steer_anonymous(slot, flags);
	if (slot > 0) {
		/* Best effort. The broker still rejects actual collisions.
		 * Reservations end with the mm. Never unmap a user address
		 * on close as the caller may have since repurposed it.
		 */
		/* An exportable pool can reserve twice the GPU budget. Leave
		 * space for a 32 GiB pool after the initial 4 GiB range. */
		low = vm_mmap(NULL, 8UL << 30, WORKER_LOW_STRIDE * slot, PROT_NONE, flags, 0);
		high = vm_mmap(NULL, 1UL << 40, (512UL * slot) << 20, PROT_NONE, flags, 0);
		if ((IS_ERR_VALUE(low) && low != -EEXIST) ||
		    (IS_ERR_VALUE(high) && high != -EEXIST))
			pr_warn_ratelimited("vnv: worker layout unavailable\n");
	}
out:
	mutex_unlock(&layout_lock);
}
static const struct file_operations ops;
/* Only control streams that create a device need an allocation table. */
struct device_objects {
	DECLARE_BITMAP(imported, PIN_FIRST);
	DECLARE_BITMAP(registered, PIN_FIRST);
	u32 local[LOCAL_SLOTS];
	unsigned int local_end, pin_end;
	u64 bytes[LOCAL_SLOTS];
	struct page **pins[PIN_COUNT];
	DECLARE_BITMAP(read_only, PIN_COUNT);
	u64 bases[LOCAL_SLOTS];
};
struct session {
	bool r570;
	u32 share_id;
	u16 share_capacity;
	u8 share_metadata[64];
	struct list_head accounting;
	struct pid *owner;
	u64 allocated;
	struct device_objects *objects;
	u64 sample_until, stream_id, pair_generation;
	u8 sample_index, sample[UTILIZATION_BYTES];
	struct socket *socket;
	bool pending_connect;
	struct mutex lock;
	union {
		u32 handles[SLOT_COUNT];
		struct {
			u32 id, device, subdevice, binary, usermode, bar1,
				shared_data;
		};
	};
	u32 registered[CHANNEL_COUNT], binding_id;
	u32 cc_object;
	u32 p2p_object;
	u32 master_object;
	struct page *shadow;
	u64 semaphore[GPU_CONTEXTS], semaphore_gpa[GPU_CONTEXTS];
	bool semaphore_mapped[GPU_CONTEXTS];
	bool managed;
	u8 gpu_slot;
	bool system_check[GPU_CONTEXTS], watching;
	bool used, broken, initialized, bound, window,
		window_active[WINDOW_COUNT];
	u16 window_index;
	struct window_result prepared;
	struct mutex semaphore_lock;
	u32 local_window[GPU_CONTEXTS];
	struct pid *creator[GPU_CONTEXTS];
	u64 mapped[WINDOW_COUNT], published[WINDOW_COUNT];
	struct file *primary;
	/* CUPTI opens a second discovery client on CUDA's control fd.
	 * The owning session serializes both clients under its lock. */
	struct session *discovery, *probe;
	bool attached_probe, gpu_opened, checkpoint_copy;
};
/* NVIDIA 620 creates a channel group and its unnamed system buffers
 * on the same thread. Route those setup calls under the control lock.
 * Keep PID references so a reused task ID cannot inherit a binding.
 * Explicit object handles still determine control and release targets. */
static int setup_context(struct session *s)
{
	for (int i = 0; i < GPU_CONTEXTS; i++)
		if (s->creator[i] == task_pid(current) &&
		    s->handles[context_slot(i, GROUP_SLOT)])
			return i;
	return 0;
}

static void bind_creator(struct session *s, int ctx)
{
	for (int i = 0; i < GPU_CONTEXTS; i++) {
		if (i != ctx && s->creator[i] != task_pid(current))
			continue;
		put_pid(s->creator[i]);
		s->creator[i] = NULL;
	}
	s->creator[ctx] = get_pid(task_pid(current));
}

/* NVML requests this during OOM reporting. Never enumerate host processes.
 * Session writers hold s->lock. The list lock protects lifetime on reads.
 */
#define GPU_GET_PIDS 0x2080018dU
#define GPU_GET_PID_INFO 0x2080018eU
static LIST_HEAD(accounts);
static DEFINE_MUTEX(accounts_lock);

static void account_alloc(struct session *s, u64 bytes)
{
	if (!s->owner) {
		s->owner = get_pid(task_tgid(current));
		mutex_lock(&accounts_lock);
		list_add(&s->accounting, &accounts);
		mutex_unlock(&accounts_lock);
	}
	WRITE_ONCE(s->allocated, s->allocated + bytes);
}

/* NVIDIA 570 and 620 GET_PID_INFO. The header is padded to an eight-byte boundary. */
struct gpu_pid_info {
	u32 pid, index, result, reserved;
	u64 private_bytes, other[5];
	u32 compute_instance, gpu_instance;
};

static int process_query(u32 cmd, void __user *p, u32 len, u32 *status,
			 bool r570)
{
	struct session *s;
	struct gpu_pid_info *info = NULL;
	u32 header[3], *pids = NULL, count = 0;
	int rc = 0;

	static_assert(sizeof(struct gpu_pid_info) == 72);
	if (len != (cmd == GPU_GET_PIDS ? 3812 : 14408))
		return -EINVAL;
	if (copy_from_user(header, p, sizeof header))
		return -EFAULT;

	*status = 0x56;
	if (cmd == GPU_GET_PIDS) {
		if (header[0] || header[1] != gpu_class(COMPUTE_SLOT, r570))
			return 0;
		pids = kcalloc(950, sizeof(*pids), GFP_KERNEL);
		if (!pids)
			return -ENOMEM;
	} else {
		count = header[0];
		if (!count || count > 200)
			return 0;
		info = memdup_user(p + 8, count * sizeof(*info));
		if (IS_ERR(info))
			return PTR_ERR(info);
		for (u32 i = 0; i < count; i++) {
			if (info[i].index)
				goto out;
			info[i] = (struct gpu_pid_info) {
				.pid = info[i].pid, .result = 0x56,
				.compute_instance = U32_MAX, .gpu_instance = U32_MAX,
			};
		}
	}

	/* Resolve only live guest thread groups in the caller's own namespace.
	 * A session pins its struct pid, so a reused number never inherits it.
	 * Drop both locks before touching userspace. */
	mutex_lock(&accounts_lock);
	rcu_read_lock();
	list_for_each_entry(s, &accounts, accounting) {
		struct task_struct *task = pid_task(s->owner, PIDTYPE_TGID);
		u64 bytes = READ_ONCE(s->allocated);
		u32 pid;

		if (!bytes || !task || task_active_pid_ns(task) != task_active_pid_ns(current) ||
		    !uid_eq(task_euid(task), current_euid()))
			continue;
		pid = pid_vnr(s->owner);
		if (!pid)
			continue;
		if (pids) {
			u32 i;
			for (i = 0; i < count && pids[i] != pid; i++)
				;
			if (i == count && count < 950)
				pids[count++] = pid;
		} else {
			for (u32 i = 0; i < count; i++) {
				if (info[i].pid != pid)
					continue;
				info[i].result = 0;
				info[i].private_bytes += bytes;
			}
		}
	}
	rcu_read_unlock();
	mutex_unlock(&accounts_lock);

	if (pids) {
		header[2] = count;
		if (copy_to_user(p, header, sizeof header) ||
		    copy_to_user(p + sizeof header, pids, count * sizeof(*pids)))
			rc = -EFAULT;
	} else if (copy_to_user(p + 8, info, count * sizeof(*info))) {
		rc = -EFAULT;
	}
	*status = 0;
out:
	kfree(info);
	kfree(pids);
	return rc;
}
static int socket_exchange(struct session *, const void *, size_t, void *, size_t);
static atomic64_t stream_ids = ATOMIC64_INIT(0);
static int connect_session(struct session *s)
{
	/* Dedicated broker endpoint. Never use a user-published socket port. */
	struct sockaddr_vm addr = { .svm_family = AF_VSOCK,
				    .svm_cid = VMADDR_CID_HOST,
				    .svm_port = SMOLNV_PORT };
	u8 reply[sizeof(smolnv_hello)];
	int rc;

	rc = kernel_connect(s->socket, (struct sockaddr *)&addr, sizeof(addr), 0);
	if (rc)
		return rc;
	rc = socket_exchange(s, smolnv_hello, sizeof(smolnv_hello), reply, sizeof(reply));
	if (!rc && reply[6] == HOPPER_ECC_PROFILE) {
		s->r570 = true;
		reply[6] = 0;
	}
	if (rc || memcmp(reply, smolnv_hello, sizeof(reply))) {
		pr_warn_ratelimited("smol-nvidia: broker handshake failed (ABI %u)\n", SMOLNV_ABI);
		return rc ?: -EPROTO;
	}
	return 0;
}

static int open_session(struct session **out, bool defer)
{
	struct session *s;
	int rc;

	s = kvzalloc(sizeof(*s), GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	s->stream_id = atomic64_inc_return(&stream_ids);
	mutex_init(&s->lock);
	mutex_init(&s->semaphore_lock);
	rc = sock_create_kern(current->nsproxy->net_ns, AF_VSOCK, SOCK_STREAM, 0,
			      &s->socket);
	if (rc)
		goto fail;
	s->socket->sk->sk_rcvtimeo = 2 * HZ;
	s->socket->sk->sk_sndtimeo = 2 * HZ;
	/* Mapping descriptors only use their primary's connection. Keep
	 * the opener's network namespace even when connecting later. */
	s->pending_connect = defer;
	if (!defer) {
		rc = connect_session(s);
		if (rc) {
			sock_release(s->socket);
			goto fail;
		}
	}
	*out = s;
	return 0;
fail:
	kvfree(s);
	return rc;
}
/* No live NVIDIA file may span a VM save. Signal before connecting,
 * and after the final release (including FDs kept alive by mappings).
 * Serialize transitions so concurrent opens cannot overtake a close. */
static void __iomem *doorbell;
static struct memory_lane_state {
	struct mutex lock;
	u64 owner, generation;
	bool disabled;
} memory_lanes[MEMORY_LANES];
static DEFINE_SPINLOCK(smolnv_files_lock);
static unsigned long device_files;
static void device_busy(bool opening)
{
	spin_lock(&smolnv_files_lock);
	if (opening) {
		if (!device_files++)
			writel(1, doorbell + 0xa0);
	} else if (!--device_files) {
		/* A new broker restarts its generation counter. With no open
		 * files there are no lane users. Force the next pair to bind
		 * on its socket before sending any memory doorbells. */
		for (int i = 0; i < MEMORY_LANES; i++) {
			memory_lanes[i].generation = 0;
			memory_lanes[i].owner = 0;
		}
		writel(0, doorbell + 0xa0);
	}
	spin_unlock(&smolnv_files_lock);
}
static int nv_open(struct inode *node, struct file *file)
{
	struct session *s;
	int rc;
	if (iminor(node) != 0 && (imajor(node) != 195 || iminor(node) != 255))
		return -ENODEV;
	device_busy(true);
	rc = open_session(&s, imajor(node) == 195 && known_layout());
	if (rc) {
		device_busy(false);
		return rc;
	}
	if (!s->pending_connect && iminor(node) == 255 && current->mm)
		select_layout();
	file->private_data = s;
	return 0;
}
static int fetch(struct session *s, char tag, void *buf, size_t len);
static int exchange(struct session *, void *, size_t, void *, size_t);
static int window_op(struct session *s, u8 tag, u16 index, u8 *ok)
{
	u8 req[3] = { tag, index, index >> 8 };
	return exchange(s, req, sizeof req, ok, 1);
}
static void drop_pin(struct session *s, unsigned int idx)
{
	if (!s->objects->pins[idx])
		return;
	unpin_user_pages_dirty_lock(s->objects->pins[idx],
				    s->objects->bytes[PIN_FIRST + idx] / PAGE_SIZE,
				    !test_bit(idx, s->objects->read_only));
	__clear_bit(idx, s->objects->read_only);
	kvfree(s->objects->pins[idx]);
	s->objects->pins[idx] = NULL;
}
static void drop_objects(struct session *s)
{
	if (!s->objects)
		return;
	for (unsigned int i = 0; i < s->objects->pin_end; i++)
		drop_pin(s, i);
	kvfree(s->objects);
	s->objects = NULL;
}
static void close_session(struct session *s)
{
	/* Keep the VM alive until the broker has revoked these mappings. */
	if (!s->watching && (s->id || memchr_inv(s->semaphore, 0, sizeof s->semaphore) || s->managed || s->share_id)) {
		u8 done;
		if (fetch(s, END_SESSION, &done, 1) || done != END_SESSION)
			pr_warn_ratelimited("vnv: session close unconfirmed\n");
	}
	sock_release(s->socket);
	for (int i = 0; i < GPU_CONTEXTS; i++)
		put_pid(s->creator[i]);
	drop_objects(s);
	if (s->owner) {
		mutex_lock(&accounts_lock);
		list_del(&s->accounting);
		mutex_unlock(&accounts_lock);
		put_pid(s->owner);
	}
	if (s->shadow)
		__free_page(s->shadow);
	kvfree(s);
}
static int nv_release(struct inode *node, struct file *file)
{
	struct session *s = file->private_data;
	if (s->discovery)
		close_session(s->discovery);
	if (s->probe)
		close_session(s->probe);
	if (s->primary) {
		struct session *p = s->primary->private_data;
		u8 done;
		mutex_lock(&p->lock);
		if (s->window)
			window_op(p, CLOSE_USER_WINDOW, s->window_index, &done);
		else if (imajor(node) == 195)
			exchange(p, (u8[]){ CLOSE_GPU, s->gpu_slot }, 2, &done, 1);
		else
			fetch(p, 'Z', &done, 1);
		if (s->window) {
			p->window_active[s->window_index] = false;
			if (window_kind(s->window_index) == LOCAL_INDEX)
				p->local_window[(s->window_index - LOCAL_INDEX) / CONTEXT_WINDOWS] = 0;
			p->mapped[s->window_index] =
				p->published[s->window_index] = 0;
		}
		mutex_unlock(&p->lock);
		fput(s->primary);
	}
	close_session(s);
	device_busy(false);
	return 0;
}
static u64 *counter;
static bool counter_ready;

/* One outstanding request per slot. Never queue behind another worker, and
 * never retry on the socket once the broker could have taken the request. */
static int memory_exchange(struct session *s, const void *request, size_t size,
			  void *buf, size_t len)
{
	unsigned int index = memory_lane(s->binding_id ?: s->id);
	struct memory_lane_state *lane = &memory_lanes[index];
	struct memory_box *box = (void *)((u8 *)counter + memory_offset(index));
	const u8 op = *(const u8 *)request;
	const u64 spin_ns = op == PIN_REQUEST || op == IPC_LOCAL || op == RANGE_CREATE ||
			    op == RANGE_FREE ? 250000 : 80000;
	u8 kick = MEMORY_KICK;
	struct msghdr tx = { .msg_flags = MSG_NOSIGNAL };
	struct kvec in = { &kick, 1 };
	u32 state, posted = MEMORY_POSTED;
	u64 start;
	int rc = -EAGAIN;

	if (!mutex_trylock(&lane->lock))
		return rc;
	if (lane->disabled)
		goto out;
	state = smp_load_acquire(&box->state);
	if (state != MEMORY_IDLE && state != MEMORY_READY)
		goto out;
	if (state == MEMORY_READY && lane->owner != s->stream_id) {
		if (!lane->generation || lane->generation != s->pair_generation)
			goto out;
		posted = MEMORY_PEER;
	}
	memcpy(box->request, request, size);
	if (state == MEMORY_IDLE ||
	    cmpxchg(&box->state, MEMORY_READY, posted) != MEMORY_READY) {
		if (lane->generation && lane->generation == s->pair_generation &&
		    READ_ONCE(*(u32 *)((u8 *)counter + MEMORY_ENABLED_OFFSET))) {
			posted = lane->owner == s->stream_id ? MEMORY_POSTED : MEMORY_PEER;
			smp_store_release(&box->state, posted);
			atomic_or(1U << index, (atomic_t *)((u8 *)counter + MEMORY_MASK_OFFSET));
			/* Let an armed channel answer before trapping into KVM. */
			if (op == R570_QUERY) {
				u64 until = ktime_get_ns() + 16000;
				while (ktime_get_ns() < until) {
					if (smp_load_acquire(&box->state) != posted)
						goto wait;
					cpu_relax();
				}
			}
			writel(1, doorbell + MEMORY_NOTIFY_OFFSET);
			goto wait;
		}
		/* Establish a new burst owner on its session socket. */
		lane->owner = s->stream_id;
		lane->generation = s->pair_generation;
		posted = MEMORY_POSTED;
		smp_store_release(&box->state, MEMORY_POSTED);
		if (kernel_sendmsg(s->socket, &tx, &in, 1, 1) != 1)
			goto failed;
	}
wait:
	start = ktime_get_ns();
	while ((state = smp_load_acquire(&box->state)) == posted) {
		u64 elapsed = ktime_get_ns() - start;
		if (elapsed > 2 * NSEC_PER_SEC)
			goto failed;
		if (elapsed > spin_ns)
			usleep_range(20, 50);
		else
			cpu_relax();
	}
	if (state != MEMORY_READY && state != MEMORY_IDLE)
		goto failed;
	memcpy(buf, box->reply, len);
	rc = 0;
	goto out;
failed:
	pr_warn_ratelimited("vnv: memory request failed op=%x lane=%u state=%u posted=%u\n",
			    op, index, state, posted);
	lane->disabled = true;
	s->broken = true;
	rc = -EIO;
out:
	mutex_unlock(&lane->lock);
	return rc;
}

static int socket_exchange(struct session *s, const void *request, size_t size,
			   void *buf, size_t len)
{
	struct msghdr tx = { .msg_flags = MSG_NOSIGNAL }, rx = {};
	struct kvec in = { (void *)request, size }, out = { buf, len };
	/* A different operation, including handle teardown, ends a burst. */
	s->sample_until = 0;
	if (s->broken)
		return -EIO;
	if ((s->binding_id || s->device) && size && READ_ONCE(counter_ready)) {
		u8 tag = *(const u8 *)request;
		if (size == 2 && len == 20 && tag == R570_QUERY &&
		    R570(((u8 *)request)[1]) == R570_ERROR_STATUS) {
			int rc = memory_exchange(s, request, size, buf, len);
			if (rc != -EAGAIN)
				return rc;
		}
		size_t frame = contiguous_pin(request, size) ? PIN_RUN_BYTES :
			       memory_size(tag) == size ? size : 0;
		if (frame && memory_reply_size(tag) == len) {
			int rc = memory_exchange(s, request, frame, buf, len);
			if (rc != -EAGAIN)
				return rc;
		}
	}
	int sent = kernel_sendmsg(s->socket, &tx, &in, 1, size);
	int received = sent == size ?
		kernel_recvmsg(s->socket, &rx, &out, 1, len, MSG_WAITALL) : 0;
	if (sent != size || received != len) {
		pr_warn_ratelimited("vnv: socket request failed op=%x sent=%d/%zu received=%d/%zu\n",
				    size ? *(const u8 *)request : 0, sent, size, received, len);
		s->broken = true;
		return -EIO;
	}
	return 0;
}

struct exit_exchange {
	struct work_struct work;
	struct session *session;
	void *request, *reply;
	size_t size, len;
	int rc;
};

static void exchange_on_exit(struct work_struct *work)
{
	struct exit_exchange *x = container_of(work, struct exit_exchange, work);

	x->rc = socket_exchange(x->session, x->request, x->size, x->reply, x->len);
}

/* Serialized by the session lock or exclusive descriptor teardown. Never
 * reconnect after a partial handshake or replay a failed operation. */
static int ensure_connected(struct session *s)
{
	int rc;

	if (likely(!s->pending_connect))
		return s->broken ? -EIO : 0;
	s->pending_connect = false;
	rc = connect_session(s);
	if (rc)
		s->broken = true;
	return rc;
}

static int exchange(struct session *s, void *request, size_t size, void *buf,
		    size_t len)
{
	int rc = ensure_connected(s);

	if (rc)
		return rc;
	/* A fatal signal can interrupt the vsock receive in vm_close or
	 * release after the broker has already accepted the request. Hand
	 * off the entire exchange before sending anything. Never replay it.
	 * The worker uses only kernel buffers and the same socket timeouts.
	 * Wait for it before releasing the caller's stack or session lock. */
	if (unlikely(current->flags & PF_EXITING)) {
		struct exit_exchange x = {
			.session = s, .request = request, .reply = buf,
			.size = size, .len = len,
		};

		INIT_WORK_ONSTACK(&x.work, exchange_on_exit);
		queue_work(system_unbound_wq, &x.work);
		flush_work(&x.work);
		destroy_work_on_stack(&x.work);
		return x.rc;
	}
	return socket_exchange(s, request, size, buf, len);
}

static int gr_fs_info(struct session *s, void __user *p, u32 *status)
{
	u8 request[2 + FS_MAX * 2] = { FS_TAG };
	u32 *out;
	u16 count;
	int rc;
	if (get_user(count, (u16 __user *)p))
		return -EFAULT;
	if (!count || count > FS_MAX)
		return -EINVAL;
	request[1] = count;
	for (int j = 0; j < count; j++) {
		u16 kind;
		u32 id = 0;
		void __user *q = p + 8 + j * 20;
		if (get_user(kind, (u16 __user *)q))
			return -EFAULT;
		if (!fs_kind(kind))
			return -EOPNOTSUPP;
		if (fs_kind(kind) == 2 && get_user(id, (u32 __user *)(q + 8)))
			return -EFAULT;
		if (id >= 32)
			return -EINVAL;
		request[2 + j * 2] = kind;
		request[3 + j * 2] = id;
	}
	out = kmalloc(FS_BYTES + 4, GFP_KERNEL);
	if (!out)
		return -ENOMEM;
	rc = exchange(s, request, sizeof request, out, FS_BYTES + 4);
	if (!rc) {
		*status = out[0];
		if (!*status && copy_to_user(p, out + 1, FS_BYTES))
			rc = -EFAULT;
	}
	kfree(out);
	return rc;
}
static int fetch_query(struct session *s, u16 tag, void *buf, size_t len)
{
	u8 req[] = { R570_QUERY, (u8)tag };
	return exchange(s, req + (tag < 256), 1 + (tag >= 256), buf, len);
}
static int fetch(struct session *s, char tag, void *buf, size_t len)
{
	return exchange(s, &tag, 1, buf, len);
}
struct build_args {
	u32 size;
	u32 pad;
	u64 ptr[3];
	u32 change, official;
};
struct build_reply {
	u32 size, change, official;
	char text[3][256];
};
static int channel_index(struct session *s, u32 handle)
{
	if (handle)
		for (int i = 0; i < CHANNEL_COUNT; i++)
			if (s->handles[channel_slot(i)] == handle)
				return channel_slot(i);
	return -EINVAL;
}
static int object_context(struct session *s, int kind, u32 handle)
{
	for (int c = 0; handle && c < GPU_CONTEXTS; c++)
		if (s->handles[context_slot(c, kind)] == handle)
			return c;
	return -EINVAL;
}
static int object_request(struct session *s, int slot, u8 tag, void *reply,
			  size_t len)
{
	if (slot < 0 || slot >= SLOT_COUNT)
		return -EINVAL;
	if (channel_op(tag)) {
		int ordinal = slot_channel(slot);
		u8 req[3] = { tag, ordinal, ordinal >> 8 };
		return exchange(s, req, sizeof req, reply, len);
	}
	u8 req[2] = { tag, slot_context(slot) };
	return exchange(s, req, context_op(tag) ? 2 : 1, reply, len);
}
static int channel_control(struct session *s, u32 *h)
{
	void __user *p = u64_to_user_ptr((u64)h[5] << 32 | h[4]);
	u32 obj, reply[4] = {};
	u8 tag;
	int slot;
	size_t size;
	void __user *dst;
	if (!s->id || h[0] != s->id || !h[1] || h[3])
		return -EINVAL;
	switch (h[2]) {
	case GET_CHANNEL_ID: {
		struct channel_list list;
		if (h[1] != s->device || h[6] != sizeof list)
			return -EINVAL;
		if (copy_from_user(&list, p, sizeof list))
			return -EFAULT;
		if (list.count != 1)
			return -EINVAL;
		if (get_user(obj, (u32 __user *)u64_to_user_ptr(list.handles)))
			return -EFAULT;
		slot = channel_index(s, obj);
		tag = CHANNEL_ID_TAG;
		size = 4;
		dst = u64_to_user_ptr(list.ids);
		break;
	}
	case WORK_TOKEN_CMD:
		if (h[6] != 4)
			return -EINVAL;
		slot = channel_index(s, h[1]);
		tag = WORK_TOKEN_TAG;
		size = 4;
		dst = p;
		break;
	case CTX_BYTES_CMD:
		if (h[1] != s->subdevice || h[6] != 16)
			return -EINVAL;
		if (get_user(obj, (u32 __user *)p))
			return -EFAULT;
		slot = channel_index(s, obj);
		tag = CTX_BYTES_TAG;
		size = 8;
		dst = p + 8;
		break;
	case ENGINE_ID_CMD:
		slot = channel_index(s, h[1]);
		if (slot < 0 || h[6] != 16)
			return -EINVAL;
		if (get_user(obj, (u32 __user *)p))
			return -EFAULT;
		if (!obj)
			return -EINVAL;
		if (s->handles[slot + 1] == obj)
			tag = COMPUTE_ID_TAG;
		else if (s->handles[slot + 2] == obj)
			tag = COPY_ID_TAG;
		else
			return -EINVAL;
		size = 12;
		dst = p + 4;
		break;
	default:
		return -EINVAL;
	}
	if (slot < 0)
		return -EINVAL;
	size_t bytes = tag == CHANNEL_ID_TAG			   ? 8 :
		       tag == COMPUTE_ID_TAG || tag == COPY_ID_TAG ? 16 :
								     12;
	if (object_request(s, slot, tag, reply, bytes))
		return -EIO;
	h[7] = reply[0];
	return !reply[0] && copy_to_user(dst, reply + 1, size) ? -EFAULT : 0;
}
static noinline int check_channel(struct session *s, void __user *data,
				  int ordinal)
{
	struct channel_params cp = {}, expected = {};
	int i;
	if (!s->objects)
		return -EINVAL;
	if (ordinal % CONTEXT_CHANNELS == CHECKPOINT_CHANNEL) {
		if (s->r570 || ordinal != CHECKPOINT_CHANNEL ||
		    !s->objects->local[CP_NOTIFY] || !s->objects->local[CP_USERD] ||
		    !s->objects->bases[CP_FIFO] || !s->handles[VA_SLOT])
			return -EINVAL;
		if (copy_from_user(&cp, data, sizeof cp))
			return -EFAULT;
		checkpoint_channel(&expected, s->objects->local[CP_NOTIFY],
				   s->objects->local[CP_USERD], s->handles[VA_SLOT],
				   s->objects->bases[CP_FIFO]);
		return memcmp(&cp, &expected, sizeof cp) ? -EOPNOTSUPP : 0;
	}
	for (i = 0; i < PIN_FIRST; i++)
		if (s->objects->local[i] && s->objects->local[i] == s->local_window[ordinal / CONTEXT_CHANNELS])
			break;
	if (!data || !s->handles[context_slot(ordinal / CONTEXT_CHANNELS, CONTEXT_SLOT)] ||
	    !s->objects->local[notifier_buffer(ordinal)] || i == PIN_FIRST || !s->objects->bases[i])
		return -EINVAL;
	if (copy_from_user(&cp, data, class_bytes(CHANNEL_SLOT, s->r570)))
		return -EFAULT;
	channel_profile(&expected, s->objects->local[notifier_buffer(ordinal)],
			s->local_window[ordinal / CONTEXT_CHANNELS], s->handles[context_slot(ordinal / CONTEXT_CHANNELS, CONTEXT_SLOT)], s->objects->bases[i],
			ordinal, s->r570);
	if (memcmp(&cp, &expected, sizeof cp)) {
		pr_info("vnv: channel %d err=%d fifo=%d entries=%u flags=%x context=%d userd=%d off=%llu engine=%x\n",
			ordinal, cp.error == expected.error,
			cp.fifo == expected.fifo, cp.entries, cp.flags,
			cp.context == expected.context,
			cp.userd[0] == expected.userd[0], cp.offsets[0],
			cp.engine);
		return -EOPNOTSUPP;
	}
	return 0;
}
static int monitor_read(struct session *s, u32 *header, void __user *arg, int first)
{
	const struct monitor_query *q = monitoring + first;
	void __user *p = u64_to_user_ptr((u64)header[5] << 32 | header[4]);
	u32 prefix[10] = {};
	/* PCI info v2 contains seven output words and no input selectors. */
	u32 len = q->cmd == PCI_INFO_V2_CMD ? 0 : min_t(u32, q->size, sizeof(prefix));
	u32 *reply;
	int rc;

	if (!header[1] || header[1] != s->handles[monitor_slot(q)] ||
	    header[3] || header[6] != q->size)
		return -EINVAL;
	if (copy_from_user(prefix, p, len))
		return -EFAULT;
	/* NVML reuses the previous reply for the next threshold query.
	 * Match only the selector. The broker supplies a zeroed result area. */
	if (q->cmd == 0x20808546)
		len = sizeof(prefix[0]);
	/* CUDA leaves padding and output words uninitialized. Match the
	 * selector, count and both domain IDs. Only the fixed table entry
	 * reaches the host driver. */
	if (q->cmd == CUDA_CLOCK_RATES_CMD) {
		prefix[1] = prefix[2] = prefix[3] = 0;
		prefix[6] = prefix[7] = prefix[8] = 0;
	}
	/* Only the fan mask is initialized by the client. */
	if (q->cmd == 0x2080852f) {
		u32 mask = prefix[1];

		memset(prefix, 0, sizeof(prefix));
		prefix[1] = mask;
	}
	for (int i = first; i < ARRAY_SIZE(monitoring); i++) {
		u8 request[2] = { MONITOR_TAG, i };
		bool reusable;

		if (monitoring[i].cmd != q->cmd || monitoring[i].size != q->size ||
		    memcmp(prefix, monitoring[i].input, len))
			continue;
		/* The stock driver repeats utilization and P-state reads in
		 * tight loops. Only reuse a successful reply under s->lock.
		 * Hits never extend the deadline or cross a broker exchange. */
		reusable = utilization_sample(&monitoring[i]) ||
			   (q->cmd == PSTATE_CMD && q->size == sizeof(u32));
		if (reusable && !s->broken && s->sample_index == i &&
		    ktime_get_ns() < s->sample_until) {
			header[7] = 0;
			return copy_to_user(p, s->sample, q->size) ||
				       copy_to_user(arg, header, 8 * sizeof(u32)) ?
				       -EFAULT : 0;
		}
		reply = kvmalloc(q->size + 4, GFP_KERNEL);
		if (!reply)
			return -ENOMEM;
		rc = exchange(s, request, sizeof(request), reply, q->size + 4);
		if (!rc) {
			header[7] = reply[0];
			if (reusable && !reply[0]) {
				s->sample_index = i;
				memcpy(s->sample, reply + 1, q->size);
				s->sample_until = ktime_get_ns() + NSEC_PER_MSEC;
			}
			if ((!reply[0] && copy_to_user(p, reply + 1, q->size)) ||
			    copy_to_user(arg, header, 8 * sizeof(u32)))
				rc = -EFAULT;
		}
		kvfree(reply);
		return rc;
	}
	header[7] = 0x56;
	return copy_to_user(arg, header, 8 * sizeof(u32)) ? -EFAULT : 0;
}

/* Slots below PIN_FIRST are assigned from the first hole. A small client
 * should not scan the full segmented-heap capacity on every allocation.
 * Pinned objects have a separate high-water mark. Always check system
 * objects. The owner lock protects both the handles and the bounds.
 */
static unsigned int allocation_slot(const struct session *s, u32 handle)
{
	if (handle && s->objects)
		for (unsigned int i = 0; i < s->objects->local_end; i++)
			if (s->objects->local[i] == handle)
				return i;
	return PIN_FIRST;
}

static bool local_in_use(const struct session *s, u32 handle)
{
	if (handle && (handle == s->p2p_object || handle == s->master_object))
		return true;
	if (!handle || !s->objects)
		return false;
	if (allocation_slot(s, handle) != PIN_FIRST)
		return true;
	for (unsigned i = PIN_FIRST; i < PIN_FIRST + s->objects->pin_end; i++)
		if (s->objects->local[i] == handle)
			return true;
	for (unsigned i = SYSTEM_SLOT; i < LOCAL_SLOTS; i++)
		if (s->objects->local[i] == handle)
			return true;
	return false;
}

static void set_local(struct session *s, unsigned slot, u32 handle)
{
	s->objects->local[slot] = handle;
	if (slot < PIN_FIRST)
		__clear_bit(slot, s->objects->registered);
	if (slot < PIN_FIRST && slot >= s->objects->local_end)
		s->objects->local_end = slot + 1;
}

/* Restrict CUDA IPC to a local allocation in this VM. The broker resolves
 * both synthetic IDs and never forwards a guest handle to RM. */
static int ipc_local(struct session *s, bool publish, void __user *arg)
{
	u32 h[7], reply[3];
	u8 req[11] = { IPC_LOCAL };
	unsigned int n = publish ? 6 : 7;
	int slot;

	if (copy_from_user(h, arg, n * sizeof(u32)))
		return -EFAULT;
	if (!s->device || h[0] != s->id)
		return -EINVAL;
	if (publish) {
		if (!h[1] || h[2] != s->id || h[3] != 1 || h[4] != 1)
			return -EOPNOTSUPP;
		slot = allocation_slot(s, h[1]);
		if (slot == PIN_FIRST)
			return -EINVAL;
		memcpy(req + 3, &h[0], 8);
	} else {
		if (h[1] != s->device || !h[2] || !h[3] || !h[4] ||
		    h[3] == s->id || h[5] || h[2] == s->cc_object)
			return -EINVAL;
		for (int i = 0; i < SLOT_COUNT; i++)
			if (s->handles[i] == h[2])
				return -EINVAL;
		if (local_in_use(s, h[2]))
			return -EINVAL;
		for (slot = 0; slot < PIN_FIRST && s->objects->local[slot]; slot++)
			;
		if (slot == PIN_FIRST)
			return -ENOSPC;
		memcpy(req + 3, &h[3], 8);
	}
	req[1] = slot;
	req[2] = slot >> 8;
	if (exchange(s, req, sizeof req, reply, sizeof reply))
		return -EIO;
	if (!reply[0] && !publish) {
		set_local(s, slot, h[2]);
		/* Keep the length for UVM validation. Only the exporting process
		 * owns the backing bytes for NVML private memory accounting. */
		memcpy(&s->objects->bytes[slot], reply + 1, 8);
		__set_bit(slot, s->objects->imported);
	}
	h[n - 1] = reply[0];
	return copy_to_user(arg, h, n * sizeof(u32)) ? -EFAULT : 0;
}
/* CUPTI needs a second RM root while CUDA is active. Its device handles
 * belong to a separate broker connection, never to the compute client. */
static int open_discovery(struct session *owner)
{
	struct session *s;
	u8 gpu;
	int rc;

	if (owner->discovery)
		return owner->discovery->id ? -EOPNOTSUPP : 0;
	rc = open_session(&s, false);
	if (rc)
		return rc;
	if (fetch(s, 'g', &gpu, 1) || gpu != 1) {
		close_session(s);
		return -EIO;
	}
	owner->discovery = s;
	return 0;
}

static bool is_discovery(struct session *s, u32 id)
{
	return id && s->discovery && id == s->discovery->id;
}

static bool discovery_query(u32 cmd)
{
	switch (cmd) {
	case 0x101: /* build version */
	case 0x201: /* GPU enumeration */
	case 0x202:
	case 0x205:
	/* CUDA verifies the restore target on a temporary client. */
	case 0x800280:
	case 0x2080014a:
	case 0x20801801:
	case 0x20801803:
	case 0x20801823:
	case 0x2080182a:
	case 0x20800102: /* GPU info */
	case 0x2080121b: /* SM order */
	case 0x20801701: /* architecture */
	case GR_FS_INFO:
	case TIMER_SAMPLE_CMD:
		return true;
	default:
		return false;
	}
}

/* CUPTI compares GPU events to guest CPU timestamps. Center the host
 * sample burst in the guest request interval, retaining relative timings.
 * OS time is in microseconds. The TSC runs at the host rate on this VMM. */
static u64 guest_sample(u8 clock)
{
	if (clock == 2)
		return rdtsc_ordered();
	return clock == 1 ? ktime_get_real_ns() / 1000 : 0;
}

static void translate_samples(u32 *params, u8 count, u64 before, u64 after)
{
	/* Eight-byte header followed by (CPU, GPU) pairs. */
	u8 *samples = (u8 *)params + 8;
	u64 first = get_unaligned_le64(samples);
	u64 last = get_unaligned_le64(samples + (count - 1) * 16);
	u64 offset;

	if (after < before || last < first)
		return;
	offset = before + (after - before) / 2 - first - (last - first) / 2;
	for (int i = 0; i < count; i++, samples += 16)
		put_unaligned_le64(get_unaligned_le64(samples) + offset, samples);
}

/* A shareable descriptor is an otherwise unused NVIDIA control file. The
 * broker owns its RM file and returns a non-recycled, VM-local identifier. */
static int attach_share(struct session *s, void __user *arg)
{
	u32 selected[32];
	struct share_request req = { .tag = SHARE_FD, .op = SHARE_ATTACH };
	struct share_reply reply;

	if (copy_from_user(selected, arg, sizeof(selected)))
		return -EFAULT;
	if (s->id || s->share_id || s->primary || !selected[0] ||
	    memchr_inv(selected + 1, 0, sizeof(selected) - sizeof(u32)))
		return -EINVAL;
	req.id = selected[0];
	if (exchange(s, &req, sizeof(req), &reply, sizeof(reply)))
		return -EIO;
	if (reply.status || !reply.value)
		return -EINVAL;
	smp_store_release(&s->share_id, reply.value);
	return 0;
}

/* A pool allocation can span multiple RM objects. Validate the entire
 * batch before publishing any handles. Send only used slots on the wire. */
struct share_batch {
	struct share_request req;
	u16 slots[SHARE_EXPORT_MAX];
};

static int share_control(struct session *s, u32 *header, void __user *arg,
			 void __user *params)
{
	struct share_export *out = NULL;
	struct share_import in;
	struct share_info info = { .instance = U32_MAX };
	struct share_batch *batch;
	struct share_reply *reply = NULL;
	struct session *share;
	struct file *file;
	int fd, rc = -EINVAL;
	unsigned int replies = 1;

	if (!s->device || !s->objects)
		return -EINVAL;
	batch = kzalloc(sizeof(*batch), GFP_KERNEL);
	if (!batch)
		return -ENOMEM;
	batch->req.tag = SHARE_FD;
	if (header[2] == SHARE_EXPORT && header[6] == sizeof(*out)) {
		out = memdup_user(params, sizeof(*out));
		if (IS_ERR(out)) {
			kfree(batch);
			return PTR_ERR(out);
		}
		if (out->device != s->device || !out->count ||
		    out->count > ARRAY_SIZE(batch->slots))
			goto done;
		fd = out->fd;
		batch->req.op = SHARE_PUBLISH;
		batch->req.capacity = out->capacity;
		batch->req.index = out->index;
		batch->req.count = out->count;
		for (unsigned int i = 0; i < out->count; i++) {
			u32 handle = out->objects[i];
			unsigned int slot = allocation_slot(s, handle);

			if (slot == PIN_FIRST && (handle || out->count != 1))
				goto done;
			batch->slots[i] = slot;
		}
	} else if (header[2] == SHARE_IMPORT && header[6] == sizeof(in)) {
		unsigned int slot = 0;

		if (copy_from_user(&in, params, sizeof(in))) {
			rc = -EFAULT;
			goto done;
		}
		if (in.parent != s->device || !in.count || in.count > ARRAY_SIZE(in.objects))
			goto done;
		for (unsigned int i = 0; i < in.count; i++) {
			u32 handle = in.objects[i];

			if (!handle || handle == s->cc_object || local_in_use(s, handle))
				goto done;
			for (int j = 0; j < SLOT_COUNT; j++)
				if (s->handles[j] == handle)
					goto done;
			for (unsigned int j = 0; j < i; j++)
				if (in.objects[j] == handle)
					goto done;
			while (slot < PIN_FIRST && s->objects->local[slot])
				slot++;
			if (slot == PIN_FIRST) {
				rc = -ENOSPC;
				goto done;
			}
			batch->slots[i] = slot++;
		}
		fd = in.fd;
		batch->req.op = SHARE_RECEIVE;
		batch->req.index = in.index;
		batch->req.count = replies = in.count;
	} else if (header[2] == SHARE_INFO && header[6] == sizeof(info)) {
		if (get_user(fd, (int __user *)params)) {
			rc = -EFAULT;
			goto done;
		}
	} else {
		goto done;
	}

	file = fget(fd);
	if (!file) {
		rc = -EBADF;
		goto done;
	}
	if (file->f_op != &ops || imajor(file_inode(file)) != 195 ||
	    iminor(file_inode(file)) != 255)
		goto put;
	share = file->private_data;
	/* fget pins the dedicated descriptor. Its ID and initial metadata
	 * are published once. Concurrent readers need no second session lock. */
	batch->req.id = smp_load_acquire(&share->share_id);
	if (s == share || !batch->req.id)
		goto put;
	if (header[2] == SHARE_INFO) {
		info.capacity = smp_load_acquire(&share->share_capacity);
		if (!info.capacity)
			goto put;
		info.fd = fd;
		memcpy(info.metadata, share->share_metadata, sizeof(info.metadata));
		if (copy_to_user(params, &info, sizeof(info))) {
			rc = -EFAULT;
			goto put;
		}
		header[7] = 0;
	} else {
		reply = kcalloc(replies, sizeof(*reply), GFP_KERNEL);
		if (!reply) {
			rc = -ENOMEM;
			goto put;
		}
		rc = exchange(s, batch, sizeof(batch->req) + batch->req.count * sizeof(u16),
			      reply, replies * sizeof(*reply));
		if (rc)
			goto put;
		header[7] = reply->status;
		if (!reply->status && out && out->capacity) {
			memcpy(share->share_metadata, out->metadata, sizeof(out->metadata));
			smp_store_release(&share->share_capacity, out->capacity);
		} else if (!reply->status && !out) {
			for (unsigned int i = 0; i < replies; i++) {
				unsigned int slot = batch->slots[i];

				set_local(s, slot, in.objects[i]);
				__set_bit(slot, s->objects->imported);
				s->objects->bytes[slot] = reply[i].bytes;
				in.types[i] = reply[i].value;
			}
			if (copy_to_user(params, &in, sizeof(in))) {
				rc = -EFAULT;
				goto put;
			}
		}
	}
	rc = copy_to_user(arg, header, 8 * sizeof(u32)) ? -EFAULT : 0;
put:
	fput(file);
done:
	kfree(reply);
	kfree(batch);
	kfree(out);
	return rc;
}
/* CUDA queries the imported memory's surface properties before mapping. */
static int share_surface(struct session *s, u32 *header, void __user *arg)
{
	struct share_request req = { .tag = SHARE_FD, .op = SHARE_SURFACE };
	u64 desc[2];
	u32 values[6], reply[4];
	void __user *p = u64_to_user_ptr((u64)header[5] << 32 | header[4]);

	if (!s->objects || !s->id || header[0] != s->id || !header[1] ||
	    header[3] || header[6] != sizeof(desc))
		return -EINVAL;
	req.slot = allocation_slot(s, header[1]);
	if (req.slot == PIN_FIRST ||
	    !test_bit(req.slot, s->objects->imported))
		return -EINVAL;
	if (copy_from_user(desc, p, sizeof(desc)))
		return -EFAULT;
	if ((u32)desc[0] != 3)
		return -EINVAL;
	p = u64_to_user_ptr(desc[1]);
	if (copy_from_user(values, p, sizeof(values)))
		return -EFAULT;
	if (values[0] != 7 || values[2] != 1 || values[4] != 9)
		return -EINVAL;
	if (exchange(s, &req, sizeof(req), reply, sizeof(reply)))
		return -EIO;
	header[7] = reply[0];
	for (int i = 0; i < 3; i++)
		values[2 * i + 1] = reply[i + 1];
	if (!header[7] && copy_to_user(p, values, sizeof(values)))
		return -EFAULT;
	return copy_to_user(arg, header, 8 * sizeof(u32)) ? -EFAULT : 0;
}

/* R620 restore asks to reuse guest VAs. Host mapping flags and
 * permissions stay fixed for each of the three register windows. */
static bool map_flags_match(int index, u32 flags)
{
	u32 expected = window_flags(index);

	return flags == expected ||
	       (index < LOCAL_INDEX && flags == (expected | 0x40000U));
}

/* R620 leaves notifier VMAs behind after releasing the entire RM root.
 * A fresh VMM cannot inherit their PFNs. Only retire the exact single-page
 * mappings of this client, after the broker acknowledged revocation. */
static void retire_notifiers(struct file *ctl, struct session *s)
{
	struct mm_struct *mm = current->mm;

	if (mmap_write_lock_killable(mm))
		return;
	for (int i = NOTIFY_SLOT; i < AUX_SLOT; i++) {
		unsigned index = memory_window(i);
		unsigned long addr = smp_load_acquire(&s->mapped[index]);
		struct vm_area_struct *vma;
		struct session *window;

		if (!addr)
			continue;
		vma = vma_lookup(mm, addr);
		if (!vma || vma->vm_start != addr || vma->vm_end != addr + PAGE_SIZE ||
		    !vma->vm_file || vma->vm_file->f_op != &ops)
			continue;
		window = vma->vm_file->private_data;
		if (window->primary == ctl && window->window && window->window_index == index)
			do_munmap(mm, addr, PAGE_SIZE, NULL);
	}
	mmap_write_unlock(mm);
}

static int command(struct file *ctl, struct session *s, u32 op,
		   void __user *arg)
{
	u32 header[12] = {};
	u32 n = _IOC_SIZE(op);
	if (s->share_id)
		return -EINVAL;
	if (op == _IOWR('F', 212, u32[32]))
		return attach_share(s, arg);
	if (op == _IOWR('F', 0x35, u32[6]))
		return ipc_local(s, true, arg);
	if (op == _IOWR('F', 0x34, u32[7]))
		return ipc_local(s, false, arg);
	if (op == _IOWR('F', 0x5e, u32[10]) || op == _IOWR('F', 0x4f, u32[8])) {
		u8 ok;
		if (copy_from_user(header, arg, n))
			return -EFAULT;
		int index = header[2] == s->shared_data	 ? SHARED_INDEX :
							   header[2] == s->bar1;
		for (int c = 0; c < GPU_CONTEXTS; c++)
			if (header[2] && header[2] == s->local_window[c])
				index = local_index(c);
		for (int i = SYSTEM_SLOT; s->objects && i < LOCAL_SLOTS; i++)
			if (header[2] == s->objects->local[i])
				index = memory_window(i);
		if (!s->window_active[index] || !header[2] ||
		    header[0] != s->id ||
		    header[1] != (window_kind(index) >= SYSTEM_INDEX ? s->device :
							  s->subdevice) ||
		    (index < LOCAL_INDEX &&
		     header[2] != s->handles[USER_SLOT + index]))
			return -EINVAL;
		u64 old = (u64)header[5] << 32 | header[4];
		if (old != s->published[index])
			return -EINVAL;
		if (n == 40) {
			u64 addr = (u64)header[7] << 32 | header[6];
			if (!addr || addr != smp_load_acquire(&s->mapped[index]) || old)
				return -EINVAL;
			if (window_op(s, UPDATE_USER_WINDOW, index, &ok) || !ok)
				return -EIO;
			s->published[index] = addr;
			header[8] = 0;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[7] != (window_flags(index) & 3) &&
		    !map_flags_match(index, header[7]))
			return -EINVAL;
		if (window_op(s, UNMAP_USER_WINDOW, index, &ok) || !ok)
			return -EIO;
		header[6] = 0;
		return copy_to_user(arg, header, n) ? -EFAULT : 0;
	}
	if (op == _IOWR('F', 0x4e, u32[14])) {
		// Request only the current client's bounded register object.
		struct {
			u32 client, device, object, pad;
			u64 offset, length, address;
			u32 status, flags, fd, reserved;
		} req;
		if (copy_from_user(&req, arg, sizeof req))
			return -EFAULT;
		u16 slot = 0;
		if (!s->objects)
			return -EINVAL;
		while (slot < LOCAL_SLOTS && req.object != s->objects->local[slot])
			slot++;
		if (pinned_slot(slot))
			return -EINVAL;
		int index = slot < PIN_FIRST ? local_index(setup_context(s)) :
			    slot < LOCAL_SLOTS ? memory_window(slot) :
			    req.object == s->shared_data ?
						 SHARED_INDEX :
						 req.object == s->bar1;
		if (!s->id || req.client != s->id || !req.object ||
		    (index < LOCAL_INDEX &&
		     req.object != s->handles[USER_SLOT + index]) ||
		    req.device !=
			    (window_kind(index) >= SYSTEM_INDEX ? s->device : s->subdevice))
			return -EINVAL;
		if (req.length != map_request_bytes(index, s->r570))
			pr_info("vnv: map index=%d bytes=%llu flags=%x\n",
				index, req.length, req.flags);
		if (req.length != map_request_bytes(index, s->r570) || req.offset ||
		    req.address || !map_flags_match(index, req.flags))
			return -EINVAL;
		struct file *gpu = fget(req.fd);
		if (!gpu)
			return -EBADF;
		int rc = -EINVAL;
		if (gpu != ctl && gpu->f_op == &ops &&
		    imajor(file_inode(gpu)) == 195 &&
		    iminor(file_inode(gpu)) ==
			    (control_window(index) ?
				     255 :
				     0)) {
			struct session *target = gpu->private_data;
			// Registration takes the GPU lock before the control lock. Never wait
			// in the opposite order.
			if (!mutex_trylock(&target->lock)) {
				rc = -EBUSY;
				goto out_gpu;
			}
			if (!target->used && !target->primary &&
			    !target->window && !s->window_active[index]) {
				u32 reply[2];
				u8 request[5] = { MAP_USER_SUBDEVICE, index, index >> 8 };
				memcpy(request + 3, &slot, 2);
				rc = exchange(s, request,
					      window_kind(index) == LOCAL_INDEX ? 5 : 3,
					      reply, sizeof reply);
				if (!rc) {
					req.status = reply[0];
					if (!req.status) {
						target->primary = get_file(ctl);
						target->window = true;
						target->window_index = index;
						target->r570 = s->r570;
						s->window_active[index] = true;
						if (window_kind(index) == LOCAL_INDEX)
							s->local_window[setup_context(s)] =
								req.object;
						req.flags = reply[1];
						/* Prepare the mapping while the control lock is held.
						 * mmap cannot wait for a concurrent ioctl which may
						 * fault user memory under that same lock. */
						if (index >= LOCAL_INDEX) {
							u8 map[3] = { MMAP_USER_WINDOW, index, index >> 8 };
							rc = exchange(s, map, sizeof map,
								      &target->prepared,
								      sizeof(target->prepared));
							if (rc || !target->prepared.status)
								rc = -EIO;
						}
					}
					if (copy_to_user(arg, &req, sizeof req))
						rc = -EFAULT;
				}
			}
			mutex_unlock(&target->lock);
		}
out_gpu:
		fput(gpu);
		return rc;
	}
	if (op == _IOWR('F', 210, u32[18])) {
		struct {
			u32 cmd, reply;
			char str[64];
		} v;
		char driver[64];
		if (copy_from_user(&v, arg, sizeof v))
			return -EFAULT;
		if (fetch(s, 'V', driver, sizeof driver))
			return -EIO;
		if (v.cmd == '2') {
			memcpy(v.str, driver, sizeof driver);
			v.reply = 1;
		} else if (!v.cmd)
			v.reply = !strncmp(driver, v.str, sizeof driver);
		else
			return -EINVAL;
		return copy_to_user(arg, &v, sizeof v) ? -EFAULT : 0;
	}
	if (op == _IOWR('F', 214, u64)) {
		// Never change the host driver NUMA setting on behalf of the guest.
		static atomic64_t block_size = ATOMIC64_INIT(0);
		u64 value, previous;
		if (get_user(value, (u64 __user *)arg))
			return -EFAULT;
		previous = atomic64_cmpxchg(&block_size, 0, value);
		return previous && previous != value ? -EBUSY : 0;
	}
	if (op == _IOWR('F', 200, u8[2304])) {
		u16 ids[4];
		if (fetch(s, 'C', ids, sizeof ids))
			return -EIO;
		if (clear_user(arg, n) || put_user(1, (u8 __user *)arg) ||
		    copy_to_user(arg + 12, ids, sizeof ids))
			return -EFAULT;
		return 0;
	}
	if (op == _IOWR('F', 0x2b, u32[8]) || op == _IOWR('F', 0x2b, u32[12])) {
		if (copy_from_user(header, arg, n))
			return -EFAULT;
		if (!header[3] && s->id && !memchr_inv(header, 0, n)) {
			int rc;

			/* Restore holds an enumeration root until the new compute
			 * root is fully initialized. Park only the idle probe, before
			 * any GPU file or object is bound to this connection. */
			if (s->attached_probe && !s->probe && !s->gpu_opened &&
			    !s->device && !s->cc_object && !s->objects && !s->broken) {
				rc = open_session(&s->probe, false);
				if (rc)
					return rc;
				swap(s->socket, s->probe->socket);
				swap(s->id, s->probe->id);
				s->attached_probe = false;
			} else {
				rc = open_discovery(s);
				if (rc)
					return rc;
				s = s->discovery;
			}
		} else if (is_discovery(s, header[0])) {
			if (header[3] != 0x80 && header[3] != 0x2080) {
				header[n == 32 ? 7 : 10] = 0x22;
				return copy_to_user(arg, header, n) ? -EFAULT : 0;
			}
			s = s->discovery;
		}
		if (local_in_use(s, header[2]))
			return -EINVAL;
		if (s->cc_object && header[2] == s->cc_object)
			return -EINVAL;
		/* R570 queries masks through a master handle. Never expose a
		 * hardware mapping for this guest-local object. */
		if (header[3] == MASTER_CLASS && s->r570) {
			if (!s->id || !s->subdevice || s->master_object ||
			    header[0] != s->id || header[1] != s->subdevice ||
			    !header[2] || header[2] == s->id || header[n == 32 ? 6 : 8] ||
			    (n == 48 && (header[6] || header[7] || header[9])))
				return -EINVAL;
			for (int i = 0; i < SLOT_COUNT; i++)
				if (header[2] == s->handles[i])
					return -EINVAL;
			s->master_object = header[2];
			header[n == 32 ? 7 : 10] = 0;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		/* R570 registers its own VA even with one GPU. This handle
		 * exists only in this guest. No host P2P mapping is exported. */
		if (header[3] == 0x503c && s->r570) {
			u32 flags;
			u32 len = header[n == 32 ? 6 : 8];
			void __user *data = u64_to_user_ptr((u64)header[5] << 32 | header[4]);
			if (!s->id || !s->subdevice || s->p2p_object ||
			    header[0] != s->id || header[1] != s->subdevice ||
			    !header[2] || header[2] == s->id || (len && len != 4) ||
			    (n == 48 && (header[6] || header[7] || header[9])) ||
			    copy_from_user(&flags, data, 4) || flags > 2)
				return -EINVAL;
			for (int i = 0; i < SLOT_COUNT; i++)
				if (header[2] == s->handles[i])
					return -EINVAL;
			s->p2p_object = header[2];
			header[n == 32 ? 7 : 10] = 0;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		/* The virtual device has no confidential computing mode. Keep
		 * this read-only capabilities object entirely in the guest.
		 */
		if (header[3] == 0xcb33) {
			u32 client;
			void __user *data = u64_to_user_ptr((u64)header[5] << 32 | header[4]);
			if (!s->id || s->cc_object || header[0] != s->id ||
			    header[1] != s->id || !header[2] ||
			    (n == 48 && (header[6] || header[7] || header[9])) ||
			    (header[n == 32 ? 6 : 8] && header[n == 32 ? 6 : 8] != 4))
				return -EINVAL;
			for (int i = 0; i < SLOT_COUNT; i++)
				if (header[2] == s->handles[i])
					return -EINVAL;
			if (data && (copy_from_user(&client, data, sizeof client) ||
				     (client && client != s->id)))
				return -EINVAL;
			s->cc_object = header[2];
			header[n == 32 ? 7 : 10] = 0;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[3] == 0x40 || header[3] == 0x3e) {
			u32 params[32], expected[32] = {}, reply[7];
			u8 req[11] = { ALLOC_LOCAL };
			u16 slot = 0;
			void __user *data = u64_to_user_ptr(
				(u64)header[5] << 32 | header[4]);
			if (!s->device || header[0] != s->id ||
			    header[1] != s->device || !header[2] ||
			    (n == 48 &&
			     (header[6] || header[7] || header[9])) ||
			    (header[n == 32 ? 6 : 8] &&
			     header[n == 32 ? 6 : 8] != sizeof params))
				return -EINVAL;
			for (int i = 0; i < SLOT_COUNT; i++)
				if (header[2] == s->handles[i])
					return -EINVAL;
			if (copy_from_user(params, data, sizeof params))
				return -EFAULT;
			unsigned int end = PIN_FIRST;
			bool checkpoint = !s->r570 &&
				(params[7] == 8 || (params[7] == 4 && params[16] == 4096));
			if (checkpoint) {
				if (header[3] == 0x40)
					slot = CP_USERD;
				else if (params[1] == 13)
					slot = CP_NOTIFY;
				else if (params[7] == 4)
					slot = CP_SIGNAL;
				else if (params[16] == 0x9000)
					slot = CP_COMMAND;
				else
					slot = params[16] == 65536 ? CP_METADATA : CP_STAGING;
				end = slot + (slot == CP_USERD || slot == CP_STAGING ||
					      slot == CP_METADATA ? 2 : 1);
				checkpoint_params(expected, s->device, slot);
			} else if (header[3] == 0x3e) {
				/* Restore supplies the page-rounded size returned by RM. */
				if (s->probe && params[16] == EXCEPTION_PAGES)
					params[16] = EXCEPTION_BYTES;
				if (params[16] == (s->r570 ? R570_EXCEPTION_BYTES : EXCEPTION_BYTES)) {
					slot = EXCEPTION_MEMORY;
					end = EXCEPTION_MEMORY + 1;
				} else if (params[1] == 13) {
					slot = NOTIFY_SLOT;
					end = AUX_SLOT;
					/* R620 restores its 16 channel notifiers in reverse
					 * allocation order. check_channel still requires an
					 * exact handle match for each channel. */
					if (s->probe) {
						end = NOTIFY_SLOT + 16;
						while (end > NOTIFY_SLOT && s->objects->local[end - 1])
							end--;
						if (end == NOTIFY_SLOT)
							return -ENOSPC;
						slot = end - 1;
					}
				} else if (params[6] == 0x5a000000 &&
					   params[16] == LOCAL_BYTES) {
					slot = CACHED_SLOT;
					end = CP_NOTIFY;
				} else if (params[6] == 0x5a000000) {
					slot = SYSTEM_SLOT;
					end = NOTIFY_SLOT;
				} else if (params[7] == 4) {
					slot = AUX_SLOT;
					end = AUX_SLOT + 1;
				} else {
					slot = AUX_SLOT + 1;
					end = EXCEPTION_MEMORY;
				}
				system_params(expected,
					      notifier_slot(slot) ?
						      s->device :
						      s->id,
					      slot, s->r570);
			} else {
				local_params(expected, s->id);
				if (s->r570 && params[6] == HUGE_ATTR &&
				    allocation_bytes(params + 16) == LOCAL_BYTES) {
					req[0] = ALLOC_HUGE;
					expected[6] = HUGE_ATTR;
				}
				if (params[6] == POOL_ATTR) {
					req[0] = ALLOC_POOL;
					expected[6] = POOL_ATTR;
				}
				u64 bytes = allocation_bytes(params + 16);
				if (bytes > MAX_DEVICE_BYTES) {
					header[n == 32 ? 7 : 10] = RM_NO_MEMORY;
					return copy_to_user(arg, header, n) ? -EFAULT : 0;
				}
				if (!bytes)
					return -EINVAL;
				expected[16] = params[16];
				expected[17] = params[17];
			}
			memcpy(req + 3, &params[16], 8);
			if (memcmp(params, expected, sizeof params)) {
				pr_info_ratelimited(
					"vnv: local unsupported type=%x flags=%x attr=%x/%x size=%x:%x align=%x\n",
					params[1], params[2], params[6],
					params[7], params[17], params[16],
					params[18]);
				return -EOPNOTSUPP;
			}
			unsigned int offset = setup_context(s) * CONTEXT_BUFFERS;
			if (!checkpoint && header[3] == 0x3e) {
				slot += offset;
				end += offset;
			}
			while (slot < end && s->objects->local[slot])
				slot++;
			// A CUDA pool needs another ordinary 2 MiB auxiliary
			// buffer. Reuse an idle same-size window, retaining the
			// validated auxiliary profile and skipping exception memory.
			if (slot == end && end == EXCEPTION_MEMORY + offset) {
				req[0] = ALLOC_POOL;
				slot = CACHED_SLOT + offset;
				end = CP_NOTIFY + offset;
				while (slot < end && s->objects->local[slot])
					slot++;
			}
			if (slot == end && header[3] == 0x40) {
				header[n == 32 ? 7 : 10] = RM_NO_MEMORY;
				return copy_to_user(arg, header, n) ? -EFAULT : 0;
			}
			if (slot == end)
				return -ENOSPC;
			memcpy(req + 1, &slot, 2);
			if (exchange(s, req, sizeof req, reply, sizeof reply))
				return -EIO;
			if (!reply[0]) {
				set_local(s, slot, header[2]);
				params[6] = reply[1];
				params[7] = reply[2];
				params[22] = reply[3];
				params[23] = reply[4];
				params[16] = reply[5];
				params[17] = reply[6];
				s->objects->bytes[slot] = allocation_bytes(reply + 5);
				if (charged_slot(slot)) {
					if (slot < PIN_FIRST)
						__clear_bit(slot, s->objects->imported);
					account_alloc(s, s->objects->bytes[slot]);
				}
				if (copy_to_user(data, params, sizeof params))
					return -EFAULT;
			}
			header[n == 32 ? 7 : 10] = reply[0];
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		int setup = setup_context(s);
		for (int pos = 1; pos < SLOT_COUNT; pos++) {
			int idx = slot_kind(pos), ordinal = slot_channel(pos);
			int ctx = slot_context(pos);
			if (idx > GROUP_SLOT && idx < CHANNEL_SLOT && ctx != setup)
				continue;
			if ((idx >= EVENT_SLOT && idx <= EVENT_COMPUTE_3) ||
			    header[3] != gpu_class(idx, s->r570))
				continue;
			u32 params[32] = { 0 }, len = class_bytes(idx, s->r570);
			u32 parent = s->handles[slot_parent(pos)],
			    *slot = &s->handles[pos];
			u32 status;
			void __user *data = u64_to_user_ptr(
				(u64)header[5] << 32 | header[4]);
			if (idx == USER_SLOT && data)
				continue;
			if (idx == BAR1_SLOT && !data)
				return -EINVAL;
			if (idx == CHANNEL_SLOT && *slot)
				continue;
			if (idx >= CHANNEL_SLOT && header[1] != parent)
				continue;
			if (idx >= GROUP_SLOT && idx <= COPY_GROUP_C && *slot)
				continue;
			if (idx == VA_SLOT && *slot)
				continue;
			if (idx == LOCAL_VA_SLOT && !s->handles[VA_SLOT])
				return -EINVAL;
			if (idx != CHANNEL_SLOT && len > sizeof params)
				return -EINVAL;
			if (!s->id || !parent || header[0] != s->id ||
			    header[1] != parent || *slot || !header[2] ||
			    header[2] == s->id || header[2] == parent ||
			    header[2] == s->device ||
			    (n == 48 &&
			     (header[6] || header[7] || header[9])) ||
			    (header[n == 32 ? 6 : 8] &&
			     header[n == 32 ? 6 : 8] != len))
				return -EINVAL;
			for (int j = 0; j < SLOT_COUNT; j++)
				if (header[2] == s->handles[j])
					return -EINVAL;
			if (!len && data)
				return -EINVAL;
			if (idx == CHANNEL_SLOT) {
				int rc = check_channel(s, data, ordinal);
				if (rc)
					return rc;
			} else if (data &&
				   copy_from_user(params, data,
						  idx == COMPUTE_SLOT ? 8 :
									len))
				return -EFAULT;

			if (idx == EXCEPTION_SLOT) {
				if (params[0] || params[1] != s->id ||
				    !params[2] ||
				    params[2] != s->handles[context_slot(ctx, COMPUTE_SLOT)]) {
					pr_info("vnv: exception scope empty=%d self=%d first=%d\n",
						!params[0], params[1] == s->id,
						params[2] ==
							s->handles[context_slot(ctx, COMPUTE_SLOT)]);
					return -EINVAL;
				}
				params[1] = params[2] = 0;
			}
			if (idx == RESERVE_SLOT) {
				u32 expected[32] = {};
				reserve_params(expected, s->id,
					       s->handles[LOCAL_VA_SLOT]);
				if (!s->handles[LOCAL_VA_SLOT] ||
				    memcmp(params, expected, sizeof params)) {
					pr_info_ratelimited(
						"vnv: reserve mismatch self=%d\n",
						params[0] == s->id);
					return -EINVAL;
				}
				memset(params, 0, sizeof params);
			}
			if (idx == VA_SLOT || idx == LOCAL_VA_SLOT) {
				if (params[1] !=
					    (idx == VA_SLOT ? VA_FLAGS : 0) ||
				    params[10] != (idx == VA_SLOT ?
							   VA_BASE :
							   LOCAL_VA_BASE) ||
				    params[11] || params[12])
					return -EOPNOTSUPP;
				params[1] = params[10] = 0;
			}
			if (idx == CONTEXT_SLOT) {
				if (!params[0] ||
				    params[0] != s->handles[VA_SLOT] ||
				    params[1] != 1)
					return -EINVAL;
				params[0] = params[1] = 0;
			}
			if (idx >= GROUP_SLOT && idx <= COPY_GROUP_C) {
				if (!s->r570 && idx == COPY_GROUP_C)
					continue;
				if (params[3] != group_engine(idx, s->r570))
					continue;
				if (s->r570)
					params[4] &= 0xff; /* trailing padding */
				if (params[5] ||
				    params[2] !=
					    (idx == GROUP_SLOT ?
						     0 :
						     s->handles[VA_SLOT])) {
					pr_info("vnv: group engine=%x va=%d\n",
						params[3],
						params[2] ==
							s->handles[VA_SLOT]);
					return -EOPNOTSUPP;
				}
				params[2] = params[3] = 0;
			}
			if (idx == COPY_SLOT && (s->r570 ||
			    slot_kind(group_for(ordinal)) != GROUP_SLOT)) {
				if (params[1] != copy_engine(ordinal, s->r570)) {
					pr_info("vnv: copy engine=%x\n",
						params[1]);
					return -EOPNOTSUPP;
				}
				params[1] = 0;
			}
			if (idx == BAR1_SLOT) {
				// little-endian bBar1Mapping=1, bPriv=0, broker builds params independently
				if (params[0] != 1)
					return -EOPNOTSUPP;
				params[0] = 0;
			}
			u8 alloc = rm_classes[idx].alloc;
			if (idx == DEVICE_SLOT && params[1] == s->id &&
			    (!params[12] || params[12] == 2)) {
				alloc = params[12] ? 's' : SELF_DEVICE;
				params[1] = params[12] = 0;
			}
			if (params[0] || params[1] || params[2] || params[3] ||
			    params[4] || params[12] || memchr_inv(params + 6, 0, 24)) {
				pr_info_ratelimited(
					"vnv: object=%x index=%u link=%u self=%d mode=%u flags=%x\n",
					header[3], params[0], !!params[1],
					params[1] == s->id, params[12],
					params[4]);
				return -EOPNOTSUPP;
			}
			if (idx == DEVICE_SLOT && !s->objects) {
				s->objects = kvzalloc(sizeof(*s->objects), GFP_KERNEL);
				if (!s->objects)
					return -ENOMEM;
			}
			if (idx == CHANNEL_SLOT) {
				u32 reply[2];
				if (object_request(s, pos,
						   rm_classes[idx].alloc, reply,
						   sizeof reply))
					return -EIO;
				status = reply[0];
				if (!status &&
				    put_user(reply[1],
					     (u32 __user *)(data + (s->r570 ?
						offsetof(struct channel_params, hopper.cid) :
						offsetof(struct channel_params, cid)))))
					return -EFAULT;
			} else if (idx == CONTEXT_SLOT) {
				u32 reply[2];
				if (object_request(s, pos,
						   rm_classes[idx].alloc, reply,
						   sizeof reply))
					return -EIO;
				status = reply[0];
				if (!status &&
				    copy_to_user(data + 8, reply + 1, 4))
					return -EFAULT;
			} else if (idx == RESERVE_SLOT) {
				u32 reply[3];
				if (object_request(s, pos,
						   rm_classes[idx].alloc, reply,
						   sizeof reply))
					return -EIO;
				status = reply[0];
				if (!status &&
				    copy_to_user(data + 88, reply + 1, 8))
					return -EFAULT;
			} else if (idx == VA_SLOT || idx == LOCAL_VA_SLOT) {
				u32 reply[3];
				if (object_request(s, pos,
						   rm_classes[idx].alloc, reply,
						   sizeof reply))
					return -EIO;
				status = reply[0];
				if (!status &&
				    copy_to_user(data + 40, reply + 1, 8))
					return -EFAULT;
				/* Restore recreates the compute VA alone. Reserve the
				 * fixed auxiliary VA before allocations, even after an
				 * idle interval where CUDA omits the boost hint. */
				if (!status && s->probe && idx == VA_SLOT) {
					if (object_request(s, LOCAL_VA_SLOT,
							   rm_classes[LOCAL_VA_SLOT].alloc,
							   reply, sizeof reply) || reply[0] ||
					    object_request(s, RESERVE_SLOT,
							   rm_classes[RESERVE_SLOT].alloc,
							   reply, sizeof reply) || reply[0])
						return -EIO;
				}
			} else if (object_request(s, pos, alloc, &status, 4))
				return -EIO;
			if (!status) {
				*slot = header[2];
				if (idx == GROUP_SLOT)
					bind_creator(s, ctx);
			}
			header[n == 32 ? 7 : 10] = status;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		/* A valid compute group request can exhaust the context table.
		 * Return the same resource status as device allocation exhaustion. */
		if (header[3] == rm_classes[GROUP_SLOT].cls && s->id &&
		    header[0] == s->id && header[1] == s->device) {
			int c = 0;
			while (c < GPU_CONTEXTS && s->handles[context_slot(c, GROUP_SLOT)])
				c++;
			if (c == GPU_CONTEXTS) {
				header[n == 32 ? 7 : 10] = RM_NO_MEMORY;
				return copy_to_user(arg, header, n) ? -EFAULT : 0;
			}
		}
		/* Unsupported RM classes are reported in NVOS21 or NVOS64 status. */
		if (header[3]) {
			pr_info_ratelimited(
				"vnv: unsupported class %x size=%u\n",
				header[3], header[n == 32 ? 6 : 8]);
			header[n == 32 ? 7 : 10] =
				0x22; /* NV_ERR_INVALID_CLASS */
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (s->id || memchr_inv(header, 0, n))
			return -EOPNOTSUPP;
		if (fetch(s, 'R', &s->id, sizeof s->id) || !s->id)
			return -EIO;
		s->attached_probe = false;
		header[2] = s->id;
		return copy_to_user(arg, header, n) ? -EFAULT : 0;
	}
	if (op == _IOWR('F', 0x29, u32[4])) {
		u8 done;
		if (copy_from_user(header, arg, n))
			return -EFAULT;
		if (s->probe && header[0] == s->probe->id && header[2] == header[0]) {
			if (header[1] && header[1] != header[0])
				return -EINVAL;
			if (fetch(s->probe, 'F', &done, 1) || done != 1)
				return -EIO;
			close_session(s->probe);
			s->probe = NULL;
			header[3] = 0;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (is_discovery(s, header[0]))
			s = s->discovery;
		if (s->master_object && header[2] == s->master_object && header[0] == s->id) {
			s->master_object = 0;
			header[3] = 0;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (s->p2p_object && header[2] == s->p2p_object && header[0] == s->id) {
			s->p2p_object = 0;
			header[3] = 0;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (s->cc_object && header[2] == s->cc_object && header[0] == s->id) {
			s->cc_object = 0;
			header[3] = 0;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		for (int idx = 1; idx < SLOT_COUNT; idx++) {
			if (!s->id || header[0] != s->id || !header[2] ||
			    header[2] != s->handles[idx])
				continue;
			if (object_request(s, idx,
					   rm_classes[slot_kind(idx)].release,
					   &header[3], 4))
				return -EIO;
			if (!header[3])
				release_slots(s->handles, idx);
			if (!s->subdevice) {
				s->p2p_object = 0;
				s->master_object = 0;
			}
			if (!s->handles[VA_SLOT])
				s->pair_generation = 0;
			if (!s->device) {
				drop_objects(s);
				WRITE_ONCE(s->allocated, 0);
			}
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		for (int i = 0; s->objects && i < LOCAL_SLOTS; i++) {
			u8 req[3] = { FREE_LOCAL, i, i >> 8 };
			if (!s->objects->local[i] || header[0] != s->id ||
			    header[2] != s->objects->local[i])
				continue;
			if (exchange(s, req, sizeof req, &header[3], 4))
				return -EIO;
			if (!header[3]) {
				if (pinned_slot(i))
					drop_pin(s, i - PIN_FIRST);
				s->objects->local[i] = 0;
				if (checkpoint_vram(i) ||
				    (i < PIN_FIRST && !test_bit(i, s->objects->imported)))
					WRITE_ONCE(s->allocated, s->allocated - s->objects->bytes[i]);
			}
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] != s->id)
			pr_info_ratelimited(
				"vnv: unowned release root=%d parent=%d object_zero=%d\n",
				header[0] == s->id, header[1] == s->id,
				!header[2]);
		if (!s->id || (header[0] && header[0] != s->id) ||
		    (header[1] && header[1] != s->id) || header[2] != s->id)
			return -EOPNOTSUPP;
		if (fetch(s, 'F', &done, 1) || done != 1)
			return -EIO;
		if (s->checkpoint_copy) {
			retire_notifiers(ctl, s);
			s->checkpoint_copy = false;
		}
		drop_objects(s);
		WRITE_ONCE(s->allocated, 0);
		release_slots(s->handles, ROOT_SLOT);
		s->pair_generation = 0;
		s->cc_object = 0;
		s->p2p_object = 0;
		s->master_object = 0;
		header[3] = 0;
		return copy_to_user(arg, header, n) ? -EFAULT : 0;
	}
	if (op == _IOWR('F', 0x2a, u32[8])) {
		struct build_args a;
		struct build_reply r;
		void __user *p;
		int i;
		if (copy_from_user(header, arg, n))
			return -EFAULT;

		if (is_discovery(s, header[0])) {
			if (!discovery_query(header[2])) {
				header[7] = 0x56;
				return copy_to_user(arg, header, n) ? -EFAULT : 0;
			}
			s = s->discovery;
		}
		if (s->master_object && header[0] == s->id && header[1] == s->master_object) {
			u32 reply[3];
			p = u64_to_user_ptr((u64)header[5] << 32 | header[4]);
			if (header[2] != MASTER_MASK_CMD || header[3] || header[6] != 8)
				header[7] = 0x56;
			else {
				if (fetch_query(s, R570_MASTER_MASKS, reply, sizeof(reply)))
					return -EIO;
				header[7] = reply[0];
				if (!reply[0] && copy_to_user(p, reply + 1, 8))
					return -EFAULT;
			}
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (s->p2p_object && header[0] == s->id && header[1] == s->p2p_object) {
			header[7] = 0x56;
			/* A registration has no external consumers on a single
			 * virtual GPU. Keep its lifetime bound to the allocation. */
			if (!header[3] && ((header[2] == 0x503c0104 && header[6] == 32) ||
					   (header[2] == 0x503c0105 && header[6] == 4))) {
				struct { u32 handle, pad; u64 base, size, offset; } reg = {};
				unsigned int slot;
				p = u64_to_user_ptr((u64)header[5] << 32 | header[4]);
				if (copy_from_user(&reg, p, header[6]))
					return -EFAULT;
				slot = allocation_slot(s, reg.handle);
				if (slot == PIN_FIRST || !s->handles[VA_SLOT] ||
				    test_bit(slot, s->objects->imported))
					return -EINVAL;
				if (header[2] == 0x503c0104) {
					u64 limit = s->objects->bytes[slot];
					if (!reg.size || reg.size > limit || reg.offset > limit - reg.size ||
					    ((reg.base | reg.size | reg.offset) & 65535) ||
					    reg.base < (1ULL << 32) || reg.size > (1ULL << 47) ||
					    reg.base > (1ULL << 47) - reg.size)
						return -EINVAL;
					__set_bit(slot, s->objects->registered);
				} else if (!__test_and_clear_bit(slot, s->objects->registered))
					return -EINVAL;
				header[7] = 0;
			}
			if (header[2] == 0x503c0102 && !header[3] && header[6] == 16) {
				u32 va;
				p = u64_to_user_ptr((u64)header[5] << 32 | header[4]);
				if (get_user(va, (u32 __user *)p))
					return -EFAULT;
				if (!va || va != s->handles[VA_SLOT])
					return -EINVAL;
				if (put_user((u64)va, (u64 __user *)(p + 8)))
					return -EFAULT;
				header[7] = 0;
			}
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (s->cc_object && header[0] == s->id && header[1] == s->cc_object) {
			header[7] = 0x56;
			/* NVIDIA 620 SYSTEM_GET_CAPABILITIES. Six bytes encode
			 * CPU/GPU support, environment, feature, debug and multi-GPU.
			 */
			if (header[2] == 0xcb330101 && !header[3] && header[6] == 6) {
				p = u64_to_user_ptr((u64)header[5] << 32 | header[4]);
				if (clear_user(p, 6))
					return -EFAULT;
				header[7] = 0;
			}
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (s->id && header[0] == s->id && s->subdevice &&
		    header[1] && (header[1] == s->subdevice ||
				  header[1] == s->handles[DIAG_SLOT])) {
			for (i = 0; i < ARRAY_SIZE(monitoring); i++)
				if (header[2] == monitoring[i].cmd)
					return monitor_read(s, header, arg, i);
			if (header[1] == s->handles[DIAG_SLOT])
				return -EOPNOTSUPP;
		}
		if (s->binary && header[0] == s->id && header[1] == s->binary) {
			pr_info_ratelimited(
				"vnv: unsupported binary query %x size=%u\n",
				header[2], header[6]);
			header[7] = 0x56;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == 0x906f0102) {
			pr_info_ratelimited(
				"vnv: reset requested for channel slot=%d\n",
				channel_index(s, header[1]));
			return -EOPNOTSUPP;
		}
		if (header[2] == CUDA_BOOST_CMD) {
			u32 params[2];
			u8 req[2] = { CUDA_BOOST_TAG };
			if (!s->id || header[0] != s->id || !s->subdevice ||
			    header[1] != s->subdevice || header[3] ||
			    header[6] != sizeof params)
				return -EINVAL;
			p = u64_to_user_ptr((u64)header[5] << 32 | header[4]);
			if (copy_from_user(params, p, sizeof params))
				return -EFAULT;
			if (params[0] == CUDA_BOOST_ON && params[1] == U32_MAX)
				req[1] = 1;
			else if (params[0] != CUDA_BOOST_OFF || params[1])
				return -EINVAL;
			if (exchange(s, req, sizeof req, &header[7], 4))
				return -EIO;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == CUDA_LIMIT_CMD) {
			u8 req[2] = { CUDA_LIMIT_TAG };
			if (!s->id || header[0] != s->id || !s->device ||
			    header[1] != s->device || header[3] ||
			    header[6] != 1 ||
			    get_user(req[1], (u8 __user *)u64_to_user_ptr(
						     (u64)header[5] << 32 |
						     header[4])) ||
			    req[1] > 1)
				return -EINVAL;
			if (exchange(s, req, 2, &header[7], 4))
				return -EIO;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == EXCEPTION_MASK_CMD) {
			u32 mask;
			int ctx = object_context(s, EXCEPTION_SLOT, header[1]);
			if (!s->id || header[0] != s->id || ctx < 0 ||
			    header[3] || header[6] != 4 ||
			    get_user(mask, (u32 __user *)u64_to_user_ptr(
						   (u64)header[5] << 32 |
						   header[4])) ||
			    mask != 0x3a)
				return -EINVAL;
			if (exchange(s, (u8[]){ EXCEPTION_MASK_TAG, ctx }, 2, &header[7], 4))
				return -EIO;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == MODE_CMD || header[2] == SLICE_CMD) {
			bool slice = header[2] == SLICE_CMD;
			u32 cfg[8] = {}, reply[3];
			u8 req[3] = { GROUP_CONFIG_TAG };
			p = u64_to_user_ptr((u64)header[5] << 32 | header[4]);
			if (!s->id || header[0] != s->id || !header[1] ||
			    (!slice && header[1] != s->subdevice) ||
			    header[3] || header[6] != (slice ? 8 : 32) ||
			    copy_from_user(cfg, p, header[6]))
				return -EINVAL;
			int ctx = object_context(s, GROUP_SLOT, slice ? header[1] : cfg[1]);
			if (ctx < 0)
				return -EINVAL;
			req[1] = ctx;
			if (slice) {
				if (cfg[0] != 2048 || cfg[1])
					return -EINVAL;
				req[2] = 1;
			} else {
				if (cfg[0] != 1 || !cfg[1] ||
				    cfg[2] || (cfg[3] != 2 && cfg[3] != 0) ||
				    memchr_inv(cfg + 4, 0, 16))
					return -EINVAL;
				req[2] = cfg[3];
			}
			if (exchange(s, req, sizeof req, reply, sizeof reply))
				return -EIO;
			header[7] = reply[0];
			if (!reply[0] && slice && copy_to_user(p, reply + 1, 8))
				return -EFAULT;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == CHECKPOINT_SCHEDULE_CMD) {
			int slot = channel_slot(CHECKPOINT_CHANNEL);
			u8 flags[3], req[3] = { SCHEDULE_ON, slot, slot >> 8 };
			p = u64_to_user_ptr((u64)header[5] << 32 | header[4]);
			if (s->r570 || !s->id || header[0] != s->id ||
			    !header[1] || header[1] != s->handles[slot] ||
			    header[3] || header[6] != sizeof flags ||
			    copy_from_user(flags, p, sizeof flags) ||
			    flags[0] != 1 || flags[1] || flags[2])
				return -EINVAL;
			if (exchange(s, req, sizeof req, &header[7], 4))
				return -EIO;
			if (!header[7])
				s->checkpoint_copy = true;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == PREEMPT_CMD || header[2] == SCHEDULE_CMD) {
			u8 flags[3] = {};
			u32 size = s->r570 ? 2 : sizeof flags;
			int group = GROUP_SLOT;
			while (group < SLOT_COUNT &&
			       (slot_kind(group) > COPY_GROUP_C || s->handles[group] != header[1]))
				group++;
			if (!s->id || header[0] != s->id || !header[1] ||
			    group == SLOT_COUNT || header[3] ||
			    header[6] != (header[2] == PREEMPT_CMD ?
						  8 :
						  size))
				return -EINVAL;
			p = u64_to_user_ptr((u64)header[5] << 32 | header[4]);
			if (header[2] == PREEMPT_CMD) {
				u32 cfg[2];
				u8 req[3] = { PREEMPT_TAG, group, group >> 8 };
				if (copy_from_user(cfg, p, sizeof cfg))
					return -EFAULT;
				if (cfg[0] != 1 || cfg[1])
					return -EINVAL;
				if (exchange(s, req, sizeof req, &header[7], 4))
					return -EIO;
				return copy_to_user(arg, header, n) ? -EFAULT :
								      0;
			}
			if (copy_from_user(flags, p, size))
				return -EFAULT;
			if (flags[0] > 1 || flags[1] || flags[2])
				return -EOPNOTSUPP;
			u8 sched[3] = { flags[0] ? SCHEDULE_ON : SCHEDULE_OFF,
					group, group >> 8 };
			if (exchange(s, sched, sizeof sched, &header[7], 4))
				return -EIO;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == GET_CHANNEL_ID ||
		    header[2] == WORK_TOKEN_CMD || header[2] == CTX_BYTES_CMD ||
		    header[2] == ENGINE_ID_CMD) {
			int rc = channel_control(s, header);
			if (rc)
				return rc;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (s->id && header[0] == s->id && header[1] &&
		    (header[1] == s->device || header[1] == s->subdevice)) {
			if (header[2] == ACQUIRE_COMPUTE ||
			    header[2] == RELEASE_COMPUTE) {
				if (header[1] != s->subdevice || header[3] ||
				    header[4] || header[5] || header[6])
					return -EINVAL;
				if (fetch(s,
					  header[2] == ACQUIRE_COMPUTE ?
						  ACQUIRE_TAG :
						  RELEASE_TAG,
					  &header[7], 4))
					return -EIO;
				return copy_to_user(arg, header, n) ? -EFAULT :
								      0;
			}
			if (header[2] == GR_FS_INFO) {
				int ret;
				if (header[3] || header[1] != s->subdevice ||
				    header[6] != FS_BYTES)
					return -EINVAL;
				p = u64_to_user_ptr((u64)header[5] << 32 |
						    header[4]);
				ret = gr_fs_info(s, p, &header[7]);
				if (ret)
					return ret;
				return copy_to_user(arg, header, n) ? -EFAULT :
								      0;
			}
			if (header[2] == CE_PCE_MASK ||
			    header[2] == CE_SHIM_INFO) {
				bool mask = header[2] == CE_PCE_MASK;
				u8 request[5] = { mask ? CE_PCE_TAG :
							 CE_SHIM_TAG };
				u32 result[4], size = mask ? 8 : 12;
				if (header[3] || header[1] != s->subdevice ||
				    header[6] != size)
					return -EINVAL;
				p = u64_to_user_ptr((u64)header[5] << 32 |
						    header[4]);
				if (copy_from_user(request + 1, p, 4))
					return -EFAULT;
				if (exchange(s, request, sizeof request, result,
					     sizeof result))
					return -EIO;
				header[7] = result[0];
				if (!result[0] &&
				    copy_to_user(p, result + 1, size))
					return -EFAULT;
				return copy_to_user(arg, header, n) ? -EFAULT :
								      0;
			}
			if (header[2] == GR_GPC_MASK ||
			    header[2] == GR_TPC_MASK) {
				bool tpc = header[2] == GR_TPC_MASK;
				u32 data[6], reply[2];
				if (header[3] || header[1] != s->subdevice ||
				    header[6] != sizeof data)
					return -EINVAL;
				p = u64_to_user_ptr((u64)header[5] << 32 |
						    header[4]);
				if (copy_from_user(data, p, sizeof data))
					return -EFAULT;
				if (data[0] || data[2] || data[3] ||
				    (tpc && data[4] >= 32))
					return -EINVAL;
				if (fetch(s, tpc ? TPC_BASE + data[4] : GPC_TAG,
					  reply, sizeof reply))
					return -EIO;
				header[7] = reply[0];
				if (!reply[0] &&
				    put_user(reply[1],
					     (u32 __user *)p + (tpc ? 5 : 4)))
					return -EFAULT;
				return copy_to_user(arg, header, n) ? -EFAULT :
								      0;
			}
			if (header[2] == 0x2080182a &&
			    header[1] == s->subdevice && !header[3] &&
			    header[6] == 112) {
				u32 values[29] = {};
				p = u64_to_user_ptr((u64)header[5] << 32 |
						    header[4]);
				if (copy_from_user(values + 1, p, 8))
					return -EFAULT;
				if (values[1] > 2)
					return -EINVAL;
				/* Only device-local atomics are available in the VM. */
				if (values[1] == 1 &&
				    fetch(s, 'q', values, sizeof values))
					return -EIO;
				header[7] = values[0];
				return copy_to_user(p, values + 1, 112) ||
						       copy_to_user(arg, header,
								    n) ?
					       -EFAULT :
					       0;
			}
			if (header[2] == TIMER_SAMPLE_CMD &&
			    header[1] == s->subdevice && !header[3] &&
			    header[6] == TIMER_SAMPLE_BYTES) {
				u8 req[3] = { TIMER_SAMPLE_TAG };
				u32 reply[1 + TIMER_SAMPLE_BYTES / 4];
				p = u64_to_user_ptr((u64)header[5] << 32 |
						    header[4]);
				if (copy_from_user(req + 1, p, 2))
					return -EFAULT;
				if (!valid_timer_request(req[1], req[2]))
					return -EINVAL;
				u64 before = guest_sample(req[1]);
				if (exchange(s, req, sizeof req, reply,
					     sizeof reply))
					return -EIO;
				u64 after = guest_sample(req[1]);
				header[7] = reply[0];
				if (!header[7] && before)
					translate_samples(reply + 1, req[2], before, after);
				if (!header[7] &&
				    copy_to_user(p, reply + 1,
						 TIMER_SAMPLE_BYTES))
					return -EFAULT;
				return copy_to_user(arg, header, n) ? -EFAULT :
								      0;
			}
			/* GET_GPU_FABRIC_PROBE_INFO is output-only. The guest
			 * has one GPU and no NVSwitch fabric. Return a successful
			 * query with state UNSUPPORTED (0), keeping host fabric
			 * identifiers and capabilities out of the guest. */
			if (header[2] == 0x208001a3) {
				if (header[1] != s->subdevice || header[3] ||
				    (header[6] != 320 && header[6] != 48))
					return -EINVAL;
				p = u64_to_user_ptr((u64)header[5] << 32 |
						    header[4]);
				header[7] = 0;
				return clear_user(p, header[6]) ||
						       copy_to_user(arg, header, n) ?
					       -EFAULT :
					       0;
			}
			if (header[2] == 0x2080014a &&
			    header[1] == s->subdevice && !header[3] &&
			    header[6] == 268) {
				u32 values[68];
				p = u64_to_user_ptr((u64)header[5] << 32 |
						    header[4]);
				if (copy_from_user(values, p, 12))
					return -EFAULT;
				if (values[0] ||
				    (values[1] != 0 && values[1] != 2) ||
				    values[2] > 256)
					return -EINVAL;
				if (fetch(s, values[1] ? 'w' : 'x', values,
					  sizeof values))
					return -EIO;
				header[7] = values[0];
				return copy_to_user(p, values + 1, 268) ||
						       copy_to_user(arg, header,
								    n) ?
					       -EFAULT :
					       0;
			}
			for (i = 0; i < ARRAY_SIZE(info_queries); i++) {
				u32 values[258];
				bool bus = header[2] == 0x20801802 && info_queries[i].tag == 'v';
				bool short_list = bus || info_queries[i].tag == BIOS_VERSION_TAG;
				bool indirect = short_list || info_queries[i].tag == '6';
				u16 tag = info_queries[i].tag;
				u8 frame[131] = { R570_QUERY, (u8)tag };
				u8 *request = frame + 1;
				u32 j, cap = info_queries[i].capacity,
				       len = 4 + cap * 8;
				if (!indirect && header[6] != len)
					continue;
				if (!bus && header[2] != info_queries[i].cmd)
					continue;
				if (header[3] || header[1] != s->subdevice ||
				    header[6] != (short_list ? 16 : indirect ? 32 : len) ||
				    cap > 128)
					return -EINVAL;
				p = u64_to_user_ptr((u64)header[5] << 32 |
						    header[4]);
				if (indirect) {
					u64 desc[4] = {};
					if (copy_from_user(desc, p,
							   short_list ? 16 : sizeof desc))
						return -EFAULT;
					if ((u32)desc[2] || desc[3])
						return -EOPNOTSUPP;
					values[0] = (u32)desc[0];
					if (!values[0] || values[0] > cap)
						return -EINVAL;
					p = u64_to_user_ptr(desc[1]);
					len = values[0] * 8;
					if (copy_from_user(values + 1, p, len))
						return -EFAULT;
				} else if (copy_from_user(values, p, len))
					return -EFAULT;
				if (!values[0] || values[0] > cap)
					return -EINVAL;
				request[1] = values[0];
				for (j = 0; j < values[0]; j++) {
					if (values[1 + 2 * j] >= cap ||
					    (request[0] == 'v' && !bus_read_index(values[1 + 2 * j])))
						return -EINVAL;
					request[2 + j] = values[1 + 2 * j];
				}
				if (exchange(s, tag >= 256 ? frame : request,
					     sizeof(frame) - (tag < 256), values,
					     cap * 8 + 8))
					return -EIO;
				header[7] = values[0];
				return copy_to_user(p,
						    values + (indirect ? 2 : 1),
						    len) ||
						       copy_to_user(arg, header,
								    n) ?
					       -EFAULT :
					       0;
			}
			for (i = 0; i < ARRAY_SIZE(device_queries); i++) {
				u32 len = device_queries[i].size;
				u32 *result;
				int rc;
				if (header[2] != device_queries[i].cmd ||
				    (!s->r570 && device_queries[i].tag >= 256) ||
				    len != header[6])
					continue;
				if (header[2] == 0x20800110) {
					u32 flags;
					if (get_user(
						    flags,
						    (u32 __user *)u64_to_user_ptr(
							    (u64)header[5]
								    << 32 |
							    header[4])))
						return -EFAULT;
					if (flags)
						return -EINVAL;
				}
				if (header[3] ||
				    len > MAX_QUERY_BYTES ||
				    ((header[2] > 0xffffff) !=
				     (header[1] == s->subdevice)))
					return -EINVAL;
				if ((header[2] >> 8) == 0x208012) {
					u32 route[4];
					p = u64_to_user_ptr((u64)header[5]
								    << 32 |
							    header[4]);
					if (copy_from_user(
						    route,
						    p + (header[2] == 0x20801227 ?
								 24 :
							 header[2] == 0x2080121b ?
								 len - sizeof route :
								 0),
						    sizeof route))
						return -EFAULT;
					if (route[0] || route[2] || route[3])
						return -EOPNOTSUPP;
				}
				result = kmalloc(len + 4, GFP_KERNEL);
				if (!result)
					return -ENOMEM;
				rc = fetch_query(s, device_queries[i].tag, result,
					   len + 4);
				if (!rc) {
					header[7] = result[0];
					p = u64_to_user_ptr((u64)header[5]
								    << 32 |
							    header[4]);
					if ((!header[7] &&
					     copy_to_user(p, result + 1,
							  len)) ||
					    copy_to_user(arg, header, n))
						rc = -EFAULT;
				}
				kfree(result);
				return rc;
			}
			if (header[2] == DISCOVERY_GSS &&
			    header[1] == s->subdevice && !header[3] &&
			    header[6] == DISCOVERY_GSS_BYTES &&
			    s->handles[LOCAL_VA_SLOT]) {
				u8 request[1 + DISCOVERY_GSS_BYTES] = {
					DISCOVERY_GSS_TAG
				};
				u32 reply[1 + DISCOVERY_GSS_BYTES / 4];
				p = u64_to_user_ptr((u64)header[5] << 32 |
						    header[4]);
				if (copy_from_user(request + 1, p,
						   DISCOVERY_GSS_BYTES))
					return -EFAULT;
				if (exchange(s, request, sizeof request, reply,
					     sizeof reply))
					return -EIO;
				header[7] = reply[0];
				if (!header[7] &&
				    copy_to_user(p, reply + 1,
						 DISCOVERY_GSS_BYTES))
					return -EFAULT;
				return copy_to_user(arg, header, n) ? -EFAULT :
								      0;
			}
			if ((header[2] == GPU_GET_PIDS || header[2] == GPU_GET_PID_INFO) &&
			    header[1] == s->subdevice && !header[3]) {
				int rc;
				p = u64_to_user_ptr((u64)header[5] << 32 | header[4]);
				rc = process_query(header[2], p, header[6], &header[7],
						   s->r570);
				if (rc)
					return rc;
				return copy_to_user(arg, header, n) ? -EFAULT : 0;
			}
			pr_info_ratelimited("vnv: object query %x size=%u\n",
					    header[2], header[6]);
			header[7] = 0x56;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == SHARE_SURFACE_INFO)
			return share_surface(s, header, arg);
		if (!s->id || header[0] != s->id || header[1] != s->id ||
		    header[3]) {
			pr_info_ratelimited("vnv: missing control %x size=%u\n",
					    header[2], header[6]);
			return -EPERM;
		}
		p = u64_to_user_ptr(((u64)header[5] << 32) | header[4]);
		if (header[2] == OBJECTS_ARE_DUPLICATES && header[6] == 12) {
			struct share_request req = { .tag = SHARE_FD, .op = SHARE_COMPARE };
			struct share_reply reply;
			u32 handles[2];

			if (copy_from_user(handles, p, sizeof(handles)))
				return -EFAULT;
			req.slot = allocation_slot(s, handles[0]);
			req.index = allocation_slot(s, handles[1]);
			if (req.slot == PIN_FIRST || req.index == PIN_FIRST)
				return -EINVAL;
			if (exchange(s, &req, sizeof(req), &reply, sizeof(reply)))
				return -EIO;
			header[7] = reply.status;
			if (!reply.status && put_user((u8)reply.value, (u8 __user *)p + 8))
				return -EFAULT;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == SHARE_EXPORT || header[2] == SHARE_IMPORT ||
		    header[2] == SHARE_INFO)
			return share_control(s, header, arg, p);
		if (header[2] == P2P_CAPS_V2 || header[2] == P2P_CAPS_MATRIX) {
			bool matrix = header[2] == P2P_CAPS_MATRIX;
			size_t len = matrix ? sizeof(struct p2p_matrix) :
					     sizeof(struct p2p_caps);
			u8 request[18] = { SELF_P2P_TAG, matrix };
			u32 *reply;
			int rc;
			if (header[6] != len)
				return -EINVAL;
			reply = kmalloc(len + 4, GFP_KERNEL);
			if (!reply)
				return -ENOMEM;
			/* Only the GPU count and up to two IDs are inputs. */
			if (matrix ?
			    (copy_from_user(request + 2, p, 12) ||
			     copy_from_user(request + 14, p + offsetof(struct p2p_matrix, b), 4)) :
			    (copy_from_user(request + 2, p + offsetof(struct p2p_caps, count), 4) ||
			     copy_from_user(request + 10, p, 8))) {
				kfree(reply);
				return -EFAULT;
			}
			rc = exchange(s, request, sizeof request, reply, len + 4);
			if (!rc) {
				header[7] = reply[0];
				if ((!reply[0] && copy_to_user(p, reply + 1, len)) ||
				    copy_to_user(arg, header, n))
					rc = -EFAULT;
			}
			kfree(reply);
			return rc;
		}
		{
			for (i = 0; i < ARRAY_SIZE(queries); i++) {
				u32 values[96], id = 0;
				u32 size = queries[i].size;
				u16 tag = queries[i].tag;
				if (header[2] != queries[i].cmd || header[6] != size)
					continue;
				if (query_uses_gpu_id(tag) &&
				    get_user(id, (u32 __user *)p))
					return -EFAULT;
				if (fetch_query(s, tag, values, size))
					return -EIO;
				if (query_uses_gpu_id(tag) && id != values[0])
					return -EINVAL;
				header[7] = 0;
				return copy_to_user(p, values, size) ||
						       copy_to_user(arg, header,
								    n) ?
					       -EFAULT :
					       0;
			}
		}
		if (header[2] == 0xd01 && header[6] == 12) {
			u32 data[3], reply[2];
			if (copy_from_user(data, p, sizeof data))
				return -EFAULT;

			if (data[0] && (data[1] == LOCAL_CPU_FLAGS ||
					data[1] == window_flags(AUX_INDEX))) {
				for (int i = 0; s->objects && i < LOCAL_SLOTS; i++) {
					if (s->objects->local[i] != data[0] ||
					    data[1] !=
						    window_flags(
							    memory_window(i)))
						continue;
					u8 req[3] = { LOCAL_TYPE, i, i >> 8 };
					if (exchange(s, req, sizeof req, reply,
						     sizeof reply))
						return -EIO;
					if (!reply[0] &&
					    put_user(reply[1],
						     (u32 __user *)p + 2))
						return -EFAULT;
					header[7] = reply[0];
					return copy_to_user(arg, header, n) ?
						       -EFAULT :
						       0;
				}
				return -EINVAL;
			}
			bool shared = data[0] && data[0] == s->shared_data;
			if (shared ? !map_flags_match(SHARED_INDEX, data[1]) :
				     !data[0] ||
					     (s->usermode != data[0] &&
					      s->bar1 != data[0]) ||
					     !map_flags_match(0, data[1])) {
				pr_info_ratelimited(
					"vnv: address type user=%d flags=%x\n",
					s->usermode == data[0], data[1]);
				return -EOPNOTSUPP;
			}
			if (fetch(s,
				  shared	     ? SHARED_TYPE_TAG :
				  data[0] == s->bar1 ? 0xbd :
						       0xb6,
				  reply, sizeof reply))
				return -EIO;
			header[7] = reply[0];
			if (!reply[0] &&
			    put_user(reply[1], (u32 __user *)p + 2))
				return -EFAULT;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == 0xd04 && header[6] == 12) {
			struct {
				u32 target, mask;
				u16 type;
				u8 action;
				u8 pad;
			} policy;
			if (copy_from_user(
				    &policy,
				    u64_to_user_ptr(((u64)header[5] << 32) |
						    header[4]),
				    sizeof policy))
				return -EFAULT;
			if (!s->id || header[0] != s->id ||
			    header[1] != s->id || header[3] ||
			    policy.target != s->id ||
			    !((policy.mask == 1 && !policy.action) ||
			      (policy.mask == 4 && policy.action == 4)) ||
			    policy.type != 4)
				return -EPERM;
			{
				u8 ok;
				if (fetch(s, policy.action ? 'Q' : 'P', &ok,
					  1) ||
				    ok != 1)
					return -EIO;
			}
			header[7] = 0;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == 0x289 || header[2] == 0x290) {
			u16 info[4];
			u32 id;
			if (header[6] != 4)
				return -EINVAL;
			if (get_user(id, (u32 __user *)p))
				return -EFAULT;
			if (fetch(s, 'C', info, sizeof info))
				return -EIO;
			if (id != ((u32)info[3] << 16 | info[2]))
				return -EINVAL;
			if (fetch(s,
				  header[2] == 0x289 ? ASYNC_ATTACH_TAG :
						       WAIT_ATTACH_TAG,
				  &header[7], 4))
				return -EIO;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == 0x215 || header[2] == 0x216) {
			u32 ids[33], reply[2];
			u16 info[4];
			bool attach = header[2] == 0x215;
			if (header[6] != (attach ? 132 : 128))
				return -EINVAL;
			if (copy_from_user(ids, p, header[6]))
				return -EFAULT;
			if (fetch(s, 'C', info, sizeof info))
				return -EIO;
			if (ids[0] != 0xffff &&
			    (ids[0] != ((u32)info[3] << 16 | info[2]) ||
			     ids[1] != U32_MAX))
				return -EINVAL;
			if (fetch(s, attach ? 'J' : 'K', reply, sizeof reply))
				return -EIO;
			header[7] = reply[0];
			s->attached_probe = attach && !reply[0] && !s->r570;
			if (attach && put_user(reply[1], (u32 __user *)p + 32))
				return -EFAULT;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == 0x202 && header[6] == 40) {
			struct {
				u32 info[4];
				u64 ptr;
				u32 tail[4];
			} info;
			struct {
				u32 info[4], tail[4];
				char name[128];
			} result;
			if (copy_from_user(&info, p, sizeof info))
				return -EFAULT;
			if (fetch(s, 'E', &result, sizeof result))
				return -EIO;
			if (info.info[0] != result.info[0])
				return -EINVAL;
			memcpy(info.info, result.info, sizeof info.info);
			memcpy(info.tail, result.tail, sizeof info.tail);
			if (info.ptr &&
			    copy_to_user(u64_to_user_ptr(info.ptr), result.name,
					 sizeof result.name))
				return -EFAULT;
			header[7] = 0;
			return copy_to_user(p, &info, sizeof info) ||
					       copy_to_user(arg, header, n) ?
				       -EFAULT :
				       0;
		}
		if (header[2] == 0x288 && header[6] == 3076) {
			u32 first[4];
			if (fetch(s, 'N', first, sizeof first))
				return -EIO;
			if (first[0] > 1)
				return -EOPNOTSUPP;
			if (clear_user(p, 3076) ||
			    copy_to_user(p, first, sizeof first))
				return -EFAULT;
			header[7] = 0;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] == 0x275 && header[6] == 268) {
			u32 params[67], id, flags;
			if (get_user(id, (u32 __user *)p) ||
			    get_user(flags, (u32 __user *)p + 1))
				return -EFAULT;
			if (flags != 0 && flags != 2)
				return -EOPNOTSUPP;
			if (fetch(s, flags ? 'Y' : 'W', params, sizeof params))
				return -EIO;
			if (params[0] != id || params[1] != flags)
				return -EINVAL;
			header[7] = 0;
			return copy_to_user(p, params, sizeof params) ||
					       copy_to_user(arg, header, n) ?
				       -EFAULT :
				       0;
		}
		if (header[2] == 0xa04 && header[6] == 2244) {
			u32 status;
			if (fetch(s, 'T', &status, 4))
				return -EIO;
			if (!status && clear_user(p, 2244))
				return -EFAULT;
			header[7] = status;
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (header[2] != 0x101 || header[6] != sizeof a) {
			pr_info_ratelimited(
				"vnv: unsupported control %x size=%u\n",
				header[2], header[6]);
			header[7] = 0x56; /* NV_ERR_NOT_SUPPORTED */
			return copy_to_user(arg, header, n) ? -EFAULT : 0;
		}
		if (copy_from_user(&a, p, sizeof a))
			return -EFAULT;
		if (fetch(s, 'B', &r, sizeof r) || !r.size ||
		    r.size > sizeof r.text[0])
			return -EIO;
		if (a.size && a.size < r.size)
			return -EINVAL;
		for (i = 0; i < 3; i++)
			if (a.size && a.ptr[i] &&
			    copy_to_user(u64_to_user_ptr(a.ptr[i]), r.text[i],
					 r.size))
				return -EFAULT;
		a.size = r.size;
		a.change = r.change;
		a.official = r.official;
		header[7] = 0;
		if (copy_to_user(p, &a, sizeof a) ||
		    copy_to_user(arg, header, n))
			return -EFAULT;
		return 0;
	}
	return -ENOTTY;
}
// This runs after mmap has returned to the stock user driver, before
// UVM binds the allocation. Never fault in an unrelated user mapping.
static int check_user_byte(struct session *owner, struct file *ctl, int ctx, bool first)
{
	int index = local_index(ctx) + 1;
	unsigned long start;
	struct mm_struct *mm = current->mm;
	u8 __user *addr;
	u8 val = 0xca, reply = 0;
	int rc = -EIO;
	/* Concurrent context setup changes other VMAs in this mm. We hold
	 * session locks, so bound the wait for a writer and never retry the
	 * broker exchange or the sentinel write. Revalidate under the lock. */
	u64 deadline = ktime_get_ns() + 50 * NSEC_PER_MSEC;
	while (!mmap_read_trylock(mm)) {
		if (fatal_signal_pending(current) || ktime_get_ns() >= deadline)
			return -EBUSY;
		usleep_range(20, 50);
	}
	start = smp_load_acquire(&owner->mapped[index]);
	if (!start)
		goto out;
	addr = (u8 __user *)start;
	struct vm_area_struct *vma = vma_lookup(mm, start);
	if (!vma || vma->vm_start != start ||
	    vma->vm_end - start != device_window_size(index, owner->r570) || !vma->vm_file ||
	    vma->vm_file->f_op != &ops)
		goto out;
	struct session *target = vma->vm_file->private_data;
	if (target->primary != ctl || target->window_index != index ||
	    !(vma->vm_flags & VM_PFNMAP))
		goto out;
	if (copy_from_user_nofault(&reply, addr, 1) ||
	    reply != (first ? 0x35 : 0x53))
		goto out;
	if (first && copy_to_user_nofault(addr, &val, 1))
		goto out;
	rc = 0;
out:
	mmap_read_unlock(mm);
	return rc;
}
static int uvm_command(struct session *s, u32 op, void __user *arg)
{
	struct {
		u64 flags;
		u32 status, pad;
	} init;
	if (s->primary)
		return -EBADFD;
	if (op == 68 && s->initialized && s->binding_id) {
		unsigned slot = semaphore_slot(s->semaphore, 0);
		if (slot == GPU_CONTEXTS)
			return -ENOSPC;
		struct semaphore_pool *pool = memdup_user(arg, sizeof *pool);
		if (IS_ERR(pool))
			return PTR_ERR(pool);
		int rc = -EINVAL;
		u8 msg[25] = { SEMAPHORE_ALLOC };
		struct window_result reply;
		if (pool->base && !(pool->base % 4096) &&
		    pool->length == LOCAL_BYTES && pool->count == 1 &&
		    pool->attributes[0].mapping == 1 &&
		    pool->attributes[0].caching == 1 &&
		    !pool->attributes[0].format && !pool->attributes[0].bits &&
		    !pool->attributes[0].compression) {
			memcpy(msg + 1, &pool->base, 8);
			memcpy(msg + 9, pool->attributes[0].uuid, 16);
			rc = exchange(s, msg, sizeof msg, &reply, sizeof reply);
			if (!rc) {
				if (!reply.status && !valid_window(reply.gpa, LOCAL_BYTES)) {
					kfree(pool);
					return -EIO;
				}
				if (!reply.status) {
					mutex_lock(&s->semaphore_lock);
					s->semaphore[slot] = pool->base;
					s->semaphore_gpa[slot] = reply.gpa;
					mutex_unlock(&s->semaphore_lock);
				}
				if (copy_to_user(
					    arg + offsetof(struct semaphore_pool,
							   status),
					    &reply.status, 4))
					rc = -EFAULT;
			}
		}
		kfree(pool);
		return rc;
	}
	if (s->initialized && s->r570 && (op == 23 || op == 24)) {
		u8 msg[10] = { R570_QUERY, op }, reply[12];
		if (op == 24 && copy_from_user(msg + 2, arg, 8))
			return -EFAULT;
		if (exchange(s, msg, op == 23 ? 2 : sizeof msg, reply, sizeof reply))
			return -EIO;
		return copy_to_user(arg, reply, sizeof reply) ? -EFAULT : 0;
	}
	if (s->initialized && s->managed && op == 51) {
		u8 msg[58] = { UVM_RANGE_OP, op };
		u32 status;
		/* Only managed memory is eligible. No pageable range fallback. */
		if (copy_from_user(msg + 2, arg, 56))
			return -EFAULT;
		if (exchange(s, msg, sizeof msg, &status, 4))
			return -EIO;
		if (clear_user(arg + 56, 16))
			return -EFAULT;
		return copy_to_user(arg + 72, &status, 4) ? -EFAULT : 0;
	}
	if (s->initialized && (op == 72 || (op >= 42 && op <= 47))) {
		u8 msg[38] = { UVM_RANGE_OP, op };
		size_t len = op == 42 ? 36 : (op == 46 || op == 47) ? 32 : 16;
		u32 status;
		if (copy_from_user(msg + 2, arg, len))
			return -EFAULT;
		if (exchange(s, msg, sizeof msg, &status, 4))
			return -EIO;
		return copy_to_user(arg + len, &status, 4) ? -EFAULT : 0;
	}
	if ((op == 27 || op == 28) && s->initialized) {
		struct bind_request req = {};
		struct channel_binding b;
		int ordinal = -1;
		u32 status;
		if (op == 27) {
			if (copy_from_user(&b, arg, sizeof b))
				return -EFAULT;
			struct file *file = fget(b.fd);
			if (!file)
				return -EBADF;
			if (file->f_op == &ops &&
			    imajor(file_inode(file)) == 195 &&
			    iminor(file_inode(file)) == 255) {
				struct session *owner = file->private_data;
				mutex_lock_nested(&owner->lock,
						  SINGLE_DEPTH_NESTING);
				int pos = channel_index(owner, b.channel);
				if (pos >= 0 && owner->id &&
				    owner->id == b.client &&
				    b.client == s->binding_id)
					ordinal = slot_channel(pos);
				mutex_unlock(&owner->lock);
			}
			fput(file);
			if (ordinal < 0 || s->registered[ordinal])
				return -EINVAL;
			memcpy(req.uuid, b.uuid, 16);
			req.base = b.base;
			req.length = b.length;
			req.client = b.client;
		} else {
			u32 pair[2];
			if (copy_from_user(pair, arg + (s->r570 ? 16 : 0), sizeof pair))
				return -EFAULT;
			if (!s->binding_id || pair[0] != s->binding_id ||
			    !pair[1])
				return -EINVAL;
			for (int j = 0; j < CHANNEL_COUNT; j++)
				if (pair[1] == s->registered[j])
					ordinal = j;
			if (ordinal < 0)
				return -EINVAL;
			req.client = pair[0];
		}
		req.ordinal = ordinal;
		u8 wire[1 + sizeof req] = { op == 27 ? UVM_BIND_CHANNEL :
						       UVM_DROP_CHANNEL };
		memcpy(wire + 1, &req, sizeof req);
		if (exchange(s, wire, sizeof wire, &status, 4))
			return -EIO;
		if (!status)
			s->registered[ordinal] = op == 27 ? b.channel : 0;
		return copy_to_user(
			       arg + (op == 27 ?
					      offsetof(struct channel_binding,
						       status) :
					      (s->r570 ? 24 : 8)),
			       &status, 4) ?
			       -EFAULT :
			       0;
	}
	if (op == 65 && s->initialized && s->binding_id) {
		struct dynamic_range range;
		if (copy_from_user(&range, arg, sizeof range))
			return -EFAULT;
		u8 req[33] = { DYNAMIC_RANGE };
		memcpy(req + 1, &range, 32);
		if (exchange(s, req, sizeof req, &range.status, 4))
			return -EIO;
		return copy_to_user(arg + 32, &range.status, 4) ? -EFAULT : 0;
	}
	if ((op == 73 || op == 34) && s->initialized) {
		u64 bounds[2] = {};
		u32 status;
		u8 req[17] = { op == 73 ? RANGE_CREATE : RANGE_FREE };
		int len = op == 73 ? 16 : 8;
		if (copy_from_user(bounds, arg, len))
			return -EFAULT;
		if (op == 73 && (!bounds[1] || bounds[1] > MAX_RESERVATION_BYTES ||
				 !PAGE_ALIGNED(bounds[1])))
			return -EINVAL;
		memcpy(req + 1, bounds, len);
		if (exchange(s, req, len + 1, &status, 4))
			return -EIO;
		if (op == 34 && bounds[0] && !status) {
			unsigned slot = semaphore_slot(s->semaphore, bounds[0]);
			if (slot < GPU_CONTEXTS) {
				mutex_lock(&s->semaphore_lock);
				s->semaphore[slot] = s->semaphore_gpa[slot] = 0;
				s->semaphore_mapped[slot] = false;
				mutex_unlock(&s->semaphore_lock);
			}
		}
		return copy_to_user(arg + (s->r570 ? 16 : len), &status, 4) ? -EFAULT : 0;
	}
	if (op == 66 && s->initialized) {
		u8 req[33] = { UNMAP_POOL };
		u32 status;
		if (copy_from_user(req + 1, arg, 32))
			return -EFAULT;
		if (exchange(s, req, sizeof req, &status, 4))
			return -EIO;
		return copy_to_user(arg + 32, &status, 4) ? -EFAULT : 0;
	}
	if (op == 33 && s->initialized) {
		/* Single-GPU mappings use only the first of 256 attributes.
		 * Snapshot the inputs once without a 9 KiB heap allocation. */
		struct gpu_mapping __user *user = arg;
		struct gpu_mapping_target target;
		struct {
			u64 base, length, offset;
			struct gpu_attributes attr;
		} region;
		static_assert(offsetof(struct gpu_mapping, attributes[1]) ==
			      offsetofend(typeof(region), attr));
		static_assert(offsetof(struct gpu_mapping, target.status) == 9260);
		if (copy_from_user(&region, user, offsetof(struct gpu_mapping, attributes[1])) ||
		    copy_from_user(&target, &user->target, sizeof target))
			return -EFAULT;
		int rc = -EINVAL;
		u8 req[31 + sizeof(struct pin_span)] = { RANGE_MAP };
		size_t request_size = 31;
		bool read_only = region.attr.mapping == UVM_MAPPING_READ_ONLY;
		if (target.count != 1 ||
		    (!read_only && region.attr.mapping != 1 && region.attr.mapping != 2) ||
		    region.attr.format || region.attr.bits ||
		    region.attr.compression)
			return -EINVAL;
		struct file *file = fget(target.fd);
		if (!file)
			return -EBADF;
		if (file->f_op == &ops && imajor(file_inode(file)) == 195 &&
		    iminor(file_inode(file)) == 255) {
			struct session *owner = file->private_data;
			mutex_lock_nested(&owner->lock, SINGLE_DEPTH_NESTING);
			for (int i = 0; owner->objects && i < LOCAL_SLOTS; i++) {
				if (!owner->id || target.client != owner->id ||
				    notifier_slot(i) ||
				    !target.memory || owner->objects->local[i] != target.memory)
					continue;
				if (checkpoint_mapped(i)) {
					if (region.attr.mapping != 2 ||
					    region.attr.caching != (i == CP_SIGNAL ? 2 : 1) ||
					    !checkpoint_address(i, region.base))
						break;
				} else if (region.attr.mapping == 2 || region.attr.caching) {
					break;
				}
				if (read_only && pinned_slot(i) &&
				    !test_bit(i - PIN_FIRST, owner->objects->read_only))
					break;
				if (read_only && !pinned_slot(i)) {
					if (i >= PIN_FIRST || region.offset ||
					    region.length != owner->objects->bytes[i])
						break;
					req[0] = RANGE_MAP_READ_ONLY;
				} else if (region.offset || region.length != owner->objects->bytes[i]) {
					struct pin_span span = { region.offset, region.length };

					if (!valid_pin_span(i, owner->objects->bytes[i], &span))
						break;
					req[0] = PIN_MAP_PART;
					memcpy(req + 31, &span, sizeof(span));
					request_size += sizeof(span);
				}
				int ctx = (i - SYSTEM_SLOT) / CONTEXT_BUFFERS;
				if (system_kind(i) == SYSTEM_SLOT && READ_ONCE(owner->system_check[ctx])) {
					// Drop the mmap lock for the broker round trip.
					u8 reply;
					rc = -EIO;
					if (check_user_byte(owner, file, ctx, true) ||
					    exchange(owner, (u8[]){ SYSTEM_CHECK, ctx }, 2, &reply, 1) ||
					    reply != 1 ||
					    check_user_byte(owner, file, ctx, false))
						break;
					pr_info("vnv: verified CUDA userspace system mapping\n");
					WRITE_ONCE(owner->system_check[ctx], false);
				}
				memcpy(req + 1, &region.base, 8);
				memcpy(req + 9, &owner->id, 4);
				req[13] = i;
				req[14] = i >> 8;
				memcpy(req + 15, region.attr.uuid, 16);
				rc = exchange(s, req, request_size, &target.status,
					      4);
				if (!rc && !target.status)
					owner->objects->bases[i] = region.base;
				break;
			}
			mutex_unlock(&owner->lock);
		}
		fput(file);
		if (!rc && put_user(target.status, &user->target.status))
			rc = -EFAULT;
		return rc;
	}
	if (op == 25 && s->initialized) {
		u32 args[8];
		u8 request[21] = { REGISTER_VA_TAG };
		if (copy_from_user(args, arg, sizeof args))
			return -EFAULT;
		struct file *file = fget(args[4]);
		if (!file)
			return -EBADF;
		int rc = -EINVAL;
		if (file->f_op == &ops && imajor(file_inode(file)) == 195 &&
		    iminor(file_inode(file)) == 255) {
			struct session *owner = file->private_data;
			mutex_lock_nested(&owner->lock, SINGLE_DEPTH_NESTING);
			if (!owner->window && owner->id &&
			    args[5] == owner->id && args[6] &&
			    args[6] == owner->handles[VA_SLOT]) {
				memcpy(request + 1, args, 16);
				memcpy(request + 17, &owner->id, 4);
				/* Confirm the new binding on both locked streams.
				 * Only the broker assigns generation numbers. */
				u8 reply[12], pair[9] = { MEMORY_PAIR }, ok;
				rc = exchange(s, request, sizeof request,
					      reply, sizeof reply);
				if (!rc)
					memcpy(&args[7], reply, 4);
				if (!rc && !args[7]) {
					memcpy(pair + 1, reply + 4, 8);
					rc = exchange(owner, pair, sizeof pair, &ok, 1);
					s->pair_generation = 0;
					if (!rc && ok) {
						memcpy(&s->pair_generation, reply + 4, 8);
						owner->pair_generation = s->pair_generation;
					}
				}
			}
			mutex_unlock(&owner->lock);
		}
		fput(file);
		if (rc)
			return rc;
		if (!args[7])
			s->binding_id = args[5];
		return copy_to_user(arg, args, sizeof args) ? -EFAULT : 0;
	}
	if ((op == 26 || op == 37 || op == 38) && s->initialized) {
		u32 args[10] = {}, size = op == 37 ? 40 : 20;
		u8 request[17] = { op == 26 ? UNREGISTER_VA_TAG :
				   op == 37 ? REGISTER_GPU_TAG :
					      UNREGISTER_GPU_TAG };
		if (copy_from_user(args, arg, size))
			return -EFAULT;
		if (op == 37) {
			if ((s32)args[6] != -1 || args[7] || args[8])
				return -EINVAL;
			// Host NUMA node IDs have no meaning inside this guest.
			args[4] = 0;
			args[5] = ~0U;
		}
		memcpy(request + 1, args, 16);
		if (exchange(s, request, sizeof request, args + size / 4 - 1,
			     4))
			return -EIO;
		if (op == 26 && !args[4]) {
			s->binding_id = 0;
			s->pair_generation = 0;
			memset(s->registered, 0, sizeof s->registered);
		}
		return copy_to_user(arg, args, size) ? -EFAULT : 0;
	}
	if (op == 39 && s->initialized) {
		/* UVM_PAGEABLE_MEM_ACCESS. The host cannot fault guest virtual addresses. */
		struct {
			u32 enabled, status;
		} no_pageable = {};
		return copy_to_user(arg, &no_pageable, sizeof no_pageable) ?
			       -EFAULT :
			       0;
	}
	if (op == 75) {
		struct {
			s32 fd;
			u32 status;
		} mm;
		struct file *file;
		struct session *p;
		int rc = -EINVAL;
		if (copy_from_user(&mm, arg, sizeof mm))
			return -EFAULT;
		if (s->initialized)
			return -EINVAL;
		file = fget(mm.fd);
		if (!file)
			return -EBADF;
		if (file->f_op != &ops || imajor(file_inode(file)) != uvm_major)
			goto put;
		p = file->private_data;
		if (p == s || !mutex_trylock(&p->lock))
			goto put;
		if (p->initialized && !p->bound) {
			rc = fetch(p, 'M', &mm.status, sizeof mm.status);
			if (!rc && !mm.status) {
				p->bound = true;
				s->primary = file;
			}
		}
		mutex_unlock(&p->lock);
put:
		if (!s->primary)
			fput(file);
		if (rc)
			return rc;
		return copy_to_user(arg, &mm, sizeof mm) ? -EFAULT : 0;
	}
	if (op == 0x30000001) {
		if (copy_from_user(&init, arg, sizeof init))
			return -EFAULT;
		if (init.flags) {
			pr_info_ratelimited("vnv: UVM flags %llx\n",
					    init.flags);
			return -EOPNOTSUPP;
		}
		if (fetch(s, 'U', &init.status, sizeof init.status))
			return -EIO;
		if (!init.status)
			s->initialized = true;
		return copy_to_user(arg, &init, sizeof init) ? -EFAULT : 0;
	}
	if (op == 0x30000002) {
		u8 done;
		return fetch(s, 'X', &done, sizeof done) || !done ? -EIO : 0;
	}
	return -ENOTTY;
}
static int event_alloc(struct file *file, struct session *gpu,
		       struct session *owner, void __user *arg)
{
	u32 h[12], ev[6];
	int ctx = setup_context(owner);
	int slot = context_slot(ctx, EVENT_SLOT);


	if (copy_from_user(h, arg, sizeof h))
		return -EFAULT;
	if (!owner->id || h[0] != owner->id || !owner->subdevice || !h[1] ||
	    !h[2] ||
	    h[3] != 0x79 || h[6] || h[7] || (h[8] && h[8] != sizeof ev) || h[9])
		return -EINVAL;
	for (int i = 0; i < SLOT_COUNT; i++)
		if (h[2] == owner->handles[i])
			return -EINVAL;
	if (local_in_use(owner, h[2]))
		return -EINVAL;
	if (copy_from_user(ev, u64_to_user_ptr((u64)h[5] << 32 | h[4]),
			   sizeof ev))
		return -EFAULT;
	/* Restore interleaves compute and subdevice events. Bind by
	 * the validated event ID and parent, independent of order. */
	for (; slot <= context_slot(ctx, EVENT_COMPUTE_3); slot++) {
		int kind = slot_kind(slot);
		if (!owner->handles[slot] && (owner->r570 || kind != EVENT_C) &&
		    h[1] == owner->handles[slot_parent(slot)] &&
		    ev[3] == event_index(kind, owner->r570))
			break;
	}
	if (slot > context_slot(ctx, EVENT_COMPUTE_3))
		return -EINVAL;
	u8 req[3] = { rm_classes[slot_kind(slot)].alloc, ctx, gpu->gpu_slot };
	if (ev[0] != owner->id || ev[1] || ev[2] != 0x79 || ev[5])
		return -EINVAL;
	struct file *event = fget(ev[4]);
	if (!event)
		return -EBADF;
	bool same = event == file;
	fput(event);
	if (!same)
		return -EINVAL;

	if (exchange(owner, req, sizeof req, &h[10], 4))
		return -EIO;
	if (!h[10])
		owner->handles[slot] = h[2];
	return copy_to_user(arg, h, sizeof h) ? -EFAULT : 0;
}
/* Cold cudaHostAlloc buffers fault in guest RAM and its host backing.
 * Prepare disjoint slices of a single shared anonymous allocation while
 * the caller pins it. Only the caller acquires pins and builds the PFN list.
 * Limit speculation to one allocation per VM. Other callers never wait. */
static DEFINE_MUTEX(prefault_lock);

struct pin_prefault {
	struct work_struct work;
	struct mm_struct *mm;
	struct file *file;
	bool *stop;
	unsigned long start;
	unsigned int count;
};

static struct file *pin_buffer_file(struct mm_struct *mm, unsigned long start,
				    unsigned int count)
{
	struct vm_area_struct *vma = vma_lookup(mm, start);

	if (!vma || !vma_is_anon_shmem(vma) || !(vma->vm_flags & VM_WRITE) ||
	    userfaultfd_armed(vma) || vma->vm_end - start < count * PAGE_SIZE)
		return NULL;
	return vma->vm_file;
}

static void prefault_slice(struct work_struct *work)
{
	struct pin_prefault *p = container_of(work, struct pin_prefault, work);

	/* Bound speculative work after a short pin or cancellation. Drop
	 * the mmap lock and recheck the mapping between chunks. Only the
	 * caller retains pages and handles failures. */
	while (p->count && !READ_ONCE(*p->stop)) {
		unsigned int nr = min_t(unsigned int, p->count, SZ_64M / PAGE_SIZE);
		long done = 0;

		if (!mmap_read_trylock(p->mm))
			return;
		if (pin_buffer_file(p->mm, p->start, nr) == p->file)
			done = get_user_pages_remote(p->mm, p->start, nr, FOLL_WRITE,
						     NULL, NULL);
		mmap_read_unlock(p->mm);
		if (done != nr)
			return;
		p->start += nr * PAGE_SIZE;
		p->count -= nr;
	}
}

static long pin_buffer(unsigned long start, unsigned int count, struct page **pages)
{
	struct pin_prefault tasks[3];
	struct mm_struct *mm = current->mm;
	unsigned int cpus = min_t(unsigned int, current->nr_cpus_allowed, num_online_cpus());
	unsigned int n = min_t(unsigned int, ARRAY_SIZE(tasks), cpus - 1);
	struct file *file;
	bool stop = false;
	long result;

	if (!n || count < SZ_32M / PAGE_SIZE ||
	    count > pin_page_limit(pin_budget(totalram_pages() * PAGE_SIZE)) ||
	    !mutex_trylock(&prefault_lock))
		goto direct;
	if (!mmap_read_trylock(mm))
		goto unlock;
	file = pin_buffer_file(mm, start, count);
	if (file)
		get_file(file);
	mmap_read_unlock(mm);
	if (!file)
		goto unlock;

	for (unsigned int i = 0; i < n; ++i) {
		struct pin_prefault *p = &tasks[i];

		p->mm = mm;
		p->file = file;
		p->stop = &stop;
		p->count = count / (n + 1);
		p->start = start + (count - p->count * (i + 1)) * PAGE_SIZE;
		INIT_WORK_ONSTACK(&p->work, prefault_slice);
		queue_work(system_unbound_wq, &p->work);
	}
	result = pin_user_pages_fast(start, count, FOLL_WRITE | FOLL_LONGTERM, pages);
	WRITE_ONCE(stop, true);
	/* Join even on signals and short pins before returning stack storage
	 * or letting the caller drop the mm. Skip any work still queued. */
	for (unsigned int i = 0; i < n; ++i) {
		cancel_work_sync(&tasks[i].work);
		destroy_work_on_stack(&tasks[i].work);
	}
	fput(file);
	mutex_unlock(&prefault_lock);
	return result;
unlock:
	mutex_unlock(&prefault_lock);
direct:
	return pin_user_pages_fast(start, count, FOLL_WRITE | FOLL_LONGTERM, pages);
}

static int pin_descriptor(struct session *owner, u8 gpu, void __user *arg)
{
	struct os_descriptor d;
	unsigned int idx;
	BUILD_BUG_ON(PIN_PAGE_BYTES != PAGE_SIZE);
	if (copy_from_user(&d, arg, sizeof d))
		return -EFAULT;

	if (!owner->device || d.cls != 0x71 || d.client != owner->id ||
	    d.parent != owner->device || !d.handle ||
	    (d.flags & ~(PIN_GPU_CACHEABLE | PIN_USER_READ_ONLY)) != PIN_FLAGS ||
	    d.limit == U64_MAX ||
	    !PAGE_ALIGNED(d.limit + 1) || !PAGE_ALIGNED(d.address) ||
	    !access_ok(u64_to_user_ptr(d.address), d.limit + 1))
		return -EINVAL;
	for (int i = 0; i < SLOT_COUNT; i++)
		if (owner->handles[i] == d.handle)
			return -EINVAL;
	if (local_in_use(owner, d.handle))
		return -EINVAL;
	for (idx = 0; idx < PIN_COUNT; idx++)
		if (!owner->objects->pins[idx])
			break;
	/* Avoid faulting a large rejected request into a small guest before
	 * the broker and VMM check the exact VM-wide budget. */
	if (idx == PIN_COUNT || d.limit >= MAX_PIN_BYTES ||
	    (d.limit + 1) / PAGE_SIZE > totalram_pages() / 4) {
		d.status = RM_NO_MEMORY;
		return copy_to_user(arg + offsetof(struct os_descriptor, status),
				    &d.status, 4) ? -EFAULT : 0;
	}
	u32 count = (d.limit + 1) / PAGE_SIZE;
	struct page **pages = kvcalloc(count, sizeof(*pages), GFP_KERNEL);
	const size_t prefix = 1 + sizeof(struct pin_header);
	u8 *request = kvmalloc(prefix + count * sizeof(u32), GFP_KERNEL);
	int rc = -ENOMEM;
	if (!pages || !request)
		goto out;
	/* Read-only registrations must not fault writable copies of file pages. */
	bool read_only = d.flags & PIN_USER_READ_ONLY;
	long n = read_only ? pin_user_pages_fast(d.address, count, FOLL_LONGTERM, pages) :
			    pin_buffer(d.address, count, pages);
	if (n != count) {
		if (n > 0)
			unpin_user_pages(pages, n);
		rc = n < 0 ? n : -EFAULT;
		goto out;
	}
	struct pin_header header = {
		.index = idx, .gpu = gpu, .count = count,
		.options = (d.flags & PIN_GPU_CACHEABLE ? PIN_OPT_CACHEABLE : 0) |
			   (read_only ? PIN_OPT_READ_ONLY : 0),
	};
	request[0] = PIN_REQUEST;
	memcpy(request + 1, &header, sizeof header);
	for (int i = 0; i < count; i++) {
		u32 pfn = page_to_pfn(pages[i]);
		memcpy(request + prefix + 4 * i, &pfn, 4);
	}
	rc = exchange(owner, request, prefix + 4 * count, &d.status, 4);
	if (rc || d.status)
		unpin_user_pages(pages, count);
	else {
		owner->objects->pins[idx] = pages;
		owner->objects->pin_end = max(owner->objects->pin_end, idx + 1);
		if (read_only)
			__set_bit(idx, owner->objects->read_only);
		owner->objects->local[PIN_FIRST + idx] = d.handle;
		owner->objects->bytes[PIN_FIRST + idx] = d.limit + 1;
		pages = NULL;
	}
	if (!rc && copy_to_user(arg + offsetof(struct os_descriptor, status),
				&d.status, 4))
		rc = -EFAULT;
out:
	kvfree(request);
	kvfree(pages);
	return rc;
}
static long nv_ioctl(struct file *f, unsigned int op, unsigned long arg)
{
	struct session *s = f->private_data;
	int rc;

	if (mutex_lock_interruptible(&s->lock))
		return -EINTR;
	if (s->window) {
		rc = -EINVAL;
		goto end;
	}
	s->used = true;
	if (imajor(file_inode(f)) == 195 && iminor(file_inode(f)) == 0) {
		rc = -ENOTTY;
		if (op == _IOWR('F', 218, u32[2]) && !s->primary) {
			u32 info[2];
			rc = fetch(s, OPEN_COMPLETE_TAG, info, sizeof info);
			if (!rc &&
			    copy_to_user((void __user *)arg, info, sizeof info))
				rc = -EFAULT;
			goto end;
		}
		if (s->primary && op == _IOWR('F', 0x27, u32[14])) {
			struct session *owner = s->primary->private_data;
			mutex_lock_nested(&owner->lock, SINGLE_DEPTH_NESTING);
			rc = pin_descriptor(owner, s->gpu_slot,
					    (void __user *)arg);
			mutex_unlock(&owner->lock);
			goto end;
		}
		if (s->primary && op == _IOWR('F', 0x2b, u32[12])) {
			struct session *owner = s->primary->private_data;
			mutex_lock_nested(&owner->lock, SINGLE_DEPTH_NESTING);
			rc = event_alloc(f, s, owner, (void __user *)arg);
			mutex_unlock(&owner->lock);
			goto end;
		}
		/* As in nvproxy, the host NUMA topology does not describe this VM. */
		if (op == _IOWR('F', 215, u8[560]))
			rc = -EINVAL;
		if (s->primary && !s->window &&
		    (op == _IOWR('F', 206, u32[4]) ||
		     op == _IOWR('F', 207, u32[4]))) {
			u32 args[4];
			struct file *event;
			struct session *p = s->primary->private_data;
			if (copy_from_user(args, (void __user *)arg,
					   sizeof args)) {
				rc = -EFAULT;
				goto end;
			}
			event = fget(args[2]);
			if (!event) {
				rc = -EBADF;
				goto end;
			}
			mutex_lock_nested(&p->lock, SINGLE_DEPTH_NESTING);
			if (event != f || !p->id || args[0] != p->id ||
			    !p->subdevice || args[1] != p->subdevice) {
				rc = -EINVAL;
			} else {
				u8 req[2] = { _IOC_NR(op) == 206 ? 0x90 : 0xa0,
					      s->gpu_slot };
				/* Reserve the watch connection before allocating
				 * the event on the primary descriptor. */
				rc = _IOC_NR(op) == 206 ? ensure_connected(s) : 0;
				if (!rc)
					rc = exchange(p, req, sizeof req, &args[3], 4);
				if (!rc && !args[3] && _IOC_NR(op) == 206) {
					u8 watch[6] = { WATCH_EVENT,
							s->gpu_slot },
					   ok;
					memcpy(watch + 2, &p->id, 4);
					if (exchange(s, watch, sizeof watch,
						     &ok, 1) ||
					    !ok)
						rc = -EIO;
					else
						WRITE_ONCE(s->watching, true);
				}
				if (!rc && copy_to_user((void __user *)arg,
							args, sizeof args))
					rc = -EFAULT;
			}
			mutex_unlock(&p->lock);
			fput(event);
		}
		if (op == _IOWR('F', 201, int) && !s->primary) {
			int fd;
			struct file *ctl;
			if (get_user(fd, (int __user *)arg)) {
				rc = -EFAULT;
				goto end;
			}
			ctl = fget(fd);
			if (!ctl) {
				rc = -EBADF;
				goto end;
			}
			rc = -EINVAL;
			if (ctl->f_op == &ops &&
			    imajor(file_inode(ctl)) == 195 &&
			    iminor(file_inode(ctl)) == 255) {
				struct session *parent = ctl->private_data;
				u8 ok;
				mutex_lock_nested(&parent->lock,
						  SINGLE_DEPTH_NESTING);
				if (!parent->window &&
				    !fetch(parent, 'g', &ok, 1) && ok &&
				    ok <= GPU_FDS) {
					parent->gpu_opened = true;
					s->gpu_slot = ok - 1;
					s->primary = ctl;
					rc = 0;
				}
				mutex_unlock(&parent->lock);
			}
			if (rc)
				fput(ctl);
		}
	} else
		rc = imajor(file_inode(f)) == uvm_major ?
			     uvm_command(s, op, (void __user *)arg) :
			     command(f, s, op, (void __user *)arg);
end:
	if (rc)
		pr_info_ratelimited("vnv: unsupported ioctl=%x result=%d\n", op,
				    rc);
	mutex_unlock(&s->lock);
	return rc;
}

/* The stock driver stores a 32-bit token at one fixed offset. Handle that
 * store in the guest. For other instruction forms, fault in the original
 * synthetic MMIO page and let KVM handle subsequent accesses as before.
 */
static vm_fault_t notify_fault(struct vm_fault *vmf)
{
	struct pt_regs *regs = current_pt_regs();
	struct insn insn;
	u8 code[MAX_INSN_SIZE];
	unsigned long *src;
	int len, width;
	u64 word, armed, next;
	u32 token;

	if (!(vmf->flags & FAULT_FLAG_USER) || !(vmf->flags & FAULT_FLAG_WRITE) ||
	    vmf->pgoff || vmf->real_address != vmf->vma->vm_start + CHANNEL_NOTIFY_OFFSET)
		return VM_FAULT_SIGBUS;
	/* Common MOV %edx,(%rax). Recheck both bytes and the fault address
	 * on each store. Leave every other encoding to the x86 decoder. */
	if (user_64bit_mode(regs) && regs->ax == vmf->real_address &&
	    !copy_from_user_nofault(code, (void __user *)regs->ip, 2) &&
	    code[0] == 0x89 && code[1] == 0x10) {
		token = (u32)regs->dx;
		len = 2;
		goto publish;
	}
	len = insn_fetch_from_user_inatomic(regs, code);
	if (!user_64bit_mode(regs) || len <= 0 ||
	    insn_decode(&insn, code, len, INSN_MODE_64) ||
	    insn_decode_mmio(&insn, &width) != INSN_MMIO_WRITE || width != 4 ||
	    (unsigned long)insn_get_addr_ref(&insn, regs) != vmf->real_address ||
	    !(src = insn_get_modrm_reg_ptr(&insn, regs)))
		return vmf_insert_pfn_prot(vmf->vma, vmf->address,
					   DOORBELL_GPA >> PAGE_SHIFT,
					   pgprot_noncached(vmf->vma->vm_page_prot));

	token = (u32)*src;
	len = insn.length;
publish:
	armed = armed_channel(token);
	word = smp_load_acquire(counter);
	/* A successful cmpxchg orders queue writes before publication. A race
	 * with disarm, an unlisted token or a full queue takes the MMIO path.
	 */
	next = 0;
	if (word - armed < COUNTER_LIMIT)
		next = word + 1;
	else if (word & PAIR_ARMED)
		next = append_channel(word, READ_ONCE(counter[1]), token);
	if (!next || cmpxchg(counter, word, next) != word)
		writel(token, doorbell + CHANNEL_NOTIFY_OFFSET);
	regs->ip += len;
	return VM_FAULT_NOPAGE;
}
static const struct vm_operations_struct notify_ops = { .fault = notify_fault };

/* Only emulate a 32-bit load at the H100 error register. The broker
 * masks both samples and the guest publishes the shadow under the
 * RUSD sequence protocol. All other register accesses fault. */
static vm_fault_t window_fault(struct vm_fault *vmf)
{
	struct session *s = vmf->vma->vm_file->private_data;
	struct session *p;
	struct pt_regs *regs = current_pt_regs();
	struct insn insn;
	u8 code[MAX_INSN_SIZE];
	int len, width;
	unsigned long *dst;
	u32 reply[5];
	int rc;

	if (!s->r570 || s->window_index || !s->primary || vmf->pgoff ||
	    !(vmf->flags & FAULT_FLAG_USER) || (vmf->flags & FAULT_FLAG_WRITE) ||
	    vmf->real_address != vmf->vma->vm_start + HOPPER_ERROR_OFFSET || !user_64bit_mode(regs))
		return VM_FAULT_SIGBUS;
	len = insn_fetch_from_user_inatomic(regs, code);
	if (len <= 0 || insn_decode(&insn, code, len, INSN_MODE_64) ||
	    insn_decode_mmio(&insn, &width) != INSN_MMIO_READ || width != 4 ||
	    (unsigned long)insn_get_addr_ref(&insn, regs) != vmf->real_address ||
	    !(dst = insn_get_modrm_reg_ptr(&insn, regs)))
		return VM_FAULT_SIGBUS;
	p = s->primary->private_data;
	/* An ioctl may fault user memory while holding the control lock.
	 * Drop the fault lock before waiting, then retry the instruction. */
	if (!mutex_trylock(&p->lock)) {
		if (fault_flag_allow_retry_first(vmf->flags) &&
		    !(vmf->flags & FAULT_FLAG_RETRY_NOWAIT)) {
			struct file *ctl = get_file(s->primary);
			release_fault_lock(vmf);
			if (!mutex_lock_killable(&p->lock))
				mutex_unlock(&p->lock);
			fput(ctl);
			return VM_FAULT_RETRY;
		}
		return VM_FAULT_NOPAGE;
	}
	rc = fetch_query(p, R570_ERROR_STATUS, reply, sizeof(reply));
	if (!rc && !reply[0] && p->shadow) {
		u8 *page = page_address(p->shadow) + HOPPER_SHADOW_OFFSET;
		WRITE_ONCE(*(u64 *)page, U64_MAX);
		smp_wmb();
		WRITE_ONCE(*(u32 *)(page + 8), reply[4]);
		smp_store_release((u64 *)page, get_unaligned_le64(reply + 2));
	}
	mutex_unlock(&p->lock);
	if (rc || reply[0])
		return VM_FAULT_SIGBUS;
	*dst = reply[1];
	regs->ip += insn.length;
	return VM_FAULT_NOPAGE;
}
static const struct vm_operations_struct window_ops = { .fault = window_fault };
static_assert(MANAGED_SLOTS == 512);
struct managed_mapping {
	refcount_t refs;
	u16 slot;
};

/* Keep the two-byte release frame. The opcode carries bit eight. */
static int release_managed(struct session *s, u16 slot, u8 *ok)
{
	u8 req[2] = { slot < 256 ? DROP_MANAGED : DROP_MANAGED_HIGH, slot };
	return exchange(s, req, sizeof req, ok, 1);
}

static void managed_open(struct vm_area_struct *vma)
{
	struct managed_mapping *m = vma->vm_private_data;
	refcount_inc(&m->refs);
}

static void managed_close(struct vm_area_struct *vma)
{
	struct managed_mapping *m = vma->vm_private_data;
	struct session *s = vma->vm_file->private_data;
	u8 ok;
	if (!refcount_dec_and_test(&m->refs))
		return;
	/* Avoid waiting on a user copy while holding mmap_lock. Session
	 * cleanup owns any deferred revocation. A live mapping remains
	 * ineligible for reuse until the VMM has revoked it. */
	if (mutex_trylock(&s->lock)) {
		if (release_managed(s, m->slot, &ok) || !ok)
			pr_warn_ratelimited("vnv: managed release unconfirmed\n");
		mutex_unlock(&s->lock);
	}
	kfree(m);
}

static const struct vm_operations_struct managed_ops = {
	.open = managed_open, .close = managed_close,
};

static int map_managed(struct session *s, struct vm_area_struct *vma)
{
	u64 bounds[] = { vma->vm_start, vma->vm_end - vma->vm_start };
	u8 req[17] = { MAP_MANAGED }, ok;
	struct mapping_reply reply;
	struct managed_mapping *m;
	int rc;

	if (!s->binding_id || !valid_managed(bounds[0], bounds[1]) ||
	    vma->vm_pgoff != bounds[0] >> PAGE_SHIFT ||
	    (vma->vm_flags & (VM_READ | VM_WRITE | VM_SHARED | VM_EXEC)) !=
		    (VM_READ | VM_WRITE | VM_SHARED))
		return -EINVAL;
	m = kmalloc(sizeof(*m), GFP_KERNEL);
	if (!m)
		return -ENOMEM;
	memcpy(req + 1, bounds, sizeof bounds);
	rc = exchange(s, req, sizeof req, &reply, sizeof reply);
	if (rc || reply.index < MANAGED_FIRST ||
	    reply.index >= MANAGED_FIRST + MANAGED_SLOTS ||
	    !valid_window(reply.gpa, bounds[1])) {
		kfree(m);
		return rc ? rc : -ENOMEM;
	}
	s->managed = true;
	vm_flags_set(vma, VM_IO | VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP);
	vm_flags_clear(vma, VM_MAYEXEC);
	rc = remap_pfn_range(vma, bounds[0], reply.gpa >> PAGE_SHIFT,
			     bounds[1], vma->vm_page_prot);
	if (rc) {
		release_managed(s, reply.index - MANAGED_FIRST, &ok);
		kfree(m);
		return rc;
	}
	refcount_set(&m->refs, 1);
	m->slot = reply.index - MANAGED_FIRST;
	vma->vm_private_data = m;
	vma->vm_ops = &managed_ops;
	return 0;
}

static int nv_mmap(struct file *f, struct vm_area_struct *vma)
{
	struct session *s = f->private_data;
	struct window_result reply;

	if (imajor(file_inode(f)) == uvm_major) {
		mutex_lock(&s->semaphore_lock);
		unsigned slot = semaphore_slot(s->semaphore, vma->vm_start);
		bool valid = vma->vm_start && slot < GPU_CONTEXTS &&
			     !s->semaphore_mapped[slot] &&
			     vma->vm_pgoff == vma->vm_start >> PAGE_SHIFT &&
			     vma->vm_end - vma->vm_start == LOCAL_BYTES &&
			     (vma->vm_flags &
			      (VM_READ | VM_WRITE | VM_SHARED | VM_EXEC)) ==
				     (VM_READ | VM_WRITE | VM_SHARED);
		int rc = -EINVAL;
		if (valid) {
			vm_flags_set(vma, VM_IO | VM_DONTCOPY | VM_DONTEXPAND |
						  VM_DONTDUMP);
			vm_flags_clear(vma, VM_MAYEXEC);
			rc = remap_pfn_range(vma, vma->vm_start,
					     s->semaphore_gpa[slot] >> PAGE_SHIFT,
					     LOCAL_BYTES, vma->vm_page_prot);
			if (!rc)
				s->semaphore_mapped[slot] = true;
		}
		mutex_unlock(&s->semaphore_lock);
		if (slot == GPU_CONTEXTS) {
			if (!mutex_trylock(&s->lock))
				return -EBUSY;
			if (s->initialized && semaphore_slot(s->semaphore, vma->vm_start) == GPU_CONTEXTS)
				rc = map_managed(s, vma);
			mutex_unlock(&s->lock);
		}
		pr_info_ratelimited("vnv: UVM map len=%lu rc=%d\n",
				    vma->vm_end - vma->vm_start, rc);
		return rc;
	}
	if (!mutex_trylock(&s->lock))
		return -EBUSY;
	bool local = s->window_index >= LOCAL_INDEX;
	bool shared = s->window_index == SHARED_INDEX;
	if (!s->window ||
	    vma->vm_end - vma->vm_start !=
		    PAGE_ALIGN(device_window_size(s->window_index, s->r570)) ||
	    vma->vm_pgoff ||
	    (vma->vm_flags & (VM_READ | VM_WRITE | VM_SHARED | VM_EXEC)) !=
		    (VM_SHARED | (local	 ? VM_READ | VM_WRITE :
				  shared ? VM_READ :
					   VM_WRITE))) {
		mutex_unlock(&s->lock);
		return -EINVAL;
	}
	struct session *p = s->primary->private_data;
	int rc = 0;
	if (local) {
		reply = s->prepared;
		s->prepared.status = 0;
	} else {
		if (!mutex_trylock(&p->lock)) {
			mutex_unlock(&s->lock);
			return -EBUSY;
		}
		if (shared && s->r570 && !p->shadow) {
			p->shadow = alloc_page(GFP_KERNEL | __GFP_ZERO);
			if (!p->shadow) {
				mutex_unlock(&p->lock);
				mutex_unlock(&s->lock);
				return -ENOMEM;
			}
		}
		u8 request[3] = { MMAP_USER_WINDOW, s->window_index, s->window_index >> 8 };
		rc = exchange(p, request, sizeof request, &reply, sizeof reply);
		mutex_unlock(&p->lock);
	}
	u32 ok = rc ? 0 : reply.status;
	bool backed = ok == 2 && local;
	if (backed && !valid_window(reply.gpa, device_window_size(s->window_index, s->r570)))
		rc = -EIO;
	if (backed && !rc)
		WRITE_ONCE(counter_ready, true);
	if (backed && window_kind(s->window_index) == SYSTEM_INDEX)
		WRITE_ONCE(p->system_check[(s->window_index - LOCAL_INDEX) / CONTEXT_WINDOWS], true);
	if (!rc && ok)
		smp_store_release(&p->mapped[s->window_index], vma->vm_start);
	mutex_unlock(&s->lock);
	if (rc || !ok)
		return -EIO;
	vm_flags_set(vma, VM_IO | VM_DONTCOPY | VM_DONTEXPAND | VM_DONTDUMP);
	vm_flags_clear(vma, (local  ? 0 :
			     shared ? VM_MAYWRITE :
				      VM_MAYREAD) |
				    VM_MAYEXEC);
	if (shared && s->r570)
		return vm_insert_page(vma, vma->vm_start, p->shadow);
	if (ok == 3 && s->window_index == 1) {
		vm_flags_set(vma, VM_PFNMAP);
		vma->vm_ops = &notify_ops;
		return 0;
	}
	if (backed) {
		// Match nvproxy's uncached CPU mapping for driver-owned GPU memory.
		if (window_kind(s->window_index) == LOCAL_INDEX)
			vma->vm_page_prot = pgprot_noncached(vma->vm_page_prot);
		return remap_pfn_range(
			vma, vma->vm_start,
			reply.gpa >> PAGE_SHIFT,
			device_window_size(s->window_index, s->r570), vma->vm_page_prot);
	}
	vma->vm_ops = &window_ops;
	pr_info_ratelimited("vnv: armed mapping trap %u\n", s->window_index);
	return 0;
}
static __poll_t nv_poll(struct file *f, poll_table *wait)
{
	struct session *s = f->private_data;
	if (!READ_ONCE(s->watching))
		return 0;
	poll_wait(f, sk_sleep(s->socket->sk), wait);
	u8 ready = 0, ack = ACK_EVENT;
	struct kvec in = { &ready, 1 }, out = { &ack, 1 };
	struct msghdr rx = {},
		      tx = { .msg_flags = MSG_DONTWAIT | MSG_NOSIGNAL };
	int n = kernel_recvmsg(s->socket, &rx, &in, 1, 1, MSG_DONTWAIT);
	if (n == -EAGAIN)
		return 0;
	if (n != 1 || ready != 1 ||
	    kernel_sendmsg(s->socket, &tx, &out, 1, 1) != 1)
		return EPOLLHUP;
	return EPOLLIN | EPOLLPRI;
}
static const struct file_operations ops = { .poll = nv_poll,
					    .mmap = nv_mmap,
					    .open = nv_open,
					    .release = nv_release,
					    .unlocked_ioctl = nv_ioctl };
static bool enabled;
module_param(enabled, bool, 0);

static int __init vnv_init(void)
{
	int rc;
	if (!enabled)
		return 0;
	for (int i = 0; i < MEMORY_LANES; i++)
		mutex_init(&memory_lanes[i].lock);
	counter = (u64 *)ioremap_cache(COUNTER_GPA, PAGE_SIZE);
	doorbell = ioremap(DOORBELL_GPA, PAGE_SIZE);
	rc = counter && doorbell ? register_chrdev(195, "smol-nv-test", &ops) :
				   -ENOMEM;
	if (rc)
		goto fail;
	uvm_major = register_chrdev(0, "smol-uvm-test", &ops);
	if (uvm_major < 0) {
		unregister_chrdev(195, "smol-nv-test");
		rc = uvm_major;
		goto fail;
	}
	return 0;
fail:
	if (doorbell)
		iounmap(doorbell);
	if (counter)
		iounmap(counter);
	return rc;
}
device_initcall(vnv_init);
