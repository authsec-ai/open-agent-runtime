// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// open-agent-runtime file guard: the files an enforced agent may use.
//
// The hooks run for every process but act only for one in a cgroup listed in
// `agents` (its children inherit the group), so they also hold an agent that
// was running before its policy was.
//
// A file is judged by where it is in its filesystem: the check walks from the
// file up to the filesystem's root and collects the rules of every folder on
// the way. Rules name a folder or file by identity (device, inode,
// generation), or by a name in such a folder, for a file that does not exist
// yet or is replaced. Mounts are never followed, so a link, a rename or a
// mount namespace of the agent's own does not change the answer; the daemon
// gives a filesystem mounted below a rule's folder a rule of its own.
//
// The folders on the way to a denied path are marked hold: they may not be
// renamed or removed, so the path keeps leading to what it denies.
//
// deny wins over read-write, which wins over read-only, wherever they are on
// the way up (policy.DecideFile). With none, the agent's default applies.

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define EPERM 1
#define TASK_COMM_LEN 16
#define NAME_LEN 64
#define PATH_LEN 256
#define MAX_DEPTH 64
#define MAX_NAMES 12

#define MODE_REHEARSE 1
#define MODE_ENFORCE 2

#define RULE_DENY 1
#define RULE_RW 2
#define RULE_RO 4
#define RULE_HOLD 8

#define FMODE_WRITE 2
#define SB_KERNMOUNT (1 << 22)

// Minimal kernel types; CO-RE relocates the field offsets.
struct super_block {
	__u32 s_dev;
	unsigned long s_flags;
} __attribute__((preserve_access_index));

struct inode {
	unsigned long i_ino;
	__u32 i_generation;
	struct super_block *i_sb;
} __attribute__((preserve_access_index));

struct qstr {
	const unsigned char *name;
} __attribute__((preserve_access_index));

struct dentry {
	struct dentry *d_parent;
	struct qstr d_name;
	struct inode *d_inode;
	struct super_block *d_sb;
} __attribute__((preserve_access_index));

struct path {
	struct dentry *dentry;
} __attribute__((preserve_access_index));

struct file {
	struct path f_path;
	struct inode *f_inode;
	__u32 f_mode;
} __attribute__((preserve_access_index));

struct ident {
	__u32 dev; // kernel dev_t: major << 20 | minor
	__u32 gen;
	__u64 ino;
};

struct agent {
	__u32 slot; // the policy's rules
	__u32 mode; // MODE_REHEARSE | MODE_ENFORCE
	__u32 confined; // what no rule names is denied
	__u32 pad;
};

// rule_key: the folder or file itself (name empty), or a name in a folder.
struct rule_key {
	struct ident id;
	__u32 slot;
	__u32 pad;
	char name[NAME_LEN];
};

struct refusal {
	__u64 cgroup;
	__u32 slot;
	__u32 mode;
	__u32 pid; // tgid, in the reporter's PID namespace (0: not in it)
	__u32 write;
	__u32 denied; // a deny rule, not the default
	__u32 whole; // names reach the filesystem's root
	char comm[TASK_COMM_LEN];
	char path[PATH_LEN]; // of an open; "" for the other hooks
	char names[MAX_NAMES][NAME_LEN]; // else the names from the file up
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, struct agent);
} agents SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, struct rule_key);
	__type(value, __u32);
} rules SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} refusals SEC(".maps");

// learner, learned, reporter, lost: as in the exec guard.
struct learner_id {
	__u64 ns_dev;
	__u64 ns_ino;
	__u32 tid;
	__u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct learner_id);
} learner SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct ident);
} learned SEC(".maps");

struct pidns {
	__u64 dev;
	__u64 ino;
};

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct pidns);
} reporter SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps");

static __always_inline void identify(struct inode *i, struct ident *id)
{
	id->dev = BPF_CORE_READ(i, i_sb, s_dev);
	id->gen = BPF_CORE_READ(i, i_generation);
	id->ino = BPF_CORE_READ(i, i_ino);
}

struct walk {
	struct rule_key key;
	struct dentry *d;
	__u32 flags;
	__u32 self; // the rules of the file or folder itself
	__u32 top; // the filesystem's root was reached
};

static long step(__u32 n, struct walk *w)
{
	struct dentry *d = w->d; // a local: CO-RE would take w for a kernel type
	struct inode *i = BPF_CORE_READ(d, d_inode);
	__u32 *r;

	if (i) { // a name that does not exist yet has none
		identify(i, &w->key.id);
		__builtin_memset(w->key.name, 0, NAME_LEN);
		r = bpf_map_lookup_elem(&rules, &w->key);
		if (r)
			w->flags |= *r;
	}
	struct dentry *up = BPF_CORE_READ(d, d_parent);
	if (up == d || !up) {
		w->top = 1;
		return 1;
	}
	i = BPF_CORE_READ(up, d_inode);
	if (i) {
		identify(i, &w->key.id);
		__builtin_memset(w->key.name, 0, NAME_LEN);
		bpf_probe_read_kernel_str(w->key.name, NAME_LEN, BPF_CORE_READ(d, d_name.name));
		r = bpf_map_lookup_elem(&rules, &w->key);
		if (r)
			w->flags |= *r;
	}
	if (n == 0)
		w->self = w->flags;
	w->d = up;
	return 0;
}

// refused reports whether the agent may not use the file, and why. move: d is
// renamed, replaced or removed.
static __always_inline int refused(struct agent *a, struct dentry *d, int write, int move, __u32 *denied)
{
	struct walk w = {};

	w.key.slot = a->slot;
	w.d = d;
	bpf_loop(MAX_DEPTH, step, &w, 0);
	*denied = 1;
	if (w.flags & RULE_DENY)
		return 1;
	if (move && (w.self & RULE_HOLD))
		return 1;
	if (!w.top) // deeper than the walk: the rules above are unknown
		return 1;
	if (w.flags & RULE_RW)
		return 0;
	*denied = 0;
	if (w.flags & RULE_RO)
		return write;
	if (!a->confined)
		return 0;
	// Pipes, sockets and memory files are on no mounted filesystem.
	return !(BPF_CORE_READ(d, d_sb, s_flags) & SB_KERNMOUNT);
}

static __always_inline struct agent *current_agent(__u64 *cg)
{
	*cg = bpf_get_current_cgroup_id();
	return bpf_map_lookup_elem(&agents, cg);
}

// report tells the daemon. Only an open's path can be asked of the kernel (f).
static __always_inline int report(struct agent *a, __u64 cg, struct file *f, struct dentry *d, int write, __u32 denied)
{
	__u32 zero = 0;
	struct refusal *e = bpf_ringbuf_reserve(&refusals, sizeof(*e), 0);

	if (e) {
		e->cgroup = cg;
		e->slot = a->slot;
		e->mode = a->mode;
		e->write = write;
		e->denied = denied;
		e->whole = 0;
		e->pid = bpf_get_current_pid_tgid() >> 32;
		struct pidns *ns = bpf_map_lookup_elem(&reporter, &zero);
		if (ns && ns->ino) {
			struct bpf_pidns_info info = {};
			e->pid = bpf_get_ns_current_pid_tgid(ns->dev, ns->ino, &info, sizeof(info)) ? 0 : info.tgid;
		}
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		e->path[0] = 0;
		if (f && bpf_d_path(&f->f_path, e->path, sizeof(e->path)) < 0)
			e->path[0] = 0;
		for (int i = 0; i < MAX_NAMES; i++) {
			struct dentry *up = BPF_CORE_READ(d, d_parent);
			e->names[i][0] = 0;
			if (up == d) {
				e->whole = 1;
				continue;
			}
			bpf_probe_read_kernel_str(e->names[i], NAME_LEN, BPF_CORE_READ(d, d_name.name));
			d = up;
		}
		bpf_ringbuf_submit(e, 0);
	} else {
		__u64 *n = bpf_map_lookup_elem(&lost, &zero);
		if (n)
			__sync_fetch_and_add(n, 1);
	}
	return a->mode == MODE_ENFORCE ? -EPERM : 0;
}

SEC("lsm/file_open")
int BPF_file_open(unsigned long long *ctx)
{
	struct file *f = (struct file *)ctx[0];
	__u64 cg;
	__u32 denied;
	struct agent *a = current_agent(&cg);

	if (!a)
		return 0;
	int write = !!(BPF_CORE_READ(f, f_mode) & FMODE_WRITE);
	struct dentry *d = BPF_CORE_READ(f, f_path.dentry);
	if (!refused(a, d, write, 0, &denied))
		return 0;
	return report(a, cg, f, d, write, denied);
}

// change: d is made, removed, replaced or altered.
static __always_inline int change(struct dentry *d, int move)
{
	__u64 cg;
	__u32 denied;
	struct agent *a = current_agent(&cg);

	if (!a || !refused(a, d, 1, move, &denied))
		return 0;
	return report(a, cg, 0, d, 1, denied);
}

#define CHANGE(hook, move) \
	SEC("lsm/" #hook) \
	int BPF_##hook(unsigned long long *ctx) \
	{ \
		return change((struct dentry *)ctx[1], move); \
	}

CHANGE(path_mknod, 0)
CHANGE(path_mkdir, 0)
CHANGE(path_symlink, 0)
CHANGE(path_unlink, 0)
CHANGE(path_rmdir, 1)

// A hard link gives the file a second place, so both must be writable.
SEC("lsm/path_link")
int BPF_path_link(unsigned long long *ctx)
{
	int r = change((struct dentry *)ctx[0], 0);
	return r ? r : change((struct dentry *)ctx[2], 0);
}

SEC("lsm/path_rename")
int BPF_path_rename(unsigned long long *ctx)
{
	int r = change((struct dentry *)ctx[1], 1);
	return r ? r : change((struct dentry *)ctx[3], 1);
}

#define ATTR(hook) \
	SEC("lsm/" #hook) \
	int BPF_##hook(unsigned long long *ctx) \
	{ \
		struct path *p = (struct path *)ctx[0]; \
		return change(BPF_CORE_READ(p, dentry), 0); \
	}

ATTR(path_truncate)
ATTR(path_chmod)
ATTR(path_chown)

SEC("lsm/file_open")
int learn_open(unsigned long long *ctx)
{
	struct file *f = (struct file *)ctx[0];
	__u32 zero = 0;
	struct learner_id *l = bpf_map_lookup_elem(&learner, &zero);

	if (!l || !l->tid)
		return 0;
	struct bpf_pidns_info ns = {};
	if (bpf_get_ns_current_pid_tgid(l->ns_dev, l->ns_ino, &ns, sizeof(ns)) || ns.pid != l->tid)
		return 0;
	struct ident *slot = bpf_map_lookup_elem(&learned, &zero);
	if (slot && slot->ino == 0)
		identify(BPF_CORE_READ(f, f_inode), slot);
	return 0;
}
