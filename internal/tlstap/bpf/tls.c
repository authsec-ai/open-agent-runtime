// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
//
// open-agent-runtime TLS tap: uprobes on SSL_write, SSL_read (and the _ex
// forms) and SSL_free, attached by user space to agent processes only.
//
// What reaches user space:
//   write  the first 128 bytes of a write that starts a POST request (user
//          space reads the request line and clears the rest), or of an
//          HTTP/2 preface
//   read   what was read on a connection marked by such a POST
//   free   the end of a marked connection
// Everything else stays in the process. Processes outside the sensor's
// tracked set are ignored.
//
// Probes attached for several processes to one file may each run when one of
// them hits it (kernels differ). That does no harm: a repeated write restarts
// the same request, and the first return probe takes the pending read, or the
// first SSL_free the mark, so the others find nothing.
//
// Built once per architecture (the argument registers differ):
// tls_amd64.o and tls_arm64.o.

#include <linux/bpf.h>
#include <linux/types.h>
#include <bpf/bpf_helpers.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// Indexes of the argument and return registers in struct pt_regs.
#if defined(__TARGET_ARCH_x86)
#define ARG1 14 // rdi
#define ARG2 13 // rsi
#define ARG3 12 // rdx
#define ARG4 11 // rcx
#define RET 10  // rax
#elif defined(__TARGET_ARCH_arm64)
#define ARG1 0
#define ARG2 1
#define ARG3 2
#define ARG4 3
#define RET 0
#else
#error "define __TARGET_ARCH_x86 or __TARGET_ARCH_arm64"
#endif
#define REG(ctx, n) (((const __u64 *)(ctx))[n])

enum kind {
	TLS_WRITE = 1,
	TLS_READ = 2,
	TLS_FREE = 3,
};

#define HEAD_LEN 128
#define MAX_READ 16384 // one TLS record

struct header {
	__u32 kind;
	__u32 pid; // tgid
	__u64 ssl;
	__u64 ts_ns; // boot time
	__u32 len;   // bytes of data that follow
	__u32 lost;  // more was read than follows
};

struct conn_key {
	__u32 pid;
	__u32 pad;
	__u64 ssl;
};

struct pending_read {
	__u64 ssl;
	__u64 buf;
	__u64 lenptr; // SSL_read_ex: where the count is written
};

// tracked is the sensor's map (replaced at load): the agents and everything
// they start.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 16384);
	__type(key, __u32);
	__type(value, __u8);
} tracked SEC(".maps");

// conns: the connections whose replies are wanted.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, struct conn_key);
	__type(value, __u8);
} conns SEC(".maps");

// reads: a read in progress, by thread.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, struct pending_read);
} reads SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 21); // 2 MiB
} tls_events SEC(".maps");

static __always_inline int is_tracked(__u32 pid)
{
	return bpf_map_lookup_elem(&tracked, &pid) != 0;
}

static __always_inline void fill(struct header *h, __u32 kind, struct conn_key *k)
{
	h->kind = kind;
	h->pid = k->pid;
	h->ssl = k->ssl;
	h->ts_ns = bpf_ktime_get_boot_ns();
	h->len = 0;
	h->lost = 0;
}

// send copies len bytes (at most size, a constant) of the process's buffer.
// When the ring is full the connection is unmarked: a reply with a hole in it
// is never read on.
static __always_inline void send(__u32 kind, struct conn_key *k, __u64 buf, __u64 len, const __u32 size, __u32 lost)
{
	struct header *h = bpf_ringbuf_reserve(&tls_events, sizeof(*h) + size, 0);
	if (!h) {
		bpf_map_delete_elem(&conns, k);
		return;
	}
	fill(h, kind, k);
	if (len > size)
		len = size;
	if (bpf_probe_read_user(h + 1, len, (const void *)buf) == 0)
		h->len = len;
	else
		lost = 1;
	h->lost = lost;
	bpf_ringbuf_submit(h, 0);
}

SEC("uprobe/ssl_write")
int tls_write(void *ctx)
{
	struct conn_key k = {.pid = bpf_get_current_pid_tgid() >> 32, .ssl = REG(ctx, ARG1)};
	if (!is_tracked(k.pid))
		return 0;
	__u64 buf = REG(ctx, ARG2);
	// num is an int for SSL_write and a size_t for SSL_write_ex.
	__u32 num = (__u32)REG(ctx, ARG3);
	char m[5];
	if (num < sizeof(m) || num > 0x7fffffff || bpf_probe_read_user(m, sizeof(m), (const void *)buf))
		return 0;
	if (m[0] == 'P' && m[1] == 'O' && m[2] == 'S' && m[3] == 'T' && m[4] == ' ') {
		__u8 one = 1;
		bpf_map_update_elem(&conns, &k, &one, BPF_ANY);
		send(TLS_WRITE, &k, buf, num, HEAD_LEN, 0);
	} else if (m[0] == 'P' && m[1] == 'R' && m[2] == 'I' && m[3] == ' ' && m[4] == '*') {
		send(TLS_WRITE, &k, buf, num < 24 ? num : 24, HEAD_LEN, 0);
	} else if ((m[0] == 'G' && m[1] == 'E' && m[2] == 'T' && m[3] == ' ') ||
		   (m[0] == 'H' && m[1] == 'E' && m[2] == 'A' && m[3] == 'D' && m[4] == ' ') ||
		   (m[0] == 'P' && m[1] == 'U' && m[2] == 'T' && m[3] == ' ') ||
		   (m[0] == 'P' && m[1] == 'A' && m[2] == 'T' && m[3] == 'C' && m[4] == 'H') ||
		   (m[0] == 'D' && m[1] == 'E' && m[2] == 'L' && m[3] == 'E' && m[4] == 'T') ||
		   (m[0] == 'O' && m[1] == 'P' && m[2] == 'T' && m[3] == 'I' && m[4] == 'O')) {
		// Another request: its reply is not wanted.
		bpf_map_delete_elem(&conns, &k);
	}
	return 0;
}

static __always_inline int read_enter(void *ctx, __u64 lenptr)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct conn_key k = {.pid = id >> 32, .ssl = REG(ctx, ARG1)};
	if (!is_tracked(k.pid) || !bpf_map_lookup_elem(&conns, &k))
		return 0;
	struct pending_read r = {.ssl = k.ssl, .buf = REG(ctx, ARG2), .lenptr = lenptr};
	bpf_map_update_elem(&reads, &id, &r, BPF_ANY);
	return 0;
}

SEC("uprobe/ssl_read")
int tls_read(void *ctx)
{
	return read_enter(ctx, 0);
}

SEC("uprobe/ssl_read_ex")
int tls_read_ex(void *ctx)
{
	return read_enter(ctx, REG(ctx, ARG4));
}

// Both forms return here. SSL_read returns the count; SSL_read_ex returns 1
// and writes it to lenptr.
SEC("uretprobe/ssl_read")
int tls_read_done(void *ctx)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct pending_read *p = bpf_map_lookup_elem(&reads, &id);
	if (!p)
		return 0;
	struct pending_read r = *p;
	bpf_map_delete_elem(&reads, &id);
	int ret = (int)REG(ctx, RET);
	if (ret <= 0)
		return 0;
	__u64 n = ret;
	if (r.lenptr && bpf_probe_read_user(&n, sizeof(n), (const void *)r.lenptr))
		return 0;
	if (n == 0)
		return 0;
	struct conn_key k = {.pid = id >> 32, .ssl = r.ssl};
	__u32 lost = n > MAX_READ;
	if (n <= 1024)
		send(TLS_READ, &k, r.buf, n, 1024, lost);
	else if (n <= 4096)
		send(TLS_READ, &k, r.buf, n, 4096, lost);
	else
		send(TLS_READ, &k, r.buf, n, MAX_READ, lost);
	return 0;
}

SEC("uprobe/ssl_free")
int tls_free(void *ctx)
{
	struct conn_key k = {.pid = bpf_get_current_pid_tgid() >> 32, .ssl = REG(ctx, ARG1)};
	if (bpf_map_delete_elem(&conns, &k))
		return 0;
	struct header *h = bpf_ringbuf_reserve(&tls_events, sizeof(*h), 0);
	if (!h)
		return 0;
	fill(h, TLS_FREE, &k);
	bpf_ringbuf_submit(h, 0);
	return 0;
}
