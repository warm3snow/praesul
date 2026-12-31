// SPDX-License-Identifier: MIT
// Praesul Runtime Engine eBPF collector (Linux, CO-RE / libbpf).
//
// Tracepoints:
//   syscalls/sys_enter_execve      -> proc.exec (path)
//   syscalls/sys_enter_openat      -> file.open / file.write
//   syscalls/sys_enter_connect     -> net.connect (IPv4/IPv6)
//   sched/sched_process_exit       -> proc.exit
//
// Userspace enriches exec events from /proc/<pid>/cmdline and emits unified
// praesul.model.Event values. The Go loader lives in pkg/runtime/collector.
//
// Build (Linux container with BTF):
//   make -C agent/ebpf container

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

#ifndef O_WRONLY
#define O_WRONLY 1
#endif
#ifndef O_RDWR
#define O_RDWR 2
#endif
#ifndef O_CREAT
#define O_CREAT 64
#endif
#ifndef O_TRUNC
#define O_TRUNC 512
#endif
#ifndef O_APPEND
#define O_APPEND 1024
#endif

#define EV_EXEC 1
#define EV_FILE 2
#define EV_NET  3
#define EV_EXIT 4

#define OP_READ    0
#define OP_WRITE   1
#define OP_CONNECT 2

#define TARGET_LEN 256
#define DEDUP_LEN  128
#define DEDUP_WINDOW_NS 250000000ULL

struct praesul_event {
	__u64 ts_ns;
	__u32 pid;
	__u32 uid;
	__u16 kind;
	__u16 op;
	__u8 family;
	__u8 pad;
	__u16 port; /* network byte order */
	__u8 addr[16];
	char target[TARGET_LEN];
};

struct dedup_key {
	__u32 pid;
	__u16 kind;
	__u16 op;
	char target[DEDUP_LEN];
};

struct sys_enter_ctx {
	__u64 common;
	__s64 id;
	__u64 args[6];
};

struct exit_ctx {
	__u64 common;
	char comm[16];
	int pid;
	int prio;
};

struct sockaddr_in_local {
	__u16 sin_family;
	__u16 sin_port;
	__u32 sin_addr;
	char pad[8];
};

struct sockaddr_in6_local {
	__u16 sin6_family;
	__u16 sin6_port;
	__u32 sin6_flowinfo;
	__u8 sin6_addr[16];
	__u32 sin6_scope_id;
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24); /* 16MB */
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct praesul_event);
} scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct dedup_key);
} dedup_scratch SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, struct dedup_key);
	__type(value, __u64);
} seen SEC(".maps");

static __always_inline struct praesul_event *new_event(__u16 kind, __u16 op)
{
	__u32 zero = 0;
	struct praesul_event *e = bpf_map_lookup_elem(&scratch, &zero);
	if (!e)
		return 0;
	e->ts_ns = bpf_ktime_get_ns();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = bpf_get_current_uid_gid() & 0xffffffff;
	e->kind = kind;
	e->op = op;
	e->family = 0;
	e->pad = 0;
	e->port = 0;
	e->target[0] = 0;
	__builtin_memset(e->addr, 0, sizeof(e->addr));
	return e;
}

static __always_inline int emit(struct praesul_event *e)
{
	__u32 zero = 0;
	struct dedup_key *k = bpf_map_lookup_elem(&dedup_scratch, &zero);
	__u64 now = e->ts_ns;
	__u64 *prev;

	if (!k)
		return 0;
	k->pid = e->pid;
	k->kind = e->kind;
	k->op = e->op;
	__builtin_memset(k->target, 0, sizeof(k->target));
	__builtin_memcpy(k->target, e->target, sizeof(k->target));

	prev = bpf_map_lookup_elem(&seen, k);
	if (prev && now - *prev < DEDUP_WINDOW_NS)
		return 0;
	bpf_map_update_elem(&seen, k, &now, BPF_ANY);

	struct praesul_event *out = bpf_ringbuf_reserve(&events, sizeof(*out), 0);
	if (!out)
		return 0;
	__builtin_memcpy(out, e, sizeof(*out));
	bpf_ringbuf_submit(out, 0);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_execve")
int trace_execve(struct sys_enter_ctx *ctx)
{
	struct praesul_event *e = new_event(EV_EXEC, 0);
	if (!e)
		return 0;
	const char *filename = (const char *)ctx->args[0];
	bpf_probe_read_user_str(e->target, sizeof(e->target), filename);
	return emit(e);
}

SEC("tracepoint/syscalls/sys_enter_openat")
int trace_openat(struct sys_enter_ctx *ctx)
{
	struct praesul_event *e = new_event(EV_FILE, OP_READ);
	if (!e)
		return 0;
	const char *filename = (const char *)ctx->args[1];
	long flags = (long)ctx->args[2];
	bpf_probe_read_user_str(e->target, sizeof(e->target), filename);
	if (flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND))
		e->op = OP_WRITE;
	return emit(e);
}

SEC("tracepoint/syscalls/sys_enter_connect")
int trace_connect(struct sys_enter_ctx *ctx)
{
	struct praesul_event *e = new_event(EV_NET, OP_CONNECT);
	__u16 family = 0;

	if (!e)
		return 0;
	void *addr = (void *)ctx->args[1];
	bpf_probe_read_user(&family, sizeof(family), addr);
	e->family = (__u8)family;

	if (family == AF_INET) {
		struct sockaddr_in_local sin = {};
		bpf_probe_read_user(&sin, sizeof(sin), addr);
		e->port = sin.sin_port;
		__builtin_memcpy(e->addr, &sin.sin_addr, 4);
	} else if (family == AF_INET6) {
		struct sockaddr_in6_local sin6 = {};
		bpf_probe_read_user(&sin6, sizeof(sin6), addr);
		e->port = sin6.sin6_port;
		__builtin_memcpy(e->addr, sin6.sin6_addr, 16);
	} else {
		return 0;
	}
	return emit(e);
}

SEC("tracepoint/sched/sched_process_exit")
int trace_exit(struct exit_ctx *ctx)
{
	struct praesul_event *e = new_event(EV_EXIT, 0);
	if (!e)
		return 0;
	bpf_probe_read_kernel_str(e->target, sizeof(e->target), ctx->comm);
	return emit(e);
}

/* The kernel requires a GPL-compatible license for the probe_read helpers. */
char LICENSE[] SEC("license") = "GPL";
