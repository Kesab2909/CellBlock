//go:build ignore

// Self-contained CO-RE-compatible eBPF cgroup socket & execve monitor.
// Compiles cleanly without external kernel headers:
//   clang -O2 -g -target bpf -Wall -Werror -c bpf/egress_monitor.bpf.c -o egress_monitor.bpf.o

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef __u16 __be16;
typedef __u32 __be32;

#ifndef NULL
#define NULL ((void *)0)
#endif

#define SEC(NAME) __attribute__((section(NAME), used))
#define __uint(name, val) int(*name)[val]
#define __type(name, val) typeof(val) *name

#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_RINGBUF 27

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define bpf_ntohs(x) __builtin_bswap16(x)
#define bpf_htonl(x) __builtin_bswap32(x)
#else
#define bpf_ntohs(x) (x)
#define bpf_htonl(x) (x)
#endif

#define EVENT_CONNECT4 1
#define EVENT_CONNECT6 2
#define EVENT_EXEC 3

#define VERDICT_ALLOW 1
#define VERDICT_DENY 2

#define IMDS_ADDR_HOST 0xA9FEA9FEU /* 169.254.169.254 */

struct bpf_sock_addr {
	__u32 user_family;
	__u32 user_ip4;
	__u32 user_ip6[4];
	__u32 user_port;
	__u32 family;
	__u32 type;
	__u32 protocol;
	__u32 msg_src_ip4;
	__u32 msg_src_ip6[4];
	__u64 sock;
};

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)14;
static __u64 (*bpf_get_current_uid_gid)(void) = (void *)15;
static long (*bpf_get_current_comm)(void *buf, __u32 size_of_buf) = (void *)16;
static long (*bpf_ringbuf_output)(void *ringbuf, void *data, __u64 size, __u64 flags) = (void *)130;

struct cellblock_cfg {
	__u32 agent_uid;
	__u32 broker_ip_be;
	__u16 broker_dns_port;
	__u16 broker_http_port;
	__u8 block_ipv6;
	__u8 enforce;
	__u16 _pad;
};

struct egress_event {
	__u64 timestamp_ns;
	__u32 pid;
	__u32 uid;
	__u32 dst_ip_be;
	__u16 dst_port;
	__u8 event_type;
	__u8 verdict;
	char comm[16];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct cellblock_cfg);
} config_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __be32);
	__type(value, __u64);
} allowed_ipv4 SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 256 * 1024);
} events SEC(".maps");

static __attribute__((always_inline)) void emit_event(
	__u32 uid,
	__u32 dst_ip_be,
	__u16 dst_port,
	__u8 event_type,
	__u8 verdict)
{
	struct egress_event ev = {};
	ev.timestamp_ns = bpf_ktime_get_ns();
	ev.pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
	ev.uid = uid;
	ev.dst_ip_be = dst_ip_be;
	ev.dst_port = dst_port;
	ev.event_type = event_type;
	ev.verdict = verdict;
	bpf_get_current_comm(ev.comm, sizeof(ev.comm));
	bpf_ringbuf_output(&events, &ev, sizeof(ev), 0);
}

SEC("cgroup/connect4")
int cellblock_connect4(struct bpf_sock_addr *ctx)
{
	__u32 cfg_key = 0;
	struct cellblock_cfg *cfg = bpf_map_lookup_elem(&config_map, &cfg_key);
	if (!cfg)
		return 1;

	__u32 uid = (__u32)bpf_get_current_uid_gid();
	if (uid != cfg->agent_uid)
		return 1;

	__be32 dst_ip_be = ctx->user_ip4;
	__u16 dst_port = bpf_ntohs((__u16)ctx->user_port);

	if (dst_ip_be == cfg->broker_ip_be &&
	    (dst_port == cfg->broker_dns_port || dst_port == cfg->broker_http_port)) {
		emit_event(uid, dst_ip_be, dst_port, EVENT_CONNECT4, VERDICT_ALLOW);
		return 1;
	}

	if (dst_ip_be == bpf_htonl(IMDS_ADDR_HOST)) {
		emit_event(uid, dst_ip_be, dst_port, EVENT_CONNECT4, VERDICT_DENY);
		return cfg->enforce ? 0 : 1;
	}

	if (dst_port == 443) {
		__u64 *expiry_ns = bpf_map_lookup_elem(&allowed_ipv4, &dst_ip_be);
		if (expiry_ns && (*expiry_ns == 0 || bpf_ktime_get_ns() <= *expiry_ns)) {
			emit_event(uid, dst_ip_be, dst_port, EVENT_CONNECT4, VERDICT_ALLOW);
			return 1;
		}
	}

	emit_event(uid, dst_ip_be, dst_port, EVENT_CONNECT4, VERDICT_DENY);
	return cfg->enforce ? 0 : 1;
}

SEC("cgroup/connect6")
int cellblock_connect6(struct bpf_sock_addr *ctx)
{
	__u32 cfg_key = 0;
	struct cellblock_cfg *cfg = bpf_map_lookup_elem(&config_map, &cfg_key);
	if (!cfg)
		return 1;

	__u32 uid = (__u32)bpf_get_current_uid_gid();
	if (uid != cfg->agent_uid)
		return 1;

	__u16 dst_port = bpf_ntohs((__u16)ctx->user_port);
	if (cfg->block_ipv6 != 0) {
		emit_event(uid, 0, dst_port, EVENT_CONNECT6, VERDICT_DENY);
		return cfg->enforce ? 0 : 1;
	}

	return 1;
}

SEC("tracepoint/sched/sched_process_exec")
int cellblock_sched_exec(void *ctx)
{
	(void)ctx;

	__u32 cfg_key = 0;
	struct cellblock_cfg *cfg = bpf_map_lookup_elem(&config_map, &cfg_key);
	if (!cfg)
		return 0;

	__u32 uid = (__u32)bpf_get_current_uid_gid();
	if (uid != cfg->agent_uid)
		return 0;

	emit_event(uid, 0, 0, EVENT_EXEC, VERDICT_ALLOW);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
