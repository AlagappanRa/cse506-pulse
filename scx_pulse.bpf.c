/* SPDX-License-Identifier: GPL-2.0 */
/*
 * PULSE: pipeline-slack-aware scheduler for sched_ext (CSE 506 project).
 *
 * Critical tasks and background tasks sit on two vtime DSQs. The critical
 * key is the only thing that changes across modes, so FIXED, EDF, and SLACK
 * share placement, preemption, slice, and quota.
 *
 *   FIXED  key = enqueue time. The annotation is ignored.
 *   EDF    key = absolute deadline d_e.
 *   SLACK  key = d_e - C_rem * est_scale / 100.
 *
 * Smaller keys run first. A registered task with an empty slot falls back
 * to the FIXED key and increments the fallback counter. A deadline that is
 * already past increments the stale counter and is still used.
 *
 * The annotation is one u64 per worker in an mmapable array. Userspace
 * release-stores it. This program reads it once (READ_ONCE). Layout:
 *
 *   bits 63..32  low 32 bits of the CLOCK_MONOTONIC deadline, in ns
 *   bit 31       valid. An all-zero slot is empty.
 *   bits 30..0   remaining work C_rem, in ns (max ~2.1s)
 *
 * The high half of the deadline is taken from bpf_ktime_get_ns(). The
 * deadline must be within 2^31 ns (~2.1s) of the enqueue. A queued DSQ
 * entry is not reordered in place. The next enqueue, including a CPU-bound
 * task whose slice expired, reads the slot again.
 *
 * SCX_OPS_SWITCH_PARTIAL is set from the loader. Only threads moved to
 * SCHED_EXT are scheduled here.
 *
 * Derived from scx_simple.bpf.c:
 * Copyright (c) 2022 Meta Platforms, Inc. and affiliates.
 * Copyright (c) 2022 Tejun Heo <tj@kernel.org>
 * Copyright (c) 2022 David Vernet <dvernet@meta.com>
 */
#include <scx/common.bpf.h>

char _license[] SEC("license") = "GPL";

#ifndef READ_ONCE
#define READ_ONCE(x) (*(volatile typeof(x) *)&(x))
#endif

enum {
	PULSE_FIXED = 0,
	PULSE_EDF = 1,
	PULSE_SLACK = 2,
};

enum {
	ST_CRIT = 0,
	ST_BG = 1,
	ST_KICK = 2,
	ST_IDLE = 3,
	ST_FALLBACK = 4,
	ST_STALE = 5,
	ST_N = 6,
};

/* Slot 0 is unused so a missing hash entry and an empty slot stay distinct. */
#define PULSE_SLOTS 64
#define PULSE_CPUS 16
#define CRIT_DSQ 0
#define BG_DSQ 1
#define KEY_VALID (1u << 31)
/* scx_simple's default. The weak SCX_SLICE_DFL symbol is 0 until enum init. */
#define PULSE_CRIT_SLICE_NS (20ULL * 1000000)

const volatile u32 pulse_mode;
const volatile u32 quota;		/* 0 = always prefer critical */
const volatile u32 est_scale;		/* percent, 100 = 1.0x C_rem */
const volatile u64 bg_slice_ns;
const volatile u64 crit_slice_ns;	/* 0 = SCX_SLICE_DFL (20 ms) */
const volatile bool pulse_debug;

static u64 vtime_now;
UEI_DEFINE(uei);

struct pulse_cpu {
	u64 key;
	u32 pid;
	u32 slot;
	u32 critical;
	u32 pad;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u64));
	__uint(max_entries, ST_N);
} stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(map_flags, BPF_F_MMAPABLE);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u64));
	__uint(max_entries, PULSE_SLOTS);
} keys SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, PULSE_SLOTS);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u32));
} tid_slot SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(struct pulse_cpu));
	__uint(max_entries, PULSE_CPUS);
} running SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(key_size, sizeof(u32));
	__uint(value_size, sizeof(u32));
	__uint(max_entries, 1);
} crit_streak SEC(".maps");

static u64 dbg_test_count;

static __always_inline void stat_inc(u32 idx)
{
	u64 *cnt;

	cnt = bpf_map_lookup_elem(&stats, &idx);
	if (cnt)
		(*cnt)++;
}

static __always_inline u64 background_slice(void)
{
	return bg_slice_ns ? bg_slice_ns : 2000000ULL;
}

static __always_inline u64 default_slice(void)
{
	return SCX_SLICE_DFL ? SCX_SLICE_DFL : PULSE_CRIT_SLICE_NS;
}

/* Dispatch slice for a critical task. The background vtime window stays
 * at default_slice() so a shorter critical slice does not also retune
 * background accounting.
 */
static __always_inline u64 critical_slice(void)
{
	return crit_slice_ns ? crit_slice_ns : default_slice();
}

static __always_inline u32 crit_slot(const struct task_struct *p)
{
	u32 pid = p->pid;
	u32 *sp;

	sp = bpf_map_lookup_elem(&tid_slot, &pid);
	if (!sp || *sp == 0 || *sp >= PULSE_SLOTS)
		return 0;
	return *sp;
}

static __always_inline bool is_test_task(const struct task_struct *p)
{
	return p->comm[0] == 'p' && p->comm[1] == 'u' && p->comm[2] == 'l' &&
	       p->comm[3] == 's' && p->comm[4] == 'e' && p->comm[5] == 'w';
}

static __always_inline void pulse_trace(const char *cb, const struct task_struct *p)
{
	u64 n;

	if (!pulse_debug || !is_test_task(p))
		return;
	n = __sync_fetch_and_add(&dbg_test_count, 1);
	if (n < 20 || n % 25 == 0)
		bpf_printk("pulse: %s pid=%d comm=%s n=%llu", cb, p->pid, p->comm, n);
}

/* Reconstruct d_e within +/- 2^31 ns of now from its low 32 bits. */
static __always_inline u64 decode_deadline(u32 lo, u64 now)
{
	s32 delta = (s32)(lo - (u32)now);

	return now + (s64)delta;
}

static __always_inline u64 crit_key(u32 slot, u64 now, bool *fallback, bool *stale)
{
	u32 k = slot;
	u64 *vp;
	u64 packed;
	u32 low;
	u64 dl, crem, scale, scaled;

	if (pulse_mode == PULSE_FIXED)
		return now;

	vp = bpf_map_lookup_elem(&keys, &k);
	packed = vp ? READ_ONCE(*vp) : 0;
	low = (u32)packed;
	if (!(low & KEY_VALID)) {
		*fallback = true;
		return now;
	}

	dl = decode_deadline((u32)(packed >> 32), now);
	if (dl < now)
		*stale = true;
	if (pulse_mode == PULSE_EDF)
		return dl;

	crem = low & ~KEY_VALID;
	scale = est_scale;
	scaled = (crem * scale) / 100;
	if (scaled >= dl)
		return 0;
	return dl - scaled;
}

static __always_inline void note_running(const struct task_struct *p, u32 slot, u64 key)
{
	u32 cpu = bpf_get_smp_processor_id();
	struct pulse_cpu *r;

	if (cpu >= PULSE_CPUS)
		return;
	r = bpf_map_lookup_elem(&running, &cpu);
	if (!r)
		return;
	r->key = key;
	r->pid = p->pid;
	r->slot = slot;
	r->critical = slot != 0;
}

static __always_inline void clear_running(const struct task_struct *p)
{
	u32 cpu = bpf_get_smp_processor_id();
	struct pulse_cpu *r;

	if (cpu >= PULSE_CPUS)
		return;
	r = bpf_map_lookup_elem(&running, &cpu);
	if (!r || r->pid != p->pid)
		return;
	r->pid = 0;
	r->slot = 0;
	r->critical = 0;
	r->key = 0;
}

/* Ask this CPU to dispatch. Not a preemption, so it is not a kick stat. */
static __always_inline void kick_dispatch(struct task_struct *p)
{
	u32 cpu = bpf_get_smp_processor_id();

	if (bpf_cpumask_test_cpu(cpu, p->cpus_ptr)) {
		scx_bpf_kick_cpu((s32)cpu, 0);
		return;
	}
	bpf_for(cpu, 0, PULSE_CPUS) {
		if (!bpf_cpumask_test_cpu((u32)cpu, p->cpus_ptr))
			continue;
		scx_bpf_kick_cpu((s32)cpu, 0);
		return;
	}
}

static __always_inline bool kick_for_crit(struct task_struct *p, u64 key)
{
	s32 victim = -1;
	u64 victim_key = 0;
	u32 victim_bg = 0;
	int cpu;

	bpf_for(cpu, 0, PULSE_CPUS) {
		u32 ck = (u32)cpu;
		struct pulse_cpu *r;

		r = bpf_map_lookup_elem(&running, &ck);
		if (!r || !r->pid)
			continue;
		if (!bpf_cpumask_test_cpu(ck, p->cpus_ptr))
			continue;
		if (!r->critical) {
			if (!victim_bg || r->key >= victim_key) {
				victim = cpu;
				victim_key = r->key;
				victim_bg = 1;
			}
			continue;
		}
		if (victim_bg || r->key <= key)
			continue;
		if (victim < 0 || r->key > victim_key) {
			victim = cpu;
			victim_key = r->key;
		}
	}

	if (victim < 0)
		return false;
	scx_bpf_kick_cpu(victim, SCX_KICK_PREEMPT);
	stat_inc(ST_KICK);
	return true;
}

static __always_inline void enqueue_crit(struct task_struct *p, u64 enq_flags)
{
	u32 slot = crit_slot(p);
	u64 now = bpf_ktime_get_ns();
	bool fallback = false, stale = false;
	u64 key = crit_key(slot, now, &fallback, &stale);

	if (fallback)
		stat_inc(ST_FALLBACK);
	if (stale)
		stat_inc(ST_STALE);
	stat_inc(ST_CRIT);
	p->scx.dsq_vtime = key;
	scx_bpf_dsq_insert_vtime(p, CRIT_DSQ, critical_slice(), key, enq_flags);
	if (!kick_for_crit(p, key))
		kick_dispatch(p);
}

static __always_inline void enqueue_bg(struct task_struct *p, u64 enq_flags)
{
	u64 vtime = p->scx.dsq_vtime;

	if (time_before(vtime, vtime_now - default_slice()))
		vtime = vtime_now - default_slice();
	stat_inc(ST_BG);
	p->scx.dsq_vtime = vtime;
	scx_bpf_dsq_insert_vtime(p, BG_DSQ, background_slice(), vtime, enq_flags);
	kick_dispatch(p);
}

s32 BPF_STRUCT_OPS(pulse_select_cpu, struct task_struct *p, s32 prev_cpu, u64 wake_flags)
{
	bool is_idle = false;
	s32 cpu;
	u32 slot;

	cpu = scx_bpf_select_cpu_dfl(p, prev_cpu, wake_flags, &is_idle);
	if (!is_idle)
		return cpu;

	slot = crit_slot(p);
	stat_inc(ST_IDLE);
	if (slot) {
		u64 now = bpf_ktime_get_ns();
		bool fallback = false, stale = false;
		u64 key = crit_key(slot, now, &fallback, &stale);

		if (fallback)
			stat_inc(ST_FALLBACK);
		if (stale)
			stat_inc(ST_STALE);
		stat_inc(ST_CRIT);
		p->scx.dsq_vtime = key;
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, critical_slice(), 0);
	} else {
		stat_inc(ST_BG);
		scx_bpf_dsq_insert(p, SCX_DSQ_LOCAL, background_slice(), 0);
	}
	return cpu;
}

void BPF_STRUCT_OPS(pulse_enqueue, struct task_struct *p, u64 enq_flags)
{
	pulse_trace("enqueue", p);
	if (crit_slot(p))
		enqueue_crit(p, enq_flags);
	else
		enqueue_bg(p, enq_flags);
}

void BPF_STRUCT_OPS(pulse_dispatch, s32 cpu, struct task_struct *prev)
{
	u32 zero = 0;
	u32 *streakp = bpf_map_lookup_elem(&crit_streak, &zero);
	bool want_bg = streakp && quota > 0 && *streakp >= quota;

	(void)cpu;
	(void)prev;
	if (want_bg && scx_bpf_dsq_move_to_local(BG_DSQ)) {
		*streakp = 0;
		return;
	}
	if (scx_bpf_dsq_move_to_local(CRIT_DSQ)) {
		if (streakp)
			(*streakp)++;
		return;
	}
	if (scx_bpf_dsq_move_to_local(BG_DSQ)) {
		if (streakp)
			*streakp = 0;
	}
}

void BPF_STRUCT_OPS(pulse_running, struct task_struct *p)
{
	u32 slot = crit_slot(p);

	note_running(p, slot, p->scx.dsq_vtime);
	if (slot)
		return;
	if (time_before(vtime_now, p->scx.dsq_vtime))
		vtime_now = p->scx.dsq_vtime;
}

void BPF_STRUCT_OPS(pulse_stopping, struct task_struct *p, bool runnable)
{
	u64 granted;

	(void)runnable;
	clear_running(p);
	if (crit_slot(p) || !p->scx.weight)
		return;

	granted = background_slice();
	if (p->scx.slice < granted)
		p->scx.dsq_vtime += (granted - p->scx.slice) * 100 / p->scx.weight;
}

void BPF_STRUCT_OPS(pulse_enable, struct task_struct *p)
{
	if (crit_slot(p))
		return;
	p->scx.dsq_vtime = vtime_now;
}

s32 BPF_STRUCT_OPS_SLEEPABLE(pulse_init)
{
	s32 ret;

	if (pulse_debug)
		bpf_printk("pulse: init, creating CRIT_DSQ and BG_DSQ");
	ret = scx_bpf_create_dsq(CRIT_DSQ, -1);
	if (ret)
		return ret;
	return scx_bpf_create_dsq(BG_DSQ, -1);
}

void BPF_STRUCT_OPS(pulse_exit, struct scx_exit_info *ei)
{
	UEI_RECORD(uei, ei);
}

SCX_OPS_DEFINE(pulse_ops,
	       .select_cpu		= (void *)pulse_select_cpu,
	       .enqueue			= (void *)pulse_enqueue,
	       .dispatch		= (void *)pulse_dispatch,
	       .running			= (void *)pulse_running,
	       .stopping		= (void *)pulse_stopping,
	       .enable			= (void *)pulse_enable,
	       .init			= (void *)pulse_init,
	       .exit			= (void *)pulse_exit,
	       .timeout_ms		= 30000,
	       .name			= "pulse");
