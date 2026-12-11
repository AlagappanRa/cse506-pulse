/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Open-loop pipeline for the PULSE scheduler study.
 *
 * Four stages, several workers each, blocking queues, and fixed spin-loop
 * service. The generator is pinned to CPU 0. Workers and one background
 * spinner share CPUs 2-5. Latency is from the intended arrival time.
 *
 * Types A and B share a deadline class but not remaining work, so EDF and
 * SLACK order them differently. --check-mix exits after printing that fact.
 * Percentiles from a run on this VM are observations, not paper numbers.
 *
 * --policy pulse requires root, a loaded scx_pulse, and pinned maps:
 *   /sys/fs/bpf/pulse_keys   mmapable u64 slots
 *   /sys/fs/bpf/pulse_tids   tid -> slot
 * The upstream stage release-stores the downstream worker's key first.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <linux/bpf.h>

#ifndef SCHED_EXT
#define SCHED_EXT 7
#endif

enum {
	NSTAGES = 4,
	NTYPES = 3,
	MAX_WORKERS = 3,
	QCAP = 8192,
	KEY_VALID = 1u << 31,
	CPU_GEN = 0,
	CPU_WORK_LO = 2,
	CPU_WORK_HI = 5
};

/* decode, signal, risk, order. Microseconds of calibrated spin. */
static const int SVC_US[NTYPES][NSTAGES] = {
	{ 40, 40, 40, 40 },
	{ 40, 40, 280, 40 },
	{ 40, 120, 40, 40 }
};
/* Offsets from intended arrival. The 200us gap is smaller than the extra
 * remaining work of type B, so EDF and SLACK rank A and B differently.
 * Retune these on the measurement machine; this VM's queueing is milliseconds.
 */
static const int DL_US[NTYPES] = { 20000, 20200, 40000 };
static const int FRAC_PCT[NTYPES] = { 40, 40, 20 };

static int g_workers = 2;
static uint64_t g_iters_per_us = 1;
static volatile uint64_t g_spin_sink;
static volatile int g_stop;
static volatile uint64_t g_bg_iters;
static volatile pid_t g_bg_tid;
static uint32_t g_finished;
static uint32_t g_tids_ready;
static int g_rr[NSTAGES];

struct event {
	uint64_t intended_ns;
	uint64_t done_ns;
	uint64_t deadline_ns;
	uint64_t crem_ns;
	uint64_t edf_key;
	uint64_t slack_key;
	uint64_t start_ns[4];
	uint64_t end_ns[4];
	uint32_t type;
	uint32_t dropped;
};

struct queue {
	pthread_mutex_t mu;
	pthread_cond_t cv;
	int slots[QCAP];
	int head, tail, count;
};

struct worker {
	int stage;
	int idx;
	int slot;
	pid_t tid;
	struct queue q;
	pthread_t thread;
};

static struct event *g_events;
static struct worker g_w[NSTAGES][MAX_WORKERS];
static int g_use_pulse;
static int g_fifo;
static int g_burst;
static int g_noise;
static double g_cap_override;
static volatile uint64_t *g_keys;
static int g_tid_fd = -1;

static uint64_t mono_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static uint64_t rng_state;

static uint32_t rng_u32(void)
{
	uint64_t x = rng_state;

	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	rng_state = x;
	return (uint32_t)((x * 0x2545F4914F6CDD1Dull) >> 32);
}

static void pin_cpus(int lo, int hi)
{
	cpu_set_t set;
	int cpu;

	CPU_ZERO(&set);
	for (cpu = lo; cpu <= hi; cpu++)
		CPU_SET(cpu, &set);
	if (pthread_setaffinity_np(pthread_self(), sizeof(set), &set))
		perror("pthread_setaffinity_np");
}

static uint64_t pack_slot(uint64_t deadline_ns, uint64_t crem_ns)
{
	uint32_t low, high;

	if (crem_ns > 0x7fffffffu)
		crem_ns = 0x7fffffffu;
	low = (uint32_t)crem_ns | KEY_VALID;
	high = (uint32_t)deadline_ns;
	return ((uint64_t)high << 32) | low;
}

static uint64_t crem_from(int type, int stage)
{
	uint64_t sum = 0;
	int s;

	for (s = stage; s < NSTAGES; s++)
		sum += (uint64_t)SVC_US[type][s] * 1000ull;
	return sum;
}

static uint64_t slack_of(uint64_t deadline_ns, uint64_t crem)
{
	if (crem >= deadline_ns)
		return 0;
	return deadline_ns - crem;
}

static void publish_key(int slot, uint64_t deadline_ns, uint64_t crem)
{
	if (!g_use_pulse || !g_keys || slot <= 0)
		return;
	__atomic_store_n(&g_keys[slot], pack_slot(deadline_ns, crem), __ATOMIC_RELEASE);
}

static int stage_order_disagrees(int stage)
{
	uint64_t edf_a = (uint64_t)DL_US[0] * 1000ull;
	uint64_t edf_b = (uint64_t)DL_US[1] * 1000ull;
	uint64_t slack_a = slack_of(edf_a, crem_from(0, stage));
	uint64_t slack_b = slack_of(edf_b, crem_from(1, stage));

	return (edf_a < edf_b) != (slack_a < slack_b);
}

static int check_mix(void)
{
	int stage, any = 0;

	for (stage = 0; stage < NSTAGES; stage++) {
		int flip = stage_order_disagrees(stage);

		printf("mix stage=%d cremA_ns=%" PRIu64 " cremB_ns=%" PRIu64
		       " disagree=%d\n",
		       stage, crem_from(0, stage), crem_from(1, stage), flip);
		any |= flip;
	}
	printf("mix_disagree=%d\n", any);
	return any ? 0 : 2;
}

static void burn(uint64_t n)
{
	volatile uint64_t x = 0;
	uint64_t i;

	for (i = 0; i < n; i++)
		x += i;
	g_spin_sink += x;
}

static void calibrate(void)
{
	const uint64_t iters = 2000000ull;
	uint64_t t0, dt;

	pin_cpus(CPU_WORK_LO, CPU_WORK_LO);
	t0 = mono_ns();
	burn(iters);
	dt = mono_ns() - t0;
	if (dt == 0)
		dt = 1;
	g_iters_per_us = iters * 1000ull / dt;
	if (g_iters_per_us == 0)
		g_iters_per_us = 1;
	fprintf(stderr, "obs calibrate_ns=%" PRIu64 " iters_per_us=%" PRIu64 "\n",
		dt, g_iters_per_us);
}

static void spin_us(int us)
{
	burn((uint64_t)us * g_iters_per_us);
}

static double capacity_eps(void)
{
	double worst = 0;
	int stage, type;

	for (stage = 0; stage < NSTAGES; stage++) {
		double mean = 0;

		for (type = 0; type < NTYPES; type++)
			mean += (FRAC_PCT[type] / 100.0) * SVC_US[type][stage];
		if (mean > worst)
			worst = mean;
	}
	if (worst < 1)
		worst = 1;
	return g_workers / (worst * 1e-6);
}

static int pick_type(void)
{
	int r = (int)(rng_u32() % 100);

	if (r < FRAC_PCT[0])
		return 0;
	if (r < FRAC_PCT[0] + FRAC_PCT[1])
		return 1;
	return 2;
}

static struct worker *pick_worker(int stage)
{
	int rr = __atomic_fetch_add(&g_rr[stage], 1, __ATOMIC_RELAXED);

	return &g_w[stage][rr % g_workers];
}

static int q_push(struct queue *q, int ev)
{
	pthread_mutex_lock(&q->mu);
	if (q->count == QCAP) {
		pthread_mutex_unlock(&q->mu);
		return -1;
	}
	q->slots[q->tail] = ev;
	q->tail = (q->tail + 1) % QCAP;
	q->count++;
	pthread_cond_signal(&q->cv);
	pthread_mutex_unlock(&q->mu);
	return 0;
}

static int q_pop(struct queue *q)
{
	int ev;

	pthread_mutex_lock(&q->mu);
	while (q->count == 0 && !g_stop)
		pthread_cond_wait(&q->cv, &q->mu);
	if (q->count == 0) {
		pthread_mutex_unlock(&q->mu);
		return -1;
	}
	ev = q->slots[q->head];
	q->head = (q->head + 1) % QCAP;
	q->count--;
	pthread_mutex_unlock(&q->mu);
	return ev;
}

static void wake_all(void)
{
	int stage, i;

	for (stage = 0; stage < NSTAGES; stage++) {
		for (i = 0; i < g_workers; i++) {
			pthread_mutex_lock(&g_w[stage][i].q.mu);
			pthread_cond_broadcast(&g_w[stage][i].q.cv);
			pthread_mutex_unlock(&g_w[stage][i].q.mu);
		}
	}
}

static void account(struct event *ev, int dropped)
{
	ev->dropped = (uint32_t)dropped;
	if (!dropped)
		ev->done_ns = mono_ns();
	__atomic_fetch_add(&g_finished, 1, __ATOMIC_RELEASE);
}

static uint64_t noisy_crem(uint64_t crem, int id, int stage)
{
	uint64_t x = ((uint64_t)id << 8) ^ (uint64_t)stage * 0x9E3779B97F4A7C15ull;

	x ^= x >> 30;
	x *= 0xBF58476D1CE4E5B9ull;
	x ^= x >> 27;
	/* Uniform 50%..150% of the true remaining work. */
	return crem * (50 + (x % 101)) / 100;
}

static int handoff(struct event *ev, int id, int next_stage)
{
	struct worker *dst = pick_worker(next_stage);
	uint64_t crem = crem_from(ev->type, next_stage);

	if (g_noise)
		crem = noisy_crem(crem, id, next_stage);
	publish_key(dst->slot, ev->deadline_ns, crem);
	if (q_push(&dst->q, id)) {
		account(ev, 1);
		return -1;
	}
	return 0;
}

static void *worker_fn(void *arg)
{
	struct worker *w = arg;

	pin_cpus(CPU_WORK_LO, CPU_WORK_HI);
	pthread_setname_np(pthread_self(), "pulsew");
	w->tid = (pid_t)syscall(SYS_gettid);
	__atomic_fetch_add(&g_tids_ready, 1, __ATOMIC_RELEASE);

	for (;;) {
		int id = q_pop(&w->q);
		struct event *ev;

		if (id < 0)
			break;
		ev = &g_events[id];
		ev->start_ns[w->stage] = mono_ns();
		spin_us(SVC_US[ev->type][w->stage]);
		ev->end_ns[w->stage] = mono_ns();
		if (w->stage + 1 < NSTAGES)
			handoff(ev, id, w->stage + 1);
		else
			account(ev, 0);
	}
	return NULL;
}

static void *bg_fn(void *arg)
{
	(void)arg;
	pin_cpus(CPU_WORK_LO, CPU_WORK_HI);
	pthread_setname_np(pthread_self(), "pulsebg");
	g_bg_tid = (pid_t)syscall(SYS_gettid);
	while (!g_stop) {
		uint64_t x = 0;
		int i;

		for (i = 0; i < 256; i++)
			x += (uint64_t)i;
		g_spin_sink += x;
		g_bg_iters++;
	}
	return NULL;
}

static int bpf_get(const char *path)
{
	union bpf_attr attr;
	int fd;

	memset(&attr, 0, sizeof(attr));
	attr.pathname = (uint64_t)(uintptr_t)path;
	fd = (int)syscall(__NR_bpf, BPF_OBJ_GET, &attr, sizeof(attr));
	if (fd < 0)
		fprintf(stderr, "BPF_OBJ_GET %s: %s\n", path, strerror(errno));
	return fd;
}

static int map_update(int fd, uint32_t key, uint32_t val)
{
	union bpf_attr attr;

	memset(&attr, 0, sizeof(attr));
	attr.map_fd = (uint32_t)fd;
	attr.key = (uint64_t)(uintptr_t)&key;
	attr.value = (uint64_t)(uintptr_t)&val;
	attr.flags = BPF_ANY;
	if (syscall(__NR_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr)) < 0) {
		perror("BPF_MAP_UPDATE_ELEM");
		return -1;
	}
	return 0;
}

static int set_policy(pid_t tid, int policy, int priority)
{
	struct sched_param sp;

	memset(&sp, 0, sizeof(sp));
	sp.sched_priority = priority;
	if (sched_setscheduler(tid, policy, &sp)) {
		fprintf(stderr, "sched_setscheduler(%d): %s\n", (int)tid, strerror(errno));
		return -1;
	}
	return 0;
}

static int set_ext(pid_t tid)
{
	return set_policy(tid, SCHED_EXT, 0);
}

static int attach_pulse(pid_t bg_tid)
{
	int keys_fd, stage, i;

	keys_fd = bpf_get("/sys/fs/bpf/pulse_keys");
	g_tid_fd = bpf_get("/sys/fs/bpf/pulse_tids");
	if (keys_fd < 0 || g_tid_fd < 0)
		return -1;
	g_keys = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, keys_fd, 0);
	if (g_keys == MAP_FAILED) {
		perror("mmap pulse_keys");
		g_keys = NULL;
		return -1;
	}
	for (stage = 0; stage < NSTAGES; stage++) {
		for (i = 0; i < g_workers; i++) {
			struct worker *w = &g_w[stage][i];

			if (map_update(g_tid_fd, (uint32_t)w->tid, (uint32_t)w->slot) ||
			    set_ext(w->tid))
				return -1;
		}
	}
	if (bg_tid > 0 && set_ext(bg_tid))
		return -1;
	return 0;
}

static int cmp_u64(const void *a, const void *b)
{
	uint64_t xa = *(const uint64_t *)a;
	uint64_t xb = *(const uint64_t *)b;

	if (xa < xb)
		return -1;
	if (xa > xb)
		return 1;
	return 0;
}

static void write_csv(const char *path, int n, uint64_t *lat, int nlat,
		       double load, double cap)
{
	FILE *out = fopen(path, "w");
	int i;
	uint64_t p50 = 0, p99 = 0, p999 = 0;

	if (!out) {
		perror(path);
		return;
	}
	fprintf(out, "# iters_per_us=%" PRIu64 " load=%.3f capacity_eps=%.1f\n",
		g_iters_per_us, load, cap);
	fprintf(out, "event,type,dropped,intended_ns,done_ns,latency_ns,deadline_ns,crem_ns,edf_key,slack_key\n");
	for (i = 0; i < n; i++) {
		struct event *ev = &g_events[i];
		uint64_t lat_ns = 0;

		if (!ev->dropped && ev->done_ns >= ev->intended_ns)
			lat_ns = ev->done_ns - ev->intended_ns;
		fprintf(out, "%d,%u,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 "\n",
			i, ev->type, ev->dropped, ev->intended_ns, ev->done_ns, lat_ns,
			ev->deadline_ns, ev->crem_ns, ev->edf_key, ev->slack_key);
	}
	fclose(out);
	if (nlat > 0) {
		qsort(lat, (size_t)nlat, sizeof(*lat), cmp_u64);
		p50 = lat[nlat / 2];
		p99 = lat[(nlat * 99) / 100];
		if (nlat >= 1000)
			p999 = lat[(nlat * 999) / 1000];
		else
			p999 = lat[nlat - 1];
	}
	fprintf(stderr, "obs completions=%d drops=%d p50_us=%" PRIu64 " p99_us=%" PRIu64
		" p999_us=%" PRIu64 " bg_iters=%" PRIu64 "\n",
		nlat, n - nlat,
		(uint64_t)(p50 / 1000ull), (uint64_t)(p99 / 1000ull),
		(uint64_t)(p999 / 1000ull), (uint64_t)g_bg_iters);
}

static void usage(const char *argv0)
{
	fprintf(stderr,
		"Usage: %s [-c] [-p normal|pulse|fifo] [-s seed] [-n events] [-l load]\n"
		"          [-C eps] [-w workers] [-o csv] [-A] [-N] [-B]\n"
		"  -c   show that EDF and SLACK order the mix differently, then exit\n"
		"  -p   normal: CFS; fifo: SCHED_FIFO on workers; pulse: SCHED_EXT\n"
		"  -l   offered load as a fraction of capacity\n"
		"  -C   use this capacity in events/sec instead of the analytical estimate\n"
		"  -A   ON/OFF bursts with the same mean rate\n"
		"  -N   publish C_rem with uniform ±50%% error\n"
		"  -B   do not run the background spinner\n",
		argv0);
}

static void sleep_until(uint64_t abs_ns)
{
	struct timespec ts = {
		.tv_sec = (time_t)(abs_ns / 1000000000ull),
		.tv_nsec = (long)(abs_ns % 1000000000ull)
	};

	clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &ts, NULL);
}

int main(int argc, char **argv)
{
	int opt, check = 0, background = 1, n = 3000;
	int i, stage, nlat = 0, need;
	unsigned long seed = 1;
	double load = 0.9, cap, lambda;
	const char *policy = "normal";
	const char *csv = "/tmp/pulse_bench.csv";
	pthread_t bg = 0;
	uint64_t *lat = NULL;
	uint64_t start, timeout_ns;
	int rc = 0;

	while ((opt = getopt(argc, argv, "cp:s:n:l:C:w:o:ANBh")) != -1) {
		switch (opt) {
		case 'c':
			check = 1;
			break;
		case 'p':
			policy = optarg;
			break;
		case 'C':
			g_cap_override = strtod(optarg, NULL);
			break;
		case 's':
			seed = strtoul(optarg, NULL, 10);
			break;
		case 'n':
			n = atoi(optarg);
			break;
		case 'l':
			load = strtod(optarg, NULL);
			break;
		case 'w':
			g_workers = atoi(optarg);
			break;
		case 'o':
			csv = optarg;
			break;
		case 'A':
			g_burst = 1;
			break;
		case 'N':
			g_noise = 1;
			break;
		case 'B':
			background = 0;
			break;
		default:
			usage(argv[0]);
			return opt == 'h' ? 0 : 1;
		}
	}
	if (check)
		return check_mix();
	if (strcmp(policy, "normal") && strcmp(policy, "pulse") && strcmp(policy, "fifo")) {
		usage(argv[0]);
		return 1;
	}
	if (g_workers < 1 || g_workers > MAX_WORKERS || n < 1 || load <= 0) {
		fprintf(stderr, "bad workers, events, or load\n");
		return 1;
	}
	g_use_pulse = strcmp(policy, "pulse") == 0;
	g_fifo = strcmp(policy, "fifo") == 0;
	if (!stage_order_disagrees(0)) {
		fprintf(stderr, "event mix does not separate EDF and SLACK\n");
		return 2;
	}

	rng_state = seed ? seed : 1;
	calibrate();
	cap = g_cap_override > 0 ? g_cap_override : capacity_eps();
	lambda = load * cap;
	fprintf(stderr, "obs analytical_capacity_eps=%.1f lambda_eps=%.1f policy=%s\n",
		cap, lambda, policy);

	g_events = calloc((size_t)n, sizeof(*g_events));
	lat = calloc((size_t)n, sizeof(*lat));
	if (!g_events || !lat)
		return 1;

	need = NSTAGES * g_workers;
	for (stage = 0; stage < NSTAGES; stage++) {
		for (i = 0; i < g_workers; i++) {
			struct worker *w = &g_w[stage][i];

			w->stage = stage;
			w->idx = i;
			w->slot = stage * g_workers + i + 1;
			pthread_mutex_init(&w->q.mu, NULL);
			pthread_cond_init(&w->q.cv, NULL);
			if (pthread_create(&w->thread, NULL, worker_fn, w)) {
				perror("pthread_create");
				return 1;
			}
		}
	}
	if (background && pthread_create(&bg, NULL, bg_fn, NULL)) {
		perror("pthread_create bg");
		return 1;
	}
	while ((int)__atomic_load_n(&g_tids_ready, __ATOMIC_ACQUIRE) < need)
		usleep(1000);
	if (background) {
		for (i = 0; i < 1000 && g_bg_tid == 0; i++)
			usleep(1000);
	}
	if (g_use_pulse && attach_pulse(background ? g_bg_tid : 0))
		return 1;
	if (g_fifo) {
		for (stage = 0; stage < NSTAGES; stage++) {
			for (i = 0; i < g_workers; i++) {
				if (set_policy(g_w[stage][i].tid, SCHED_FIFO, 20))
					return 1;
			}
		}
	}

	pin_cpus(CPU_GEN, CPU_GEN);
	start = mono_ns() + 20000000ull;
	for (i = 0; i < n; i++) {
		struct event *ev = &g_events[i];
		struct worker *dst;
		uint64_t crem;

		if (i == 0)
			ev->intended_ns = start;
		else if (!g_burst)
			ev->intended_ns = g_events[i - 1].intended_ns +
				(uint64_t)(-log(((rng_u32() + 1.0) / 4294967296.0)) / lambda * 1e9);
		else {
			const uint64_t period = 300000000ull;
			const uint64_t on = 100000000ull;
			uint64_t prev = g_events[i - 1].intended_ns;
			uint64_t into = (prev - start) % period;
			double rate = lambda * 3.0;

			if (into >= on)
				prev += period - into;
			ev->intended_ns = prev +
				(uint64_t)(-log(((rng_u32() + 1.0) / 4294967296.0)) / rate * 1e9);
			into = (ev->intended_ns - start) % period;
			if (into >= on)
				ev->intended_ns += period - into;
		}
		ev->type = (uint32_t)pick_type();
		ev->deadline_ns = ev->intended_ns + (uint64_t)DL_US[ev->type] * 1000ull;
		ev->crem_ns = crem_from((int)ev->type, 0);
		ev->edf_key = ev->deadline_ns;
		ev->slack_key = slack_of(ev->deadline_ns, ev->crem_ns);
		sleep_until(ev->intended_ns);
		dst = pick_worker(0);
		crem = ev->crem_ns;
		if (g_noise)
			crem = noisy_crem(crem, i, 0);
		publish_key(dst->slot, ev->deadline_ns, crem);
		if (q_push(&dst->q, i))
			account(ev, 1);
	}

	timeout_ns = mono_ns() + 5000000000ull + (uint64_t)((n / lambda) * 4e9);
	while ((int)__atomic_load_n(&g_finished, __ATOMIC_ACQUIRE) < n) {
		if (mono_ns() > timeout_ns) {
			fprintf(stderr, "timed out with finished=%u of %d\n", g_finished, n);
			rc = 1;
			break;
		}
		usleep(1000);
	}

	g_stop = 1;
	wake_all();
	for (stage = 0; stage < NSTAGES; stage++) {
		for (i = 0; i < g_workers; i++)
			pthread_join(g_w[stage][i].thread, NULL);
	}
	if (background)
		pthread_join(bg, NULL);

	for (i = 0; i < n; i++) {
		struct event *ev = &g_events[i];

		if (!ev->dropped && ev->done_ns >= ev->intended_ns)
			lat[nlat++] = ev->done_ns - ev->intended_ns;
	}
	{
		double elapsed_s = (double)(mono_ns() - start) / 1e9;
		uint64_t *qwait = calloc((size_t)n, sizeof(*qwait));
		uint64_t *svc = calloc((size_t)n, sizeof(*svc));
		int nsplit = 0;
		int s;

		if (elapsed_s < 0.001)
			elapsed_s = 0.001;
		fprintf(stderr, "obs elapsed_s=%.3f throughput_eps=%.1f\n",
			elapsed_s, nlat / elapsed_s);
		for (i = 0; i < n; i++) {
			struct event *ev = &g_events[i];
			uint64_t qsum = 0, ssum = 0;

			if (ev->dropped || !ev->start_ns[0] || !ev->end_ns[NSTAGES - 1])
				continue;
			if (ev->start_ns[0] >= ev->intended_ns)
				qsum += ev->start_ns[0] - ev->intended_ns;
			for (s = 0; s < NSTAGES; s++) {
				if (ev->end_ns[s] >= ev->start_ns[s])
					ssum += ev->end_ns[s] - ev->start_ns[s];
				if (s > 0 && ev->start_ns[s] >= ev->end_ns[s - 1])
					qsum += ev->start_ns[s] - ev->end_ns[s - 1];
			}
			qwait[nsplit] = qsum;
			svc[nsplit] = ssum;
			nsplit++;
		}
		if (nsplit > 0) {
			qsort(qwait, (size_t)nsplit, sizeof(*qwait), cmp_u64);
			qsort(svc, (size_t)nsplit, sizeof(*svc), cmp_u64);
			fprintf(stderr,
				"obs queue_p50_us=%" PRIu64 " queue_p99_us=%" PRIu64
				" service_p50_us=%" PRIu64 " service_p99_us=%" PRIu64 "\n",
				(uint64_t)(qwait[nsplit / 2] / 1000ull),
				(uint64_t)(qwait[(nsplit * 99) / 100] / 1000ull),
				(uint64_t)(svc[nsplit / 2] / 1000ull),
				(uint64_t)(svc[(nsplit * 99) / 100] / 1000ull));
		}
		free(qwait);
		free(svc);
	}
	write_csv(csv, n, lat, nlat, load, cap);
	free(lat);
	free(g_events);
	return rc || nlat == 0;
}
