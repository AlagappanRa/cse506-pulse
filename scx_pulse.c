/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) 2022 Meta Platforms, Inc. and affiliates.
 * Copyright (c) 2022 Tejun Heo <tj@kernel.org>
 * Copyright (c) 2022 David Vernet <dvernet@meta.com>
 *
 * PULSE loader. See the top-level comment in scx_pulse.bpf.c for the policy.
 * The control fifo /tmp/pulse.ctl accepts, one command per line:
 *
 *   crit <pid>                      move pid to SCHED_EXT and register a slot
 *   bg <pid>                        move pid to SCHED_EXT as background
 *   key <slot> <deadline-ns> <crem-ns>
 *   key <slot> +<rel-ns> <crem-ns>  deadline is CLOCK_MONOTONIC now + rel
 *
 * Quota counts critical dispatches, not CPU time. Q = 0 does not reserve
 * background dispatch.
 */
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <unistd.h>
#include <signal.h>
#include <assert.h>
#include <errno.h>
#include <string.h>
#include <libgen.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <sched.h>
#include <sys/mman.h>
#ifndef SCHED_EXT
#define SCHED_EXT 7
#endif
#include <sys/stat.h>
#include <bpf/bpf.h>
#include <scx/common.h>
#include "scx_pulse.bpf.skel.h"

enum {
	PULSE_FIXED = 0,
	PULSE_EDF = 1,
	PULSE_SLACK = 2,
	ST_N = 6,
	PULSE_SLOTS = 64,
	KEY_VALID = 1u << 31,
};

const char help_fmt[] =
"A pulse sched_ext scheduler.\n"
"\n"
"Usage: %s [-v] [-d] [-g] [-m fixed|edf|slack] [-q N] [-b USEC] [-c USEC] [-s SCALE]\n"
"\n"
"  -m MODE       Critical key: fixed, edf, or slack (default slack)\n"
"  -q N          Background quota. After N critical dispatches, dispatch\n"
"                one background task. 0 disables the quota (default 4)\n"
"  -b USEC       Background slice in microseconds (default 2000)\n"
"  -c USEC       Critical slice in microseconds. 0 keeps the 20 ms default\n"
"  -g            Global class. Default is SCX_OPS_SWITCH_PARTIAL\n"
"  -s SCALE      SLACK remaining-work scale in percent (default 100)\n"
"  -d            Enable sampled bpf_printk for comm pulsew\n"
"  -v            Print libbpf debug messages\n"
"  -h            Display this help and exit\n"
"\n"
"Commands on /tmp/pulse.ctl: crit PID, bg PID, key SLOT DEADLINE_NS CREM_NS\n";

static bool verbose;
static volatile int exit_req;
static int ctl_fd = -1;
static int tid_fd = -1;
static volatile __u64 *key_mem;
static size_t key_bytes;
static int next_slot = 1;
static char line[128];
static size_t llen;

static int libbpf_print_fn(enum libbpf_print_level level, const char *format, va_list args)
{
	if (level == LIBBPF_DEBUG && !verbose)
		return 0;
	return vfprintf(stderr, format, args);
}

static void sigint_handler(int sig)
{
	(void)sig;
	exit_req = 1;
}

static void read_stats(struct scx_pulse *skel, __u64 *out, int nr_cpus, __u64 *scratch)
{
	__u32 idx;

	memset(out, 0, sizeof(out[0]) * ST_N);
	for (idx = 0; idx < ST_N; idx++) {
		int cpu;

		if (bpf_map_lookup_elem(bpf_map__fd(skel->maps.stats), &idx, scratch) < 0)
			continue;
		for (cpu = 0; cpu < nr_cpus; cpu++)
			out[idx] += scratch[cpu];
	}
}

static uint64_t mono_ns(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts))
		return 0;
	return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static __u64 pack_slot(uint64_t deadline_ns, uint64_t crem_ns)
{
	__u32 low, high;

	if (crem_ns > 0x7fffffff)
		crem_ns = 0x7fffffff;
	low = (uint32_t)crem_ns | KEY_VALID;
	high = (uint32_t)deadline_ns;
	return ((__u64)high << 32) | low;
}

static int set_ext(pid_t pid)
{
	struct sched_param sp = {0};

	if (sched_setscheduler(pid, SCHED_EXT, &sp)) {
		fprintf(stderr, "sched_setscheduler(%d): %s\n", (int)pid, strerror(errno));
		return -1;
	}
	return 0;
}

static void store_key(unsigned slot, uint64_t deadline_ns, uint64_t crem_ns)
{
	if (!key_mem || slot == 0 || slot >= PULSE_SLOTS) {
		fprintf(stderr, "key: bad slot %u\n", slot);
		return;
	}
	__atomic_store_n(&key_mem[slot], pack_slot(deadline_ns, crem_ns), __ATOMIC_RELEASE);
	printf("key slot=%u deadline_ns=%llu crem_ns=%llu\n",
	       slot, (unsigned long long)deadline_ns, (unsigned long long)crem_ns);
	fflush(stdout);
}

static void handle_line(char *text)
{
	int pid;
	unsigned slot;
	char dlbuf[32];
	unsigned long long crem, deadline;
	char *end;

	if (sscanf(text, "crit %d", &pid) == 1) {
		__u32 key = (__u32)pid;
		__u32 val;

		if (pid <= 0 || next_slot >= PULSE_SLOTS) {
			fprintf(stderr, "crit: cannot register pid %d\n", pid);
			return;
		}
		val = (__u32)next_slot;
		if (bpf_map_update_elem(tid_fd, &key, &val, BPF_ANY)) {
			fprintf(stderr, "crit: map update %d: %s\n", pid, strerror(errno));
			return;
		}
		if (set_ext(pid)) {
			bpf_map_delete_elem(tid_fd, &key);
			return;
		}
		printf("registered crit pid=%d slot=%d\n", pid, next_slot);
		fflush(stdout);
		next_slot++;
		return;
	}
	if (sscanf(text, "bg %d", &pid) == 1) {
		__u32 key = (__u32)pid;

		if (pid <= 0) {
			fprintf(stderr, "bg: bad pid\n");
			return;
		}
		bpf_map_delete_elem(tid_fd, &key);
		if (set_ext(pid))
			return;
		printf("registered bg pid=%d\n", pid);
		fflush(stdout);
		return;
	}
	if (sscanf(text, "key %u %31s %llu", &slot, dlbuf, &crem) == 3) {
		if (dlbuf[0] == '+') {
			deadline = mono_ns() + strtoull(dlbuf + 1, &end, 10);
			if (dlbuf[1] == '\0' || *end != '\0') {
				fprintf(stderr, "key: bad relative deadline\n");
				return;
			}
		} else {
			deadline = strtoull(dlbuf, &end, 10);
			if (dlbuf[0] == '\0' || *end != '\0') {
				fprintf(stderr, "key: bad deadline\n");
				return;
			}
		}
		store_key(slot, deadline, crem);
		return;
	}
	fprintf(stderr, "pulse.ctl: ignored '%s'\n", text);
}

static void drain_ctl(void)
{
	char buf[256];
	ssize_t n;
	ssize_t i;

	if (ctl_fd < 0)
		return;
	for (;;) {
		n = read(ctl_fd, buf, sizeof(buf));
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return;
		}
		if (n == 0)
			return;
		for (i = 0; i < n; i++) {
			if (buf[i] == '\n') {
				line[llen] = '\0';
				if (llen)
					handle_line(line);
				llen = 0;
			} else if (llen + 1 < sizeof(line)) {
				line[llen++] = buf[i];
			}
		}
	}
}

static int open_ctl(void)
{
	unlink("/tmp/pulse.ctl");
	if (mkfifo("/tmp/pulse.ctl", 0666)) {
		perror("mkfifo /tmp/pulse.ctl");
		return -1;
	}
	ctl_fd = open("/tmp/pulse.ctl", O_RDWR | O_NONBLOCK);
	if (ctl_fd < 0) {
		perror("open /tmp/pulse.ctl");
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	struct scx_pulse *skel = NULL;
	struct bpf_link *link = NULL;
	int mode = PULSE_SLACK;
	unsigned long quota = 4;
	unsigned long bg_us = 2000;
	unsigned long crit_us = 0;
	unsigned long scale = 100;
	bool debug = false;
	bool global = false;
	const char *mode_name = "slack";
	int opt;
	int nr_cpus;
	__u64 *scratch = NULL;
	__u64 partial;
	int ticks = 0;
	__u64 ecode = 0;

	libbpf_set_print(libbpf_print_fn);
	signal(SIGINT, sigint_handler);
	signal(SIGTERM, sigint_handler);

	while ((opt = getopt(argc, argv, "vgdm:q:b:c:s:h")) != -1) {
		switch (opt) {
		case 'v':
			verbose = true;
			break;
		case 'g':
			global = true;
			break;
		case 'd':
			debug = true;
			break;
		case 'm':
			if (!strcmp(optarg, "fixed")) {
				mode = PULSE_FIXED;
				mode_name = "fixed";
			} else if (!strcmp(optarg, "edf")) {
				mode = PULSE_EDF;
				mode_name = "edf";
			} else if (!strcmp(optarg, "slack")) {
				mode = PULSE_SLACK;
				mode_name = "slack";
			} else {
				fprintf(stderr, help_fmt, basename(argv[0]));
				return 1;
			}
			break;
		case 'q':
			quota = strtoul(optarg, NULL, 10);
			break;
		case 'b':
			bg_us = strtoul(optarg, NULL, 10);
			break;
		case 'c':
			crit_us = strtoul(optarg, NULL, 10);
			break;
		case 's':
			scale = strtoul(optarg, NULL, 10);
			if (scale > 10000)
				scale = 10000;
			break;
		default:
			fprintf(stderr, help_fmt, basename(argv[0]));
			return opt != 'h';
		}
	}

	nr_cpus = libbpf_num_possible_cpus();
	if (nr_cpus <= 0) {
		fprintf(stderr, "libbpf_num_possible_cpus failed\n");
		return 1;
	}
	scratch = calloc((size_t)nr_cpus, sizeof(*scratch));
	if (!scratch)
		return 1;

	skel = SCX_OPS_OPEN(pulse_ops, scx_pulse);
	partial = SCX_OPS_SWITCH_PARTIAL;
	if (!partial) {
		fprintf(stderr, "SCX_OPS_SWITCH_PARTIAL is unavailable on this kernel\n");
		return 1;
	}
	if (global)
		partial = 0;
	else
		skel->struct_ops.pulse_ops->flags |= partial;
	skel->rodata->pulse_mode = mode;
	skel->rodata->quota = quota;
	skel->rodata->est_scale = scale;
	skel->rodata->bg_slice_ns = bg_us * 1000ull;
	skel->rodata->crit_slice_ns = crit_us * 1000ull;
	skel->rodata->pulse_debug = debug;

	SCX_OPS_LOAD(skel, pulse_ops, scx_pulse, uei);
	tid_fd = bpf_map__fd(skel->maps.tid_slot);
	key_bytes = 4096;
	key_mem = mmap(NULL, key_bytes, PROT_READ | PROT_WRITE, MAP_SHARED,
		       bpf_map__fd(skel->maps.keys), 0);
	if (key_mem == MAP_FAILED) {
		perror("mmap keys");
		key_mem = NULL;
		scx_pulse__destroy(skel);
		free(scratch);
		return 1;
	}
	if (open_ctl()) {
		munmap((void *)key_mem, key_bytes);
		scx_pulse__destroy(skel);
		free(scratch);
		return 1;
	}
	unlink("/sys/fs/bpf/pulse_keys");
	unlink("/sys/fs/bpf/pulse_tids");
	if (bpf_obj_pin(bpf_map__fd(skel->maps.keys), "/sys/fs/bpf/pulse_keys") ||
	    bpf_obj_pin(tid_fd, "/sys/fs/bpf/pulse_tids")) {
		fprintf(stderr, "pin maps: %s (bench needs bpffs on /sys/fs/bpf)\n",
			strerror(errno));
	}

	link = SCX_OPS_ATTACH(skel, pulse_ops, scx_pulse);
	printf("pulse ready mode=%s quota=%lu bg_slice_us=%lu crit_slice_us=%lu est_scale=%lu partial=%llu\n",
	       mode_name, quota, bg_us, crit_us, scale, (unsigned long long)partial);
	fflush(stdout);

	while (!exit_req && !UEI_EXITED(skel, uei)) {
		struct pollfd pfd = {
			.fd = ctl_fd,
			.events = POLLIN,
		};

		poll(&pfd, 1, 200);
		drain_ctl();
		if (++ticks < 5)
			continue;
		ticks = 0;
		{
			__u64 stats[ST_N];

			read_stats(skel, stats, nr_cpus, scratch);
			printf("crit=%llu bg=%llu kick=%llu idle=%llu fallback=%llu stale=%llu\n",
			       (unsigned long long)stats[0], (unsigned long long)stats[1],
			       (unsigned long long)stats[2], (unsigned long long)stats[3],
			       (unsigned long long)stats[4], (unsigned long long)stats[5]);
			fflush(stdout);
		}
	}

	bpf_link__destroy(link);
	ecode = UEI_REPORT(skel, uei);
	munmap((void *)key_mem, key_bytes);
	close(ctl_fd);
	unlink("/tmp/pulse.ctl");
	unlink("/sys/fs/bpf/pulse_keys");
	unlink("/sys/fs/bpf/pulse_tids");
	scx_pulse__destroy(skel);
	free(scratch);
	return ecode ? 1 : 0;
}
