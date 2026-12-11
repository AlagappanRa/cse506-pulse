# PULSE

Pipeline-slack scheduling for `sched_ext`. An upstream stage publishes one 64-bit key for the downstream worker. PULSE keeps critical and background tasks on separate queues. Fixed, earliest-deadline, and slack modes share placement, preemption, slice, and quota. Only the critical key changes.

The study machine is an AMD Ryzen 5 3600 (6 identical cores, SMT on), Ubuntu 26.04, kernel `7.0.0-43-generic`. Measured pipeline capacity, with no background work, is 9964 completed events per second. The load sweep uses fractions of that rate.

## Build

On a machine whose running kernel has `CONFIG_SCHED_CLASS_EXT=y` and `CONFIG_DEBUG_INFO_BTF=y`:

```bash
git clone --depth 1 --branch v7.0 https://github.com/torvalds/linux.git ~/linux-sx
cp scx_pulse.bpf.c scx_pulse.c ~/linux-sx/tools/sched_ext/
# add scx_pulse to c-sched-targets in that Makefile
make -C ~/linux-sx/tools/sched_ext -j"$(nproc)" scx_pulse scx_simple
make -C . pulse_bench
```

`scx_pulse` is loaded with partial switching. Only threads moved to `SCHED_EXT` run under it.

## One run

```bash
# normal, fifo, simple, fixed, edf, or slack
# CRIT_US is the critical slice in microseconds. 0 keeps the 20 ms default.
# GLOBAL=1 clears SCX_OPS_SWITCH_PARTIAL.
CAP_EPS=9964 CRIT_US=200 ./run_one.sh slack 1 40000 0.90 /tmp/slack.csv
```

`CAP_EPS` is the measured capacity. Without it, the bench uses a spin-only estimate that this machine did not sustain.

## Sweeps

`run_all.sh` is the E1 load sweep: six policies, loads 0.50, 0.75, 0.90, and 1.10, five trials, 200000 events, shuffled. Results from that sweep are in `results/e1`.

`run_rest.sh` is the burst decomposition (E2), the quota sweep (E3), the estimate-error sweep (E4), and one overhead trial (E5).

`plot.py` reads the E1 logs and writes `results/e1_summary.csv` and `results/e1_p999_vs_load.png`.

## Key layout

One `u64` per worker, release-stored by the benchmark and read once in BPF:

- bits 63..32: low 32 bits of the `CLOCK_MONOTONIC` deadline, in nanoseconds
- bit 31: valid
- bits 30..0: remaining work, in nanoseconds

The deadline must be within about 2.1 seconds of the enqueue. Slack uses `deadline - C_rem * est_scale / 100`.

## Credit

The scheduler is derived from `scx_simple` (GPL-2.0; Meta; Tejun Heo; David Vernet). AI tools were used for design review, debugging, and drafting.
