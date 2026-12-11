# PULSE: remaining-work slack for a four-stage pipeline

Alagappan Ramanathan

## What was compared

PULSE is a `sched_ext` policy derived from `scx_simple`. Critical threads and a background spinner sit on two queues. Three modes share placement, a 20 ms critical slice, preemption, and a quota of four critical dispatches per background dispatch. Only the critical key changes: enqueue time (fixed), absolute deadline (earliest deadline), or deadline minus remaining work (slack). The key is one 64-bit word in a shared-memory map, written by the upstream stage before it wakes the downstream worker.

The workload is an open-loop pipeline: decode, signal, risk, order, two workers each, plus a background spinner. Workers are pinned to logical CPUs 2–5 of an AMD Ryzen 5 3600, which are four distinct physical cores. The generator is pinned to CPU 0. Latency is measured from the intended arrival time. Two of the three event types have deadlines 200 µs apart and remaining work that differs by more than that, so earliest-deadline and slack order them differently.

Measured capacity, from a saturated run with no background work, is 9964 completed events per second. The spin-only estimate was 14706 and was not used. The load sweep offers 50, 75, 90, and 110 percent of 9964 events per second. Each cell is five trials of 200000 events, in random order. The kernel is `7.0.0-43-generic`. Hardware `cycles`, `instructions`, and `cache-misses` count. The Intel event `LLC-load-misses` does not exist on this AMD CPU.

## Load sweep

Median p99.9 across the five trials, in milliseconds:

| Policy | 50% | 75% | 90% | 110% |
|---|---:|---:|---:|---:|
| normal (EEVDF) | 4738 | 9024 | 9471 | 11700 |
| scx_simple | 284 | 247 | 227 | 96 |
| SCHED_FIFO | 5908 | 14819 | 14616 | 7841 |
| PULSE fixed | 8742 | 8863 | 5266 | 9546 |
| PULSE earliest-deadline | 6068 | 4323 | 11039 | 8882 |
| PULSE slack | 11095 | 9276 | 11802 | 14566 |

`scx_simple` also drops no events at any load. Every other policy drops thousands to tens of thousands of events once the offered load reaches 75 percent, and the tails sit in the seconds. Slack is not better than earliest-deadline on this host. Both are in the same band as the default scheduler. Fixed is not clearly better than either. `SCHED_FIFO` on the critical threads is worse than the default scheduler at 75 and 90 percent.

The figure is `results/e1_p999_vs_load.svg`.

## Why the tails look like this

The pipeline's CPU demand at the labeled service times is about one event every 70 µs on four cores, which is the 14706/s estimate. The machine completes about 10000/s when saturated and otherwise idle. At 75 percent of 9964, the offered rate is already near that plateau, so queueing of hundreds of milliseconds is expected for any policy that does not keep the workers moving.

`scx_simple` replaces the scheduler for every thread, including the generator and the background spinner, and its single vtime queue keeps the pipeline near its service time (p50 around 0.3 ms). PULSE is partial: only the registered workers and the spinner run under it, on a 20 ms critical slice. With eight critical threads on four cores, a thread can wait out another thread's leftover slice, and the quota still inserts the spinner. That is enough to push the open-loop queues to their cap and turn the tail into seconds. The 20 ms deadlines used for the key are shorter than that queueing, so many slack and earliest-deadline keys are already in the past by the time the worker is enqueued. A past key still orders the queue, but it no longer expresses "this request is 20 ms from its deadline."

`SCHED_FIFO` at priority 20 makes the same pile-up worse: the critical threads do not yield to each other by remaining work, and the spinner on those cores makes little progress. Matching fixed-priority behavior is a fair reading of the FIFO column.

Trial-to-trial spread inside a cell is large, often a factor of two in p99. The RAID1 resync was running for the whole sweep, at a nearly constant 121–138 MB/s, from 8% to 33% complete. p99 does not trend with that percentage (median late-to-early ratio 0.99), and the run order was shuffled, so the rebuild is a shared tax rather than a bias for one policy. The array is idle now. The comparison above does not depend on re-running the sweep to remove it.

## Burst runs and the split of the tail

The later runs use the same capacity and the same pins, after the RAID resync had finished. They are 40000 events, three trials, with ON/OFF bursts at the same mean rate of 90 percent. They are shorter than the load sweep, so the queues do not grow for as long. Read them as a decomposition, not as a replacement for the table above.

Median p99 of end-to-end latency, and of the part spent waiting between stages, in milliseconds. Service time, the calibrated spins, has median p50 of 0.1–0.3 ms in every policy.

| Policy | p99 | queue p99 |
|---|---:|---:|
| scx_simple | 60 | 60 |
| earliest-deadline | 97 | 97 |
| fixed | 160 | 160 |
| slack | 249 | 248 |
| normal | 1043 | 1042 |
| SCHED_FIFO | 5429 | 5428 |

The tail is the wait. Service does not move. Under bursts, earliest-deadline and slack both beat the default scheduler, and earliest-deadline beats slack. `scx_simple` is still ahead. FIFO is still last.

## Quota and bad estimates

Slack at 90 percent, three trials, quota Q from 0 (no reserved background turn) to 16. Background iteration rate stays between about 290 million and 435 million iterations per second. Critical p99 stays between 65 ms and 158 ms, except Q = 8, whose median p99 is 1.4 ms. That point is one cell, not a smooth optimum. The quota is not buying a clean throughput-versus-tail curve on this pipeline. The spinner is already sharing four cores with eight workers, and a 20 ms slice dominates the small change in how often a background task is dispatched.

Scaling the remaining-work estimate by 0.5, 1, and 2, still slack at 90 percent, gives median p99 of 0.5 ms, 90 ms, and 179 ms. Adding an independent uniform ±50 percent error on top of the unscaled estimate gives 91 ms, the same as the unscaled run. Halving the estimate lined up with a much shorter tail in these three trials. That is a real difference in this sample. It is not a precise crossover, and it does not overturn the load sweep, where slack was not the best policy.

## Overhead

On one slack run at 50 percent, with kernel BPF statistics enabled, the callbacks cost roughly:

| Callback | Time per call |
|---|---:|
| select_cpu | 490 ns |
| enqueue | 770 ns |
| dispatch | 410 ns |
| running | 130 ns |
| stopping | 120 ns |

Empty-slot fallbacks were zero. About 5 percent of critical enqueues (1692 of 33591) carried a deadline that was already in the past. The callback cost is small next to a 20 ms slice and next to the queueing in the table above.

The host has SMT. The experiment uses one thread of each of four cores and leaves the sibling free. It does not pin those siblings offline. Frequency boost is left on, and the governor is `performance`. There is no last-level-cache-load-miss counter under that Intel event name. `cache-misses` does count. Wakeup-to-run from `bpftrace` was not collected. The queue-versus-service split above is the decomposition that was measured.

## Credit

`scx_pulse` is derived from `scx_simple` (GPL-2.0; Meta Platforms; Tejun Heo; David Vernet). AI tools were used for design review, debugging, and drafting.
