# Five-minute demo

Record in Zoom from the Mac, SSH session on `root@pulse`. Cloud recording, anyone with the link, no passcode. Test the link signed out.

1. **0:00–0:45.** One slide: slack key `d - C_rem`, critical queue and background queue, quota, preemption. Say the three modes change only the key.
2. **0:45–1:30.** Pipeline: decode, signal, risk, order, two workers each, background spinner on the same four cores. Two event types share a deadline class and differ in remaining work, so earliest-deadline and slack order them differently.
3. **1:30–4:15.** Live, on the server:

```bash
uname -r
CAP_EPS=9964 /root/pulse/run_one.sh normal 1 20000 0.90 /tmp/demo_normal.csv
/root/linux-sx/tools/sched_ext/build/bin/scx_pulse -m slack -q 4
# other terminal, after "pulse ready":
cat /sys/kernel/sched_ext/state
cat /sys/kernel/sched_ext/root/ops
CAP_EPS=9964 /root/pulse/run_one.sh slack 1 20000 0.90 /tmp/demo_slack.csv
# Ctrl-C the scheduler
cat /sys/kernel/sched_ext/state
```

Show p99 and the drop count from both runs, and the scheduler line `crit= bg= kick=`.

4. **4:15–5:00.** Show `results/e1_p999_vs_load.png`. Say what the sweep actually found, including if `scx_simple` is ahead.
