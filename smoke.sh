#!/bin/bash
# Functional smoke test for scx_pulse. Run as root on the guest.
# This VM is only a check that the scheduler loads, classifies tasks, and
# survives contention. Rates, stale-key counts, and idle-CPU timing are
# printed and are not pass/fail. Latency and cache numbers belong on a
# dedicated machine later.
# Busy phase: 4 stress-ng workers and one critical pulsew pinned to CPUs 2-3.
# Idle phase: one sleeping critical task, so select_cpu can run.
set -u
cd /home/alagu/linux-sx/tools/sched_ext
BIN=./build/bin/scx_pulse
SPID=""
YPID=""
STPID=""
REFRESH=""

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

cleanup() {
	if [[ -n "${REFRESH}" ]]; then
		kill "${REFRESH}" 2>/dev/null || true
	fi
	if [[ -n "${YPID}" ]]; then
		kill "${YPID}" 2>/dev/null || true
	fi
	if [[ -n "${STPID}" ]]; then
		kill "${STPID}" 2>/dev/null || true
	fi
	pkill -x stress-ng 2>/dev/null || true
	pkill -x pulsew 2>/dev/null || true
	if [[ -n "${SPID}" ]]; then
		kill -INT "${SPID}" 2>/dev/null || true
		wait "${SPID}" 2>/dev/null || true
	fi
}
trap cleanup EXIT

stat_field() {
	local file="$1" name="$2" line
	line=$(grep '^crit=' "${file}" | tail -1 || true)
	[[ -n "${line}" ]] || fail "no stats in ${file}"
	printf '%s\n' "${line}" | sed -n "s/.*${name}=\\([0-9][0-9]*\\).*/\\1/p"
}

wait_ready() {
	local file="$1" i
	for i in $(seq 1 50); do
		if grep -q '^pulse ready' "${file}"; then
			return 0
		fi
		sleep 0.1
	done
	fail "scheduler did not become ready"
}

echo "=== busy: slack, quota 4, CPUs 2-3 ==="
rm -f /tmp/pulse.log
"${BIN}" -m slack -q 4 -b 2000 -s 100 > /tmp/pulse.log 2>&1 &
SPID=$!
wait_ready /tmp/pulse.log
echo "ready: $(grep '^pulse ready' /tmp/pulse.log | tail -1)"
cat /sys/kernel/sched_ext/state
cat /sys/kernel/sched_ext/root/ops
[[ "$(cat /sys/kernel/sched_ext/state)" == "enabled" ]] || fail "state not enabled"
[[ "$(cat /sys/kernel/sched_ext/root/ops)" == "pulse" ]] || fail "ops is not pulse"

cp -f /usr/bin/yes /tmp/pulsew
chmod +x /tmp/pulsew
taskset -c 2,3 /tmp/pulsew >/dev/null &
YPID=$!
sleep 0.2
echo "crit ${YPID}" > /tmp/pulse.ctl
sleep 2
slot=$(sed -n 's/^registered crit pid=.* slot=\([0-9][0-9]*\).*/\1/p' /tmp/pulse.log | tail -1)
[[ -n "${slot}" ]] || fail "critical task was not registered"
fb=$(stat_field /tmp/pulse.log fallback)
echo "empty-slot fallback=${fb} slot=${slot}"
[[ "${fb}" -gt 0 ]] || fail "empty critical slot did not count a fallback"

echo "key ${slot} +1500000000 1000000" > /tmp/pulse.ctl
(
	end=$((SECONDS + 68))
	while (( SECONDS < end )); do
		echo "key ${slot} +1500000000 1000000" > /tmp/pulse.ctl
		sleep 0.4
	done
) &
REFRESH=$!

taskset -c 2,3 stress-ng --cpu 4 --timeout 80s >/tmp/stress-ng.out 2>&1 &
STPID=$!
sleep 0.6
registered=0
for p in $(ps -eo pid,comm | awk '/stress-ng/ {print $1}'); do
	echo "bg ${p}" > /tmp/pulse.ctl
	registered=$((registered + 1))
done
echo "registered ${registered} stress-ng pids"
[[ "${registered}" -ge 1 ]] || fail "no stress-ng pids"

sleep 65
kill -0 "${SPID}" || fail "scheduler exited during the busy run"
[[ "$(cat /sys/kernel/sched_ext/state)" == "enabled" ]] || fail "scheduler was unloaded"
[[ "$(cat /sys/kernel/sched_ext/root/ops)" == "pulse" ]] || fail "ops changed"
echo "busy stats: $(grep '^crit=' /tmp/pulse.log | tail -1)"
crit=$(stat_field /tmp/pulse.log crit)
bg=$(stat_field /tmp/pulse.log bg)
kick=$(stat_field /tmp/pulse.log kick)
stale=$(stat_field /tmp/pulse.log stale)
echo "parsed crit=${crit} bg=${bg} kick=${kick} stale=${stale}"
[[ "${crit}" -gt 0 ]] || fail "no critical inserts"
[[ "${bg}" -gt 0 ]] || fail "no background inserts"
if [[ "${kick}" -eq 0 ]]; then
	echo "note: no preemption kick observed; the guest may not have been contended"
fi
if [[ "${stale}" -ne 0 ]]; then
	echo "note: stale=${stale} (deadline refresh lagged; not a failure on this VM)"
fi

kill "${REFRESH}" 2>/dev/null || true
REFRESH=""
kill "${YPID}" 2>/dev/null || true
YPID=""
kill "${STPID}" 2>/dev/null || true
STPID=""
pkill -x stress-ng 2>/dev/null || true
pkill -x pulsew 2>/dev/null || true
kill -INT "${SPID}"
wait "${SPID}" || true
SPID=""
sleep 0.5
[[ "$(cat /sys/kernel/sched_ext/state)" == "disabled" ]] || fail "scheduler did not unload"
echo "unloaded, state=disabled"

echo "=== idle: one sleeping critical task ==="
rm -f /tmp/pulse-idle.log
"${BIN}" -m slack -q 4 -b 2000 -s 100 > /tmp/pulse-idle.log 2>&1 &
SPID=$!
wait_ready /tmp/pulse-idle.log
# Sleep so select_cpu runs on wakeup. A CPU hog never takes that path.
taskset -c 0-5 bash -c 'while true; do sleep 0.02; done' &
YPID=$!
sleep 0.2
echo "crit ${YPID}" > /tmp/pulse.ctl
sleep 0.3
slot=$(sed -n 's/^registered crit pid=.* slot=\([0-9][0-9]*\).*/\1/p' /tmp/pulse-idle.log | tail -1)
[[ -n "${slot}" ]] || fail "idle critical task was not registered"
(
	end=$((SECONDS + 8))
	while (( SECONDS < end )); do
		echo "key ${slot} +1500000000 1000000" > /tmp/pulse.ctl
		sleep 0.4
	done
) &
REFRESH=$!
sleep 6
kill -0 "${SPID}" || fail "scheduler exited during the idle run"
echo "idle stats: $(grep '^crit=' /tmp/pulse-idle.log | tail -1)"
ikick=$(stat_field /tmp/pulse-idle.log kick)
iidle=$(stat_field /tmp/pulse-idle.log idle)
icrit=$(stat_field /tmp/pulse-idle.log crit)
echo "parsed idle crit=${icrit} kick=${ikick} idle=${iidle}"
[[ "${icrit}" -gt 0 ]] || fail "idle run had no critical inserts"
if [[ "${iidle}" -eq 0 ]]; then
	echo "note: no idle direct-dispatch; the guest had no idle CPU for select_cpu"
fi
if [[ "${ikick}" -ne 0 ]]; then
	echo "note: idle run counted ${ikick} preempt kicks; the guest was not idle"
fi

echo "PASS"
