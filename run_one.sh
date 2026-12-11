#!/bin/bash
# One functional trial. Latency numbers printed by the bench are observations
# on whatever machine this is. A dedicated host is required before treating
# them as measurements.
#
#   run_one.sh normal|fifo|simple|fixed|edf|slack [seed] [events] [load] [csv]
#   CAP_EPS, if set, is the measured capacity passed to pulse_bench -C.
set -u
MODE="${1:-normal}"
SEED="${2:-1}"
EVENTS="${3:-3000}"
LOAD="${4:-0.9}"
CSV="${5:-/tmp/pulse_${MODE}.csv}"
if [[ -d /root/linux-sx ]]; then
	ROOT="/root"
else
	ROOT="/home/alagu"
fi
BENCH="${ROOT}/pulse/pulse_bench"
SCHED="${ROOT}/linux-sx/tools/sched_ext/build/bin/scx_pulse"
SIMPLE="${ROOT}/linux-sx/tools/sched_ext/build/bin/scx_simple"
SPID=""
EXTRA=()
if [[ -n "${CAP_EPS:-}" ]]; then
	EXTRA+=(-C "${CAP_EPS}")
fi
if [[ "${BURST:-0}" == "1" ]]; then
	EXTRA+=(-A)
fi
if [[ "${NOISE:-0}" == "1" ]]; then
	EXTRA+=(-N)
fi
QUOTA="${QUOTA:-4}"
SCALE="${SCALE:-100}"
CRIT_US="${CRIT_US:-0}"
GLOBAL="${GLOBAL:-0}"
GFLAG=()
if [[ "${GLOBAL}" == "1" ]]; then
	GFLAG=(-g)
fi

cleanup() {
	if [[ -n "${SPID}" ]]; then
		kill -INT "${SPID}" 2>/dev/null || true
		wait "${SPID}" 2>/dev/null || true
	fi
}
trap cleanup EXIT

if [[ "$(cat /sys/kernel/sched_ext/state 2>/dev/null || true)" == "enabled" ]]; then
	echo "a scheduler is already loaded" >&2
	exit 1
fi

POLICY="normal"
case "${MODE}" in
normal)
	POLICY="normal"
	;;
fifo)
	POLICY="fifo"
	;;
simple)
	POLICY="normal"
	: > /tmp/pulse_sched.log
	"${SIMPLE}" > /tmp/pulse_sched.log 2>&1 &
	SPID=$!
	ready=0
	for _ in $(seq 1 50); do
		if [[ "$(cat /sys/kernel/sched_ext/root/ops 2>/dev/null || true)" == "simple" ]]; then
			ready=1
			break
		fi
		sleep 0.1
	done
	if [[ "${ready}" -ne 1 ]]; then
		echo "scx_simple did not load" >&2
		cat /tmp/pulse_sched.log >&2
		exit 1
	fi
	echo "scheduler: simple"
	;;
fixed|edf|slack)
	POLICY="pulse"
	if ! mountpoint -q /sys/fs/bpf 2>/dev/null; then
		mkdir -p /sys/fs/bpf
		mount -t bpf bpf /sys/fs/bpf
	fi
	: > /tmp/pulse_sched.log
	"${SCHED}" -m "${MODE}" -q "${QUOTA}" -b 2000 -c "${CRIT_US}" -s "${SCALE}" "${GFLAG[@]}" > /tmp/pulse_sched.log 2>&1 &
	SPID=$!
	ready=0
	for _ in $(seq 1 50); do
		if grep -q '^pulse ready' /tmp/pulse_sched.log && [[ -e /sys/fs/bpf/pulse_keys ]]; then
			ready=1
			break
		fi
		sleep 0.1
	done
	if [[ "${ready}" -ne 1 ]]; then
		echo "scheduler did not pin its maps" >&2
		cat /tmp/pulse_sched.log >&2
		exit 1
	fi
	echo "scheduler: $(grep '^pulse ready' /tmp/pulse_sched.log | tail -1)"
	;;
*)
	echo "unknown mode ${MODE}" >&2
	exit 1
	;;
esac

"${BENCH}" -p "${POLICY}" -s "${SEED}" -n "${EVENTS}" -l "${LOAD}" -o "${CSV}" "${EXTRA[@]}"
rc=$?
if [[ -n "${SPID}" ]]; then
	sleep 1
	echo "scheduler_tail: $(grep '^crit=' /tmp/pulse_sched.log | tail -1)"
fi
exit "${rc}"
