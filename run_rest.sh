#!/bin/bash
# E2 burst decomposition, E3 quota, E4 estimate error, E5 one overhead trial.
# Uses the E1 measured capacity. Smaller than E1: 40k events, 3 trials.
set -u
ROOT="/root"
RUN="${ROOT}/pulse/run_one.sh"
OUT="${ROOT}/pulse/results"
CAP="9964"
EVENTS="${EVENTS:-40000}"
export CAP_EPS="${CAP}"

run() {
	local dir="$1" tag="$2"
	shift 2
	mkdir -p "${dir}"
	echo "RUN ${tag}"
	if "$@" > "${dir}/${tag}.log" 2>&1; then
		cp -f /tmp/pulse_sched.log "${dir}/${tag}.sched" 2>/dev/null || true
		echo "OK ${tag}" | tee -a "${dir}/status.txt"
	else
		cp -f /tmp/pulse_sched.log "${dir}/${tag}.sched" 2>/dev/null || true
		echo "FAIL ${tag}" | tee -a "${dir}/status.txt"
		if [[ "$(cat /sys/kernel/sched_ext/state 2>/dev/null || true)" == "enabled" ]]; then
			pkill -INT scx_pulse 2>/dev/null || true
			pkill -INT scx_simple 2>/dev/null || true
			sleep 1
		fi
	fi
}

echo "=== E2 burst at 90% ==="
for pol in normal simple fifo fixed edf slack; do
	for t in 1 2 3; do
		BURST=1 NOISE=0 QUOTA=4 SCALE=100 \
			run "${OUT}/e2" "${pol}_burst_t${t}" \
			"${RUN}" "${pol}" "$((30000 + t))" "${EVENTS}" 0.90 \
			"${OUT}/e2/${pol}_burst_t${t}.csv"
	done
done

echo "=== E3 quota, slack, 90% ==="
for q in 0 1 2 4 8 16; do
	for t in 1 2 3; do
		BURST=0 NOISE=0 QUOTA="${q}" SCALE=100 \
			run "${OUT}/e3" "q${q}_t${t}" \
			"${RUN}" slack "$((40000 + q * 10 + t))" "${EVENTS}" 0.90 \
			"${OUT}/e3/q${q}_t${t}.csv"
	done
done

echo "=== E4 scale and noise, slack, 90% ==="
for s in 50 100 200; do
	for t in 1 2 3; do
		BURST=0 NOISE=0 QUOTA=4 SCALE="${s}" \
			run "${OUT}/e4" "scale${s}_t${t}" \
			"${RUN}" slack "$((50000 + s + t))" "${EVENTS}" 0.90 \
			"${OUT}/e4/scale${s}_t${t}.csv"
	done
done
for t in 1 2 3; do
	BURST=0 NOISE=1 QUOTA=4 SCALE=100 \
		run "${OUT}/e4" "noise_t${t}" \
		"${RUN}" slack "$((60000 + t))" "${EVENTS}" 0.90 \
		"${OUT}/e4/noise_t${t}.csv"
done

echo "=== E5 overhead at 50% ==="
sysctl -w kernel.bpf_stats_enabled=1 >/dev/null || true
BURST=0 NOISE=0 QUOTA=4 SCALE=100 \
	run "${OUT}/e5" light \
	"${RUN}" slack 7 "$((EVENTS / 4))" 0.50 \
	"${OUT}/e5/light.csv"
bpftool prog show > "${OUT}/e5/bpftool.txt" 2>&1 || true
sysctl -w kernel.bpf_stats_enabled=0 >/dev/null || true
echo "REST_DONE" | tee -a "${OUT}/e2/status.txt"
