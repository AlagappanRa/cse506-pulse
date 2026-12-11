#!/bin/bash
# E1 load sweep. Loads are fractions of the measured capacity in
# /root/pulse/capacity_eps.txt. Order is shuffled. One metadata file per run.
set -u
ROOT="/root"
BENCH="${ROOT}/pulse/pulse_bench"
RUN="${ROOT}/pulse/run_one.sh"
OUT="${ROOT}/pulse/results/e1"
CAPFILE="${ROOT}/pulse/capacity_eps.txt"
EVENTS="${EVENTS:-200000}"
TRIALS="${TRIALS:-5}"
mkdir -p "${OUT}"

if [[ ! -s "${CAPFILE}" ]]; then
	echo "missing ${CAPFILE}; measure capacity first" >&2
	exit 1
fi
CAP="$(cat "${CAPFILE}")"

{
	echo "date=$(date -Is)"
	echo "uname=$(uname -r)"
	echo "capacity_eps=${CAP}"
	echo "events=${EVENTS}"
	echo "trials=${TRIALS}"
	echo "tools=$(git -C ${ROOT}/linux-sx describe --tags --always)"
	lscpu | sed -n '1,15p'
	echo "--- mdstat ---"
	cat /proc/mdstat
	echo "governor=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo unknown)"
} > "${OUT}/setup.txt"

loads=(0.50 0.75 0.90 1.10)
policies=(normal simple fifo fixed edf slack)
jobs=()
for pol in "${policies[@]}"; do
	for load in "${loads[@]}"; do
		for trial in $(seq 1 "${TRIALS}"); do
			jobs+=("${pol} ${load} ${trial}")
		done
	done
done
printf '%s\n' "${jobs[@]}" | shuf > "${OUT}/order.txt"
total=$(wc -l < "${OUT}/order.txt")
n=0
while read -r pol load trial; do
	n=$((n + 1))
	case "${load}" in
	0.50) load_id=50 ;;
	0.75) load_id=75 ;;
	0.90) load_id=90 ;;
	1.10) load_id=110 ;;
	*) echo "bad load ${load}" >&2; exit 1 ;;
	esac
	seed=$((10000 + trial * 100 + load_id))
	tag="${pol}_l${load}_t${trial}"
	csv="${OUT}/${tag}.csv"
	echo "RUN ${n}/${total} ${tag} seed=${seed}"
	{
		echo "date=$(date -Is)"
		echo "policy=${pol} load=${load} trial=${trial} seed=${seed}"
		echo "capacity_eps=${CAP} events=${EVENTS}"
		grep -A2 '^md2' /proc/mdstat || true
	} > "${OUT}/${tag}.meta"
	if CAP_EPS="${CAP}" "${RUN}" "${pol}" "${seed}" "${EVENTS}" "${load}" "${csv}" \
		> "${OUT}/${tag}.log" 2>&1; then
		echo "OK ${tag}" | tee -a "${OUT}/status.txt"
	else
		echo "FAIL ${tag}" | tee -a "${OUT}/status.txt"
		if [[ "$(cat /sys/kernel/sched_ext/state 2>/dev/null || true)" == "enabled" ]]; then
			pkill -INT scx_pulse || true
			pkill -INT scx_simple || true
			sleep 1
		fi
	fi
done < "${OUT}/order.txt"
echo "SWEEP_DONE" | tee -a "${OUT}/status.txt"
