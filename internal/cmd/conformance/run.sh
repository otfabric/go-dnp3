#!/bin/sh
# SPDX-License-Identifier: MIT
#
# Runs the DNP Users Group's DNP3 IED Certification Procedure, as Step
# Function I/O's dnp3c implements it, against the conformance outstation of
# this directory, with dnp3-interop's dnp3c runner image
# (DNP3_INTEROP_DNP3C_IMAGE; make conformance-image builds it). dnp3c's
# reports go to bin/conformance/results/<revision>/L<level>/report.html.
#
#   make conformance                                      3.1r1 at levels 2 and 3, and 2.7
#   internal/cmd/conformance/run.sh 3.1r1:3               one revision and level
#   internal/cmd/conformance/run.sh 3.1r1:2 8.11 8.14.2m  only these procedures or sections
#
# Exits non-zero when a procedure fails or is excluded.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
out="$root/bin/conformance"
image="${DNP3_INTEROP_DNP3C_IMAGE:?set DNP3_INTEROP_DNP3C_IMAGE, or run make conformance}"

runs="${1:-3.1r1:2 3.1r1:3 2.7:2}"
[ $# -gt 0 ] && shift

mkdir -p "$out"
# dnp3c checks event times against its own clock (8.7.2.2 and others), so the
# outstation must read the same clock. On Linux the runner shares the host's
# network and clock, and reaches the outstation on the loopback. Docker
# Desktop runs containers in a VM whose clock is not the host's: there the
# outstation, built for Linux, runs in a container of the runner's image, and
# the runner joins its network.
if [ "$(uname -s)" = Linux ]; then
	(cd "$root" && go build -o "$out/outstation" ./internal/cmd/conformance)
	network="--network=host"
	in_vm=false
else
	arch=$(docker version --format '{{.Server.Arch}}')
	(cd "$root" && CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -o "$out/outstation" ./internal/cmd/conformance)
	in_vm=true
fi
host=127.0.0.1

status=0
for run in $runs; do
	rev=${run%%:*}
	level=${run##*:}
	ini=device-$rev-L$level.ini
	sed -e "s/^outstation.subset.level = .*/outstation.subset.level = $level/" \
		-e "s/^tcp.device.address = .*/tcp.device.address = $host/" \
		"$here/device.ini" > "$out/$ini"
	if [ "$level" -ge 3 ]; then
		# frozen counter events are level 3 objects
		sed '/^supports.frozenCounterChangeEvents = false$/d' "$out/$ini" > "$out/$ini.tmp" && mv "$out/$ini.tmp" "$out/$ini"
	fi
	double_bit=false
	if [ "$rev" = "2.7" ]; then
		# 2.7 has double-bit inputs at level 2 (3.1r1 at level 4)
		double_bit=true
		sed '/^supports.doubleBitInput = false$/d' "$out/$ini" > "$out/$ini.tmp" && mv "$out/$ini.tmp" "$out/$ini"
		cat >> "$out/$ini" <<-EOT
			supports.doubleBitInput = true
			doubleBitInput.eventsClass = 1
			doubleBitInput.defaultEventVariation = 2
			event.buffer.maxDoubleBitInputEvents = 100
		EOT
	fi
	rm -rf "$out/results/$rev/L$level"
	log="outstation-$rev-L$level.log"
	rm -f "$out/$log"
	if $in_vm; then
		dut="dnp3c-outstation-$$"
		docker run -d --rm --name "$dut" --user "$(id -u):$(id -g)" -v "$out:/work" --entrypoint sh "$image" \
			-c "exec /work/outstation -level $level -double-bit=$double_bit > /work/$log 2>&1" > /dev/null
		network="--network=container:$dut"
		stop() { docker rm -f "$dut" > /dev/null 2>&1 || true; }
	else
		"$out/outstation" -level "$level" -double-bit="$double_bit" > "$out/$log" 2>&1 &
		outstation=$!
		stop() { kill $outstation 2>/dev/null || true; wait $outstation 2>/dev/null || true; }
	fi
	# wait until it listens
	i=0
	until grep -q "control on" "$out/$log" 2>/dev/null; do
		i=$((i + 1))
		[ $i -gt 100 ] && { echo "the conformance outstation did not start" >&2; stop; exit 1; }
		sleep 0.1
	done
	echo "== dnp3c $rev, subset level $level"
	docker run --rm "$network" --user "$(id -u):$(id -g)" -v "$out:/work" "$image" \
		"$rev" "$ini" "$host:20099" "$@" > "$out/dnp3c-$rev-L$level.log" 2>&1 || status=1
	stop
	grep -E '^(FAIL|EXCLUDED|WARN) |procedures,' "$out/dnp3c-$rev-L$level.log" || true
done
exit $status
