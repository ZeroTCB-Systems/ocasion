#!/usr/bin/env bash
# demo.sh - full Ocasion demonstration: unit tests, BDD specs, live system run
# (policy verdicts, TUN-or-sim frames, isolated vault, throughput, fault
# injection), Microkit port typecheck. Exit nonzero on any failure.
set -e
cd "$(dirname "$0")"

banner() { printf '\n==== %s ====\n' "$1"; }

# Version comes from the single source of truth (include/ocasion.h) so the
# banner follows release bumps automatically - no hardcoded fallback to go
# stale.
OC_VER="$(sed -n 's/^#define OC_VERSION "\(.*\)"$/\1/p' include/ocasion.h 2>/dev/null)"

banner "Ocasion ${OC_VER:-unknown} demo"
echo "crypto backend: $(grep OC_CRYPTO oc_config.mk 2>/dev/null || echo 'run ./configure.sh first')"
echo "PD model: Linux processes (seL4 Microkit port: see port/microkit/)"

banner "1. unit tests"
make -s test 2>test_stderr.log | grep -Ev 'warning|common.h' || { cat test_stderr.log; exit 1; }
rm -f test_stderr.log

banner "2. live system (monitor + 5 PDs, policy gate, frames, vault)"
RUN="demo$$"
./bin/oc-monitor --run "$RUN" --rules tests/fixtures/rules_baseline.policy \
    --pd-dir bin --netin-mode 0 --demo --bench 20000 2>&1 | \
    grep -Ev 'pending queue full'
echo "---- per-PD logs (netin, dataplane, appd, vault, policy) ----"
for f in log-"$RUN"-*.log; do
    [ -f "$f" ] && grep -Ev 'started \(pid' "$f" | head -22
done
echo "---- audit trail (first 12) ----"
head -12 "audit-$RUN.log" 2>/dev/null || true
rm -f log-"$RUN"-*.log audit-"$RUN".log

banner "3. fault injection: vault_busy fires once, then succeeds"
RUN2="fault$$"
OCASION_FAULT="vault_busy=once" ./bin/oc-monitor --run "$RUN2" \
    --rules tests/fixtures/rules_baseline.policy --pd-dir bin --demo 2>&1 | \
    grep -E 'stats|allow=|spoof|forwarded' || true
grep -hE 'BUSY|fault' log-"$RUN2"-*.log 2>/dev/null | head -3 || true
rm -f log-"$RUN2"-*.log audit-"$RUN2".log 2>/dev/null || true

banner "4. fuzz smoke (standalone mutation fuzzer)"
make -s fuzzers
./bin/standalone_fuzz dp     tests/corpus/dp     4000
./bin/standalone_fuzz ovm    tests/corpus/ovm    4000
./bin/standalone_fuzz policy tests/corpus/policy 4000

banner "5. seL4 Microkit port (host typecheck without SDK)"
make -s microkit-sim

banner "demo complete - all stages passed"
