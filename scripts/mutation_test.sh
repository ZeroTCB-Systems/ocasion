#!/usr/bin/env bash
# mutation_test.sh - automated mutation testing of the host/target differential
# guard (tests/bdd/bdd_qemu). Each mutation below is a single-byte/single-token
# tamper of a QEMU transcript; the guard MUST reject every one of them.
# Closes Phase 5, Task 5.1 subtask "mutation tests" (previously only manual).
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/bin/bdd_qemu"
TRANS="$ROOT/port/microkit/boot-qemu-aarch64-fanout.log"
NEG="$ROOT/port/microkit/boot-qemu-aarch64-norng.log"
CRASH="$ROOT/port/microkit/boot-qemu-aarch64-crash.log"

[ -x "$BIN" ] || { echo "build first: make test"; exit 2; }
[ -f "$TRANS" ] || { echo "missing $TRANS"; exit 2; }

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
PASS=0; FAIL=0
run() { # run <label> <transcript> [extra args...] ; expects non-zero exit
    local label="$1"; shift
    local t="$1"; shift
    ( cd "$ROOT" && "$BIN" "$t" "$@" >/tmp/mut.log 2>&1 )
    if [ $? -ne 0 ]; then echo "   OK   mutation rejected: $label"; PASS=$((PASS+1));
    else echo "   FAIL mutation accepted: $label (see /tmp/mut.log)"; FAIL=$((FAIL+1)); fi
}

echo "== mutation testing of bdd_qemu guard =="

# 1. window allow count tampered (210 -> 211)
cp "$TRANS" "$WORK/t1.log"
sed -i 's/allow=210 rate_denied=34/allow=211 rate_denied=34/' "$WORK/t1.log"
run "window allow 210->211" "$WORK/t1.log" "$NEG" "$CRASH"

# 2. one DENY_RATE flipped to DENY (first occurrence)
cp "$TRANS" "$WORK/t2.log"
python3 - "$WORK/t2.log" <<'PY'
import sys
p=sys.argv[1]; s=open(p).read()
i=s.find("DENY_RATE")
assert i!=-1
s=s[:i]+"DENY    "+s[i+len("DENY_RATE"):]
open(p,"w").write(s)
PY
run "DENY_RATE->DENY (first)" "$WORK/t2.log" "$NEG" "$CRASH"

# 3. window rate_denied tampered (34 -> 33)
cp "$TRANS" "$WORK/t3.log"
sed -i 's/allow=210 rate_denied=34/allow=210 rate_denied=33/' "$WORK/t3.log"
run "window rate_denied 34->33" "$WORK/t3.log" "$NEG" "$CRASH"

# 4. netcopy accounting tampered (drops 0 -> 1) -- only if present
cp "$TRANS" "$WORK/t4.log"
sed -i 's/drops=0 (total/drops=1 (total/' "$WORK/t4.log"
if grep -q "drops=1 (total" "$WORK/t4.log"; then
    run "netcopy drops 0->1" "$WORK/t4.log" "$NEG" "$CRASH"
fi

# 5. crash transcript: delete one FAULT line
if [ -f "$CRASH" ]; then
    cp "$CRASH" "$WORK/c.log"
    python3 - "$WORK/c.log" <<'PY'
import sys
p=sys.argv[1]; lines=open(p).read().splitlines()
out=[l for l in lines if "FAULT child=" not in l]
# remove exactly the first fault line only
removed=False; res=[]
for l in lines:
    if (not removed) and "FAULT child=" in l:
        removed=True; continue
    res.append(l)
open(p,"w").write("\n".join(res)+"\n")
PY
    # build a mutated fanout+crash run: use original fanout, mutated crash
    run "crash: delete one FAULT line" "$TRANS" "$NEG" "$WORK/c.log"
fi

# 6. negative transcript: claim selftest ran (inject a fake line)
cp "$NEG" "$WORK/n.log"
echo "[1ms][vault] oqs selftest: ML-KEM-768 enc/dec PASS" >> "$WORK/n.log"
run "negative: inject oqs selftest line" "$TRANS" "$WORK/n.log" "$CRASH"

echo "== mutation test: $PASS rejected, $FAIL accepted =="
[ "$FAIL" -eq 0 ]