# Ocasion policy rule language v2

Deny-by-default. Rules compile to loop-free OVM bytecode; the monitor (TCB)
runs them on every cross-PD message. First matching rule wins; no match means
DENY_NOPOLICY. A ruleset that fails to compile refuses to boot (fail-closed).

## Grammar

```
verdict src <pd|*> dst <pd|*> op <op[,op2...] | *>
        [len <=N | >=N | N..M]
        [srcport P] [dstport P]
        [f0|f1|f2|f3 ==V | in A,B,C]
        [rate N/s]
        [note "..."]
```

- verdict: `allow` | `deny` | `audit` (= allow + audit flag)
- pd names: monitor, policy, vault, netin, dataplane, appd, `*`
- op names: PING POLICY_QUERY AUDIT DONE PK_GET KEM_ENCAP KEM_DECAPS SEAL
  OPEN SIGN VERIFY FRAME_IN FRAME_OUT UDP_DELIVER UDP_SEND ECHO_REQ ECHO_RSP
  STATS SHUTDOWN (max 8 per list, no spaces inside the list)
- clauses (any order after op): len, srcport, dstport, f0..f3, rate, note
- `note` takes the rest of the line, optionally quoted
- rate: fixed 1-second window; exceeding N in one window yields DENY_RATE

## Field conventions

| op | f0 | f1 | f2 | f3 |
|---|---|---|---|---|
| UDP_DELIVER | srcport | dstport | ip_src | ip_dst |
| UDP_SEND | sport (reply) | dport (peer) | ip_src (reply) | ip_dst (peer) |
| others | op-specific | | | |

`srcport P` / `dstport P` are sugar for `f0 == P` / `f1 == P`.

## Baseline (tests/fixtures/rules_baseline.policy)

```
allow src appd      dst monitor   op PING
audit src *         dst *         op PING   note "PINGs from other PDs are audited"
allow src appd      dst policy    op POLICY_QUERY
allow src policy    dst appd      op POLICY_QUERY
allow src appd      dst vault     op PK_GET,KEM_ENCAP,KEM_DECAPS,SEAL,OPEN,SIGN,VERIFY
allow src vault     dst appd      op PK_GET,KEM_ENCAP,KEM_DECAPS,SEAL,OPEN,SIGN,VERIFY
deny  src *         dst vault     op *      note "vault exposes nothing else; keys never exported"
allow src netin     dst dataplane op FRAME_IN        len 14..1514 rate 200/s
allow src dataplane dst netin     op FRAME_OUT       len 14..1514 rate 200/s
allow src dataplane dst appd      op UDP_DELIVER     dstport 7777 len <=1400
allow src appd      dst dataplane op UDP_SEND        srcport 7777 len <=1400 rate 100/s
deny  src appd      dst netin     op *      note "apps cannot inject raw frames"
deny  src netin     dst appd      op *      note "netin reaches apps only via dataplane"
allow src appd      dst appd      op ECHO_REQ,ECHO_RSP
```

Properties demonstrated by the baseline:

1. apps cannot reach netin (no frame injection from user code),
2. the vault accepts exactly seven ops and exports nothing else,
3. frames are bounded (14..1514) and floods are rate-limited,
4. UDP delivery is port-filtered at the dataplane layer,
5. every verdict can be audited.

## Security properties of the compiled form

- each rule = at most 256 instructions, 8 bytes each (2KB worst case/rule)
- no backward jumps => termination guaranteed regardless of message content
- stack depth bounded at 16, step budget 1024 (VM faults fail closed)
- the whole ruleset is re-validated (oc_policy_validate) before each use

## Audit format (audit-<run>.log)

```
<ts_ms> <src> -> <dst> <op> len=<n> verdict=<name> rule=<id> seq=<n>
```

Written by the policy PD from monitor-emitted AUDIT records for every deny,
rate-limit and rule flagged with `audit`.
