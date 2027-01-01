#!/usr/bin/env python3
"""Aegis: policy guardrail SDK for agent payments.

Local, stdlib-only core. A policy caps how an AI agent may pay: max per
transaction, daily limit, recipient allowlist, allowed scopes, expiry,
and velocity (max payments inside a rolling window). Every evaluation
returns ALLOW or DENY with explicit reasons and is appended to a
hash-chained audit log, so editing history breaks verification.

Honest scope: Aegis decides and records. It does not execute payments,
hold keys, or touch a wallet. The Parano1d integration point is the
audit-log head hash (see README.md).
"""

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone

GENESIS = "0" * 64
STATE_VERSION = 1
MAX_TEXT = 500
MAX_UNITS = 10 ** 15


def _parse_time(value):
    """Accept an ISO-8601 string (with Z or offset) or a datetime."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value.strip():
        try:
            dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"invalid timestamp {value!r}") from None
    else:
        raise ValueError(f"invalid timestamp {value!r}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _now(now=None):
    return _parse_time(now) if now is not None else datetime.now(timezone.utc)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _require_amount(name, value):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 < value <= MAX_UNITS:
        raise ValueError(f"{name} must be a positive integer (smallest units, max {MAX_UNITS})")
    return value


def _require_text(name, value, max_len=MAX_TEXT):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    value = value.strip()
    if len(value) > max_len:
        raise ValueError(f"{name} exceeds {max_len} characters")
    return value


def _require_list(name, value):
    # A bare string must never be treated as a list of one-char entries:
    # allowlist="alice" would otherwise allow recipients "a", "l", ...
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise ValueError(f"{name} must be a list of strings")
    if len(value) > 1000:
        raise ValueError(f"{name} must contain at most 1000 entries")
    return list(dict.fromkeys(_require_text(f"{name} entry", v) for v in value))


def make_policy(max_per_tx, daily_limit, allowlist, scopes, expires_at,
                velocity_max_count, velocity_window_seconds, policy_id="policy-1"):
    """Build and validate a payment policy. Amounts are integer units."""
    policy = {
        "policy_id": _require_text("policy_id", policy_id),
        "max_per_tx": _require_amount("max_per_tx", max_per_tx),
        "daily_limit": _require_amount("daily_limit", daily_limit),
        "allowlist": _require_list("allowlist", allowlist),
        "scopes": _require_list("scopes", scopes),
        "expires_at": _parse_time(expires_at).isoformat(timespec="seconds"),
        "velocity_max_count": _require_amount("velocity_max_count", velocity_max_count),
        "velocity_window_seconds": _require_amount(
            "velocity_window_seconds", velocity_window_seconds),
    }
    if not policy["allowlist"]:
        raise ValueError("allowlist must not be empty")
    if not policy["scopes"]:
        raise ValueError("scopes must not be empty")
    if policy["daily_limit"] < policy["max_per_tx"]:
        raise ValueError("daily_limit must be >= max_per_tx")
    return policy


def validate_policy(policy):
    """Re-validate a policy dict from any source. Returns a clean copy.

    A hand-built policy with allowlist as a bare string would turn the
    membership test into a substring test ("ali" in "alice"), so every
    evaluation goes through this first.
    """
    if not isinstance(policy, dict):
        raise ValueError("policy must be an object")
    return make_policy(
        policy.get("max_per_tx"), policy.get("daily_limit"),
        policy.get("allowlist"), policy.get("scopes"),
        policy.get("expires_at"), policy.get("velocity_max_count"),
        policy.get("velocity_window_seconds"),
        policy_id=policy.get("policy_id", "policy-1"))


def _allowed_history(audit_log):
    return [e for e in audit_log if e.get("decision") == "ALLOW"]


def evaluate(policy, request, audit_log=(), now=None):
    """Evaluate one payment request. Returns decision + all deny reasons.

    request: {"amount_units", "recipient", "scope", optional "memo"}.
    Daily and velocity limits count earlier ALLOW entries in audit_log.
    Fails closed: a malformed policy, request, or audit history is a DENY,
    never an ALLOW and never an exception leaking to the caller.
    """
    now_dt = _now(now)
    reasons = []
    try:
        policy = validate_policy(policy)
    except ValueError as e:
        return {"decision": "DENY", "reasons": [f"invalid policy: {e}"],
                "policy_id": policy.get("policy_id") if isinstance(policy, dict) else None,
                "amount_units": None, "recipient": None, "scope": None,
                "memo": None,
                "evaluated_at": now_dt.isoformat(timespec="seconds")}
    if not isinstance(request, dict):
        request = {}
        reasons.append("request must be an object")
    amount = request.get("amount_units")
    recipient = request.get("recipient")
    scope = request.get("scope")
    memo = request.get("memo")

    if isinstance(amount, bool) or not isinstance(amount, int) or not 0 < amount <= MAX_UNITS:
        reasons.append("amount_units must be a positive integer")
        amount = None
    if not isinstance(recipient, str) or not recipient.strip() or len(recipient.strip()) > MAX_TEXT:
        reasons.append("recipient must be a non-empty string")
        recipient = None
    else:
        recipient = recipient.strip()
    if not isinstance(scope, str) or not scope.strip() or len(scope.strip()) > MAX_TEXT:
        reasons.append("scope must be a non-empty string")
        scope = None
    else:
        scope = scope.strip()
    if memo is not None and (not isinstance(memo, str) or len(memo) > MAX_TEXT):
        reasons.append(f"memo must be a string of at most {MAX_TEXT} characters")
        memo = None

    if now_dt >= _parse_time(policy["expires_at"]):
        reasons.append(f"policy expired at {policy['expires_at']}")
    if amount is not None and amount > policy["max_per_tx"]:
        reasons.append(
            f"amount {amount} exceeds max_per_tx {policy['max_per_tx']}")
    if recipient is not None and recipient not in policy["allowlist"]:
        reasons.append(f"recipient {recipient!r} not in allowlist")
    if scope is not None and scope not in policy["scopes"]:
        reasons.append(f"scope {scope!r} not allowed; allowed: {policy['scopes']}")

    if amount is not None:
        if not isinstance(audit_log, (list, tuple)):
            reasons.append("audit history is malformed")
            audit_log = ()
        allowed, history_ok = [], True
        for e in audit_log:
            if not isinstance(e, dict):
                history_ok = False
                continue
            if e.get("decision") != "ALLOW":
                continue
            amt = e.get("amount_units")
            if isinstance(amt, bool) or not isinstance(amt, int) or amt <= 0:
                history_ok = False
                continue
            try:
                when = _parse_time(e.get("evaluated_at"))
            except ValueError:
                history_ok = False
                continue
            allowed.append((when, amt))
        if not history_ok:
            # Corrupt history must not reset the budgets: deny.
            reasons.append("audit history contains malformed ALLOW entries")
        day_start = now_dt.replace(hour=0, minute=0, second=0, microsecond=0)
        day_end = day_start + timedelta(days=1)
        # Future-dated entries inside today still count: a skewed or forged
        # clock must not evade the daily cap.
        spent_today = sum(amt for when, amt in allowed if day_start <= when < day_end)
        if spent_today + amount > policy["daily_limit"]:
            reasons.append(
                f"daily limit exceeded: spent {spent_today} + {amount} "
                f"> {policy['daily_limit']}")
        window_start = now_dt - timedelta(seconds=policy["velocity_window_seconds"])
        recent = [1 for when, _ in allowed if when > window_start]
        if len(recent) >= policy["velocity_max_count"]:
            reasons.append(
                f"velocity limit: {len(recent)} payments in last "
                f"{policy['velocity_window_seconds']}s "
                f"(max {policy['velocity_max_count']})")

    return {
        "decision": "DENY" if reasons else "ALLOW",
        "reasons": reasons,
        "policy_id": policy["policy_id"],
        "amount_units": amount,
        "recipient": recipient,
        "scope": scope,
        "memo": memo,
        "evaluated_at": now_dt.isoformat(timespec="seconds"),
    }


def _entry_payload(entry):
    return {k: entry[k] for k in (
        "seq", "policy_id", "decision", "reasons", "amount_units",
        "recipient", "scope", "memo", "evaluated_at", "prev_hash")}


def compute_entry_hash(entry):
    return sha256_hex(canonical(_entry_payload(entry)))


class Guard:
    """Stateful guard: one policy plus its hash-chained audit log."""

    def __init__(self, policy, audit_log=None):
        self.policy = validate_policy(policy)
        self.audit_log = list(audit_log or [])
        ok, problems = verify_audit_log(self.audit_log)
        if not ok:
            raise ValueError("audit log failed verification: " + "; ".join(problems))

    def check(self, request, now=None):
        """Evaluate, append the decision to the audit log, return the entry."""
        result = evaluate(self.policy, request, self.audit_log, now=now)
        entry = dict(result)
        entry["seq"] = len(self.audit_log) + 1
        entry["prev_hash"] = (self.audit_log[-1]["entry_hash"]
                              if self.audit_log else GENESIS)
        entry["entry_hash"] = compute_entry_hash(entry)
        self.audit_log.append(entry)
        return entry

    def verify_log(self):
        return verify_audit_log(self.audit_log)

    def head_hash(self):
        return self.audit_log[-1]["entry_hash"] if self.audit_log else GENESIS

    def to_state(self):
        return {"version": STATE_VERSION, "policy": self.policy,
                "audit_log": self.audit_log}

    @classmethod
    def from_state(cls, state):
        if not isinstance(state, dict):
            raise ValueError("state must be a JSON object")
        if state.get("version", STATE_VERSION) != STATE_VERSION:
            raise ValueError(f"unsupported state version {state.get('version')!r}")
        if not isinstance(state.get("audit_log", []), list):
            raise ValueError("state audit_log must be a list")
        return cls(state.get("policy"), state.get("audit_log", []))

    def save(self, path):
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.to_state(), f, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)

    @classmethod
    def load(cls, path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                state = json.load(f)
        except json.JSONDecodeError as e:
            raise ValueError(f"state file {path} is not valid JSON: {e}") from None
        return cls.from_state(state)


def verify_audit_log(audit_log):
    """Verify every entry hash and prev-hash link. Returns (ok, problems)."""
    problems = []
    if not isinstance(audit_log, (list, tuple)):
        return False, ["audit log must be a list"]
    prev = GENESIS
    for i, entry in enumerate(audit_log):
        if not isinstance(entry, dict):
            problems.append(f"entry #{i + 1}: not an object")
            prev = None
            continue
        seq = i + 1
        if entry.get("seq") != seq:
            problems.append(f"entry #{seq}: seq field is {entry.get('seq')!r}")
        if entry.get("prev_hash") != prev:
            problems.append(f"entry #{seq}: prev_hash does not match previous entry")
        try:
            if compute_entry_hash(entry) != entry.get("entry_hash"):
                problems.append(f"entry #{seq}: hash mismatch (tampered or corrupt)")
        except (KeyError, TypeError):
            problems.append(f"entry #{seq}: missing fields, cannot verify")
        prev = entry.get("entry_hash")
    return (not problems, problems)


def demo_policy():
    return make_policy(
        max_per_tx=1000, daily_limit=2000,
        allowlist=["alice", "vendor-api"], scopes=["api-credits", "bounty-payout"],
        expires_at="2027-01-31T00:00:00+00:00",
        velocity_max_count=3, velocity_window_seconds=3600)


def run_demo():
    guard = Guard(demo_policy())
    base = "2026-12-22T10:00:00+00:00"
    cases = [
        ("in policy", {"amount_units": 500, "recipient": "alice",
                       "scope": "api-credits"}, base),
        ("over max per tx", {"amount_units": 5000, "recipient": "alice",
                             "scope": "api-credits"}, base),
        ("recipient not allowlisted", {"amount_units": 100, "recipient": "mallory",
                                       "scope": "api-credits"}, base),
        ("scope not allowed", {"amount_units": 100, "recipient": "alice",
                               "scope": "gambling"}, base),
        ("second allowed payment", {"amount_units": 900, "recipient": "vendor-api",
                                    "scope": "bounty-payout"}, base),
        ("daily limit", {"amount_units": 1000, "recipient": "alice",
                         "scope": "api-credits"}, base),
        ("expired policy", {"amount_units": 100, "recipient": "alice",
                            "scope": "api-credits"}, "2027-02-01T00:00:00+00:00"),
    ]
    results = [{"case": name, **guard.check(req, now=when)}
               for name, req, when in cases]
    ok, problems = guard.verify_log()
    tampered = json.loads(json.dumps(guard.audit_log))
    tampered[0]["amount_units"] = 1
    tamper_ok, tamper_problems = verify_audit_log(tampered)
    return {
        "policy": guard.policy,
        "results": results,
        "audit_log_valid": ok,
        "audit_log_problems": problems,
        "tampered_entry_detected": not tamper_ok,
        "tamper_problems": tamper_problems,
        "audit_head_to_anchor": guard.head_hash(),
        "note": "Decision and audit record only. No payment executed, no wallet touched.",
    }


def main(argv=None):
    parser = argparse.ArgumentParser(prog="aegis", description=__doc__.splitlines()[0])
    parser.add_argument("--state", default="aegis-state.json",
                        help="JSON state file (default: aegis-state.json)")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("demo", help="run ALLOW/DENY cases and print JSON")
    p = sub.add_parser("init-policy")
    p.add_argument("--max-per-tx", required=True, type=int)
    p.add_argument("--daily-limit", required=True, type=int)
    p.add_argument("--allowlist", required=True, help="comma-separated recipients")
    p.add_argument("--scopes", required=True, help="comma-separated scopes")
    p.add_argument("--expires-at", required=True, help="ISO-8601, e.g. 2027-01-31T00:00:00Z")
    p.add_argument("--velocity-max-count", required=True, type=int)
    p.add_argument("--velocity-window-seconds", required=True, type=int)
    p = sub.add_parser("check", help="evaluate one payment against the saved policy")
    p.add_argument("--amount-units", required=True, type=int)
    p.add_argument("--recipient", required=True)
    p.add_argument("--scope", required=True)
    p.add_argument("--memo")
    sub.add_parser("verify-log", help="verify the audit hash chain")
    sub.add_parser("list", help="print policy and audit log")
    args = parser.parse_args(argv)

    try:
        if args.cmd == "demo":
            print(json.dumps(run_demo(), indent=2))
            return 0
        if args.cmd == "init-policy":
            policy = make_policy(args.max_per_tx, args.daily_limit,
                                 args.allowlist.split(","), args.scopes.split(","),
                                 args.expires_at, args.velocity_max_count,
                                 args.velocity_window_seconds)
            guard = Guard(policy)
            guard.save(args.state)
            print(json.dumps(policy, indent=2))
            return 0
        if not os.path.exists(args.state):
            raise ValueError(f"no state at {args.state}; run init-policy first")
        if args.cmd == "verify-log":
            # Verify raw state so a tampered log reports INVALID (exit 1)
            # instead of failing to load; Guard.load refuses tampered logs.
            try:
                with open(args.state, "r", encoding="utf-8") as f:
                    raw = json.load(f)
            except json.JSONDecodeError as e:
                raise ValueError(f"state file {args.state} is not valid JSON: {e}") from None
            log = raw.get("audit_log") if isinstance(raw, dict) else None
            ok, problems = verify_audit_log(log)
            head = (log[-1].get("entry_hash") if isinstance(log, list) and log
                    and isinstance(log[-1], dict) else GENESIS)
            print(json.dumps({"audit_log_valid": ok, "problems": problems,
                              "entries": len(log) if isinstance(log, list) else 0,
                              "audit_head_to_anchor": head}, indent=2))
            return 0 if ok else 1
        guard = Guard.load(args.state)
        if args.cmd == "check":
            entry = guard.check({"amount_units": args.amount_units,
                                 "recipient": args.recipient,
                                 "scope": args.scope, "memo": args.memo})
            guard.save(args.state)
            print(json.dumps(entry, indent=2))
            return 0 if entry["decision"] == "ALLOW" else 1
        if args.cmd == "list":
            print(json.dumps(guard.to_state(), indent=2, sort_keys=True))
            return 0
    except (ValueError, OSError, KeyError, TypeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
