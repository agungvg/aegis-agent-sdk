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


def _parse_time(value):
    """Accept an ISO-8601 string (with Z or offset) or a datetime."""
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str) and value.strip():
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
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
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer (smallest units)")
    return value


def _require_text(name, value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def make_policy(max_per_tx, daily_limit, allowlist, scopes, expires_at,
                velocity_max_count, velocity_window_seconds, policy_id="policy-1"):
    """Build and validate a payment policy. Amounts are integer units."""
    policy = {
        "policy_id": _require_text("policy_id", policy_id),
        "max_per_tx": _require_amount("max_per_tx", max_per_tx),
        "daily_limit": _require_amount("daily_limit", daily_limit),
        "allowlist": [_require_text("allowlist entry", r) for r in allowlist],
        "scopes": [_require_text("scope entry", s) for s in scopes],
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


def _allowed_history(audit_log):
    return [e for e in audit_log if e.get("decision") == "ALLOW"]


def evaluate(policy, request, audit_log=(), now=None):
    """Evaluate one payment request. Returns decision + all deny reasons.

    request: {"amount_units", "recipient", "scope", optional "memo"}.
    Daily and velocity limits count earlier ALLOW entries in audit_log.
    """
    now_dt = _now(now)
    amount = request.get("amount_units")
    recipient = request.get("recipient")
    scope = request.get("scope")
    reasons = []

    if isinstance(amount, bool) or not isinstance(amount, int) or amount <= 0:
        reasons.append("amount_units must be a positive integer")
        amount = None
    if not isinstance(recipient, str) or not recipient.strip():
        reasons.append("recipient must be a non-empty string")
        recipient = None
    if not isinstance(scope, str) or not scope.strip():
        reasons.append("scope must be a non-empty string")
        scope = None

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
        allowed = _allowed_history(audit_log)
        day_start = now_dt.replace(hour=0, minute=0, second=0, microsecond=0)
        spent_today = sum(
            e["amount_units"] for e in allowed
            if day_start <= _parse_time(e["evaluated_at"]) <= now_dt)
        if spent_today + amount > policy["daily_limit"]:
            reasons.append(
                f"daily limit exceeded: spent {spent_today} + {amount} "
                f"> {policy['daily_limit']}")
        window_start = now_dt - timedelta(seconds=policy["velocity_window_seconds"])
        recent = [e for e in allowed
                  if window_start < _parse_time(e["evaluated_at"]) <= now_dt]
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
        "memo": request.get("memo"),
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
        self.policy = policy
        self.audit_log = list(audit_log or [])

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
        return cls(state["policy"], state.get("audit_log", []))

    def save(self, path):
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.to_state(), f, indent=2, sort_keys=True)
            f.write("\n")
        os.replace(tmp, path)

    @classmethod
    def load(cls, path):
        with open(path, "r", encoding="utf-8") as f:
            return cls.from_state(json.load(f))


def verify_audit_log(audit_log):
    """Verify every entry hash and prev-hash link. Returns (ok, problems)."""
    problems = []
    prev = GENESIS
    for i, entry in enumerate(audit_log):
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
        guard = Guard.load(args.state)
        if args.cmd == "check":
            entry = guard.check({"amount_units": args.amount_units,
                                 "recipient": args.recipient,
                                 "scope": args.scope, "memo": args.memo})
            guard.save(args.state)
            print(json.dumps(entry, indent=2))
            return 0 if entry["decision"] == "ALLOW" else 1
        if args.cmd == "verify-log":
            ok, problems = guard.verify_log()
            print(json.dumps({"audit_log_valid": ok, "problems": problems,
                              "entries": len(guard.audit_log),
                              "audit_head_to_anchor": guard.head_hash()}, indent=2))
            return 0 if ok else 1
        if args.cmd == "list":
            print(json.dumps(guard.to_state(), indent=2, sort_keys=True))
            return 0
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
