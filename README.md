# Aegis

<p align="center"><img src="assets/logo.svg" alt="Aegis logo" width="128"></p>

![Aegis cover](assets/cover.svg)

Policy guardrail SDK for agent payments.

Live demo: https://agungvg.github.io/aegis-agent-sdk/

An AI agent that can pay needs hard limits it cannot talk its way past.
Aegis is a local policy check that runs before any payment: max amount
per transaction, daily limit, recipient allowlist, allowed scopes,
policy expiry, and velocity (max payments inside a rolling window).
Every evaluation returns ALLOW or DENY with explicit reasons and is
appended to a hash-chained audit log, so editing decision history
breaks verification.

Python 3 standard library only. No dependencies, no network, no wallet.
Aegis decides and records; it does not execute payments or hold keys.

## Run

Demo, seven cases (ALLOW in policy, DENY over max, DENY recipient,
DENY scope, second ALLOW, DENY daily limit, DENY expired policy), then
audit-log verification and tamper detection:

```
python3 aegis.py demo
```

Stateful CLI, policy and audit log kept in a JSON file:

```
python3 aegis.py --state aegis-state.json init-policy --max-per-tx 1000 --daily-limit 2000 --allowlist "alice,vendor-api" --scopes "api-credits,bounty-payout" --expires-at 2027-01-31T00:00:00Z --velocity-max-count 3 --velocity-window-seconds 3600
python3 aegis.py --state aegis-state.json check --amount-units 500 --recipient alice --scope api-credits
python3 aegis.py --state aegis-state.json check --amount-units 5000 --recipient alice --scope api-credits
python3 aegis.py --state aegis-state.json check --amount-units 100 --recipient mallory --scope api-credits
python3 aegis.py --state aegis-state.json verify-log
python3 aegis.py --state aegis-state.json list
```

`check` exit code is 0 on ALLOW and 1 on DENY, so a calling agent or
script can gate on it directly. Invalid input exits 2.

Browser demo (self-contained `index.html`, no CDN, mobile-first):
guided 7-case demo, policy and scenario presets, amount slider, daily/velocity budget meters, audit timeline, tamper + restore, and state export/import. Upgraded 1 January 2027.


```
python3 -m http.server 8000
# open http://localhost:8000/index.html
```

Tests:

```
python3 -m unittest -v test_aegis
```

Brand assets: `assets/logo.svg`, `assets/cover.svg`, plus PNG exports (logo 512x512, cover 1600x900) stored as `assets/logo.png.b64` / `assets/cover.png.b64` (base64; decode with `base64 -d`).

## Architecture

One module, `aegis.py`, plus `index.html` (same policy logic in
JavaScript, WebCrypto SHA-256) and `test_aegis.py`.

- `make_policy(max_per_tx, daily_limit, allowlist, scopes, expires_at,
  velocity_max_count, velocity_window_seconds)` - builds and validates
  a policy. Amounts are positive integers in smallest units;
  `daily_limit` must be at least `max_per_tx`; allowlist and scopes
  must be non-empty.
- `evaluate(policy, request, audit_log, now)` - pure check. Returns
  `{decision, reasons, ...}` with every applicable deny reason, not
  just the first. Daily and velocity limits count only earlier ALLOW
  entries, so denied attempts never consume budget. Daily limit uses
  the UTC calendar day; velocity uses a rolling window ending now.
- `Guard` - stateful wrapper holding one policy and its audit log.
  `guard.check(request)` evaluates and appends an entry `{seq,
  policy_id, decision, reasons, amount_units, recipient, scope, memo,
  evaluated_at, prev_hash, entry_hash}`, where `entry_hash` is SHA-256
  over the canonical JSON (sorted keys, no whitespace) of every other
  field, including `prev_hash`. The first entry chains from a genesis
  hash of 64 zeros.
- `verify_audit_log(log)` / `guard.verify_log()` - recompute every
  entry hash and prev-hash link. Changing an amount, flipping a DENY
  to ALLOW, or deleting an entry all fail verification.
- `guard.head_hash()` - the latest entry hash, the single value to
  anchor externally. State saves/loads as one JSON file
  (`policy` + `audit_log`).

Timestamps are injectable (`now=`) so tests and demos are
deterministic. Recipient and scope matching is exact string match;
normalizing addresses or scope names is the caller's job and is not
claimed here.

## Security and working guarantee

Audited and hardened 1 January 2027 (30 unit tests, all passing;
browser demo tested headless: guided 7-case flow, tamper/restore,
export/import round-trip, XSS payloads in recipient and imported
JSON, mobile 390px no horizontal scroll):

- Fails closed. A malformed policy, request, or audit history is a
  DENY with reasons, never an ALLOW and never a crash. A policy whose
  allowlist is a bare string (`"alice"`) is rejected, so membership
  can never degrade into a substring test (`"ali"` in `"alice"`).
- Corrupt or future-dated ALLOW history cannot reset the budgets:
  malformed history denies, and future-dated entries inside today
  still count toward the daily cap.
- `Guard` re-validates the policy and verifies the audit-log chain
  on load; a tampered log is refused instead of being appended to.
  `verify_audit_log` never crashes on malformed input.
- Import is strictly validated (shape, decision values, hash format,
  size caps) before anything is replaced; a bad import keeps the
  current log. Amounts are positive integers with an upper bound;
  state saves are atomic with fsync.
- The web demo runs under a Content-Security-Policy with no network
  access (`connect-src 'none'`), escapes every rendered value, and
  keeps state in the page session only — export JSON to persist it.

What is still not claimed: payment execution, key custody, and
on-chain anchoring (see below).

## Parano1d integration point

Honest status: nothing is on-chain yet. No wallet has been touched, no
payment has been executed, and no Parano1d transaction exists for
Aegis.

The integration point is `head_hash`: anchor that one hash on Parano1d
(for example in a transaction note or memo field, exact mechanism to
confirm against Parano1d docs once wallet access is unlocked).
Anchoring the head commits to the full decision history before it,
because each entry hash covers the previous one. A verifier then needs
only the state file plus the anchored head to detect any later edit.
Until that step is done and a transaction reference exists, the Aegis
audit log is a local record only and must not be described as anchored
or on-chain. The payment executor that would act on an ALLOW (and
refuse on DENY) is also not built yet; Aegis is the decision layer.

## Disclosure

Work before 1 January 2027: the initial stub and this local build
(core logic, CLI, browser demo, tests) were created on 22 December
2026, before 1 January. This is disclosed here so organizers can judge
eligibility under their rules. No Parano1d wallet, funding, or form
submission was touched during this build.

The premium interactive web demo upgrade was built on 1 January 2027,
during the build period. It changes presentation and demo UX only;
the core logic and honest not-on-chain status are unchanged.
