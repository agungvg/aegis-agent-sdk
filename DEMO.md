# Aegis demo (under 3 minutes)

Run from this folder. Local only: decision and audit record, no
payment executed, no wallet touched, nothing on-chain yet. Say that
in the demo.

1. Full flow (60s):

   ```
   python3 aegis.py demo
   ```

   Show seven cases: ALLOW, DENY max_per_tx, DENY allowlist, DENY
   scope, ALLOW, DENY daily limit, DENY expired. Then
   `audit_log_valid: true`, `tampered_entry_detected: true`,
   `audit_head_to_anchor`.

2. Tests (20s): `python3 -m unittest test_aegis` - 22 tests, OK.

3. Browser (60s): open the live demo (or `python3 -m http.server 8000`).
   Click **Run guided demo** first, then show one manual case. Evaluate 500 to alice (ALLOW),
   5000 to alice (DENY), 100 to mallory (DENY). Verify audit log
   (valid), Tamper first entry then verify (invalid).

Close: audit head hash is the Parano1d anchoring point, pending
wallet unlock. Full script for both entries: `../DEMO.md`.
