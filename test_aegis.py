import copy
import json
import os
import tempfile
import unittest

import aegis

NOW = "2026-12-22T10:00:00+00:00"


def make_guard(**overrides):
    kwargs = dict(max_per_tx=1000, daily_limit=2500,
                  allowlist=["alice", "vendor-api"],
                  scopes=["api-credits", "bounty-payout"],
                  expires_at="2027-01-31T00:00:00+00:00",
                  velocity_max_count=3, velocity_window_seconds=3600)
    kwargs.update(overrides)
    return aegis.Guard(aegis.make_policy(**kwargs))


def req(amount=500, recipient="alice", scope="api-credits"):
    return {"amount_units": amount, "recipient": recipient, "scope": scope}


class TestPolicyValidation(unittest.TestCase):
    def test_valid_policy(self):
        policy = make_guard().policy
        self.assertEqual(policy["max_per_tx"], 1000)
        self.assertEqual(policy["allowlist"], ["alice", "vendor-api"])

    def test_daily_limit_below_max_per_tx_rejected(self):
        with self.assertRaises(ValueError):
            make_guard(daily_limit=500)

    def test_empty_allowlist_and_scopes_rejected(self):
        with self.assertRaises(ValueError):
            make_guard(allowlist=[])
        with self.assertRaises(ValueError):
            make_guard(scopes=[])

    def test_bad_amounts_rejected(self):
        for bad in (0, -5, 1.5, True):
            with self.assertRaises(ValueError):
                make_guard(max_per_tx=bad)


class TestEvaluate(unittest.TestCase):
    def setUp(self):
        self.guard = make_guard()

    def test_allow_in_policy(self):
        entry = self.guard.check(req(), now=NOW)
        self.assertEqual(entry["decision"], "ALLOW")
        self.assertEqual(entry["reasons"], [])

    def test_deny_over_max_per_tx(self):
        entry = self.guard.check(req(amount=5000), now=NOW)
        self.assertEqual(entry["decision"], "DENY")
        self.assertTrue(any("max_per_tx" in r for r in entry["reasons"]))

    def test_deny_recipient_not_allowlisted(self):
        entry = self.guard.check(req(recipient="mallory"), now=NOW)
        self.assertEqual(entry["decision"], "DENY")
        self.assertTrue(any("allowlist" in r for r in entry["reasons"]))

    def test_deny_scope_not_allowed(self):
        entry = self.guard.check(req(scope="gambling"), now=NOW)
        self.assertEqual(entry["decision"], "DENY")
        self.assertTrue(any("scope" in r for r in entry["reasons"]))

    def test_deny_expired_policy(self):
        entry = self.guard.check(req(), now="2027-02-01T00:00:00+00:00")
        self.assertEqual(entry["decision"], "DENY")
        self.assertTrue(any("expired" in r for r in entry["reasons"]))

    def test_deny_bad_amount(self):
        for bad in (0, -1, "500", None):
            entry = self.guard.check(req(amount=bad), now=NOW)
            self.assertEqual(entry["decision"], "DENY", bad)

    def test_multiple_reasons_reported_together(self):
        entry = self.guard.check(req(amount=5000, recipient="mallory",
                                     scope="gambling"), now=NOW)
        self.assertEqual(entry["decision"], "DENY")
        self.assertGreaterEqual(len(entry["reasons"]), 3)

    def test_daily_limit_counts_only_allowed(self):
        self.assertEqual(self.guard.check(req(amount=1000), now=NOW)["decision"],
                         "ALLOW")
        # A denied attempt must not consume the daily budget.
        self.assertEqual(self.guard.check(req(amount=5000), now=NOW)["decision"],
                         "DENY")
        self.assertEqual(self.guard.check(
            req(amount=1000, recipient="vendor-api"), now=NOW)["decision"], "ALLOW")
        entry = self.guard.check(req(amount=600), now=NOW)
        self.assertEqual(entry["decision"], "DENY")
        self.assertTrue(any("daily limit" in r for r in entry["reasons"]))

    def test_daily_limit_resets_next_day(self):
        self.guard.check(req(amount=1000), now=NOW)
        self.guard.check(req(amount=1000), now=NOW)
        entry = self.guard.check(req(amount=1000), now="2026-12-23T10:00:00+00:00")
        self.assertEqual(entry["decision"], "ALLOW")

    def test_velocity_limit_and_window_expiry(self):
        guard = make_guard(velocity_max_count=2, daily_limit=100000,
                           max_per_tx=1000)
        self.assertEqual(guard.check(req(amount=100), now=NOW)["decision"], "ALLOW")
        self.assertEqual(guard.check(req(amount=100), now=NOW)["decision"], "ALLOW")
        entry = guard.check(req(amount=100), now=NOW)
        self.assertEqual(entry["decision"], "DENY")
        self.assertTrue(any("velocity" in r for r in entry["reasons"]))
        later = guard.check(req(amount=100), now="2026-12-22T11:00:01+00:00")
        self.assertEqual(later["decision"], "ALLOW")


class TestAuditLog(unittest.TestCase):
    def setUp(self):
        self.guard = make_guard()
        self.guard.check(req(), now=NOW)
        self.guard.check(req(amount=5000), now=NOW)

    def test_chain_links_and_verifies(self):
        log = self.guard.audit_log
        self.assertEqual(log[0]["prev_hash"], aegis.GENESIS)
        self.assertEqual(log[1]["prev_hash"], log[0]["entry_hash"])
        ok, problems = self.guard.verify_log()
        self.assertTrue(ok, problems)
        self.assertEqual(self.guard.head_hash(), log[-1]["entry_hash"])

    def test_tampered_entry_detected(self):
        tampered = copy.deepcopy(self.guard.audit_log)
        tampered[0]["amount_units"] = 1
        ok, problems = aegis.verify_audit_log(tampered)
        self.assertFalse(ok)
        self.assertTrue(any("hash mismatch" in p for p in problems))

    def test_tampered_decision_detected(self):
        tampered = copy.deepcopy(self.guard.audit_log)
        tampered[1]["decision"] = "ALLOW"
        tampered[1]["reasons"] = []
        ok, _ = aegis.verify_audit_log(tampered)
        self.assertFalse(ok)

    def test_deleted_entry_detected(self):
        tampered = copy.deepcopy(self.guard.audit_log)
        del tampered[0]
        ok, _ = aegis.verify_audit_log(tampered)
        self.assertFalse(ok)

    def test_empty_log_verifies(self):
        ok, problems = aegis.verify_audit_log([])
        self.assertTrue(ok)
        self.assertEqual(problems, [])


class TestStateAndCli(unittest.TestCase):
    def test_state_json_roundtrip(self):
        guard = make_guard()
        guard.check(req(), now=NOW)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            guard.save(path)
            loaded = aegis.Guard.load(path)
        self.assertEqual(loaded.policy, guard.policy)
        self.assertEqual(loaded.audit_log, guard.audit_log)
        ok, _ = loaded.verify_log()
        self.assertTrue(ok)

    def test_cli_demo_and_flow(self):
        self.assertEqual(aegis.main(["demo"]), 0)
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "state.json")
            base = ["--state", path]
            self.assertEqual(aegis.main(base + [
                "init-policy", "--max-per-tx", "1000", "--daily-limit", "2500",
                "--allowlist", "alice,vendor-api",
                "--scopes", "api-credits,bounty-payout",
                "--expires-at", "2027-01-31T00:00:00Z",
                "--velocity-max-count", "3",
                "--velocity-window-seconds", "3600"]), 0)
            self.assertEqual(aegis.main(base + [
                "check", "--amount-units", "500", "--recipient", "alice",
                "--scope", "api-credits"]), 0)
            self.assertEqual(aegis.main(base + [
                "check", "--amount-units", "5000", "--recipient", "alice",
                "--scope", "api-credits"]), 1)
            self.assertEqual(aegis.main(base + ["verify-log"]), 0)
            # Tamper with the saved state: verify-log must fail.
            with open(path, encoding="utf-8") as f:
                state = json.load(f)
            state["audit_log"][0]["amount_units"] = 1
            with open(path, "w", encoding="utf-8") as f:
                json.dump(state, f)
            self.assertEqual(aegis.main(base + ["verify-log"]), 1)

    def test_demo_result(self):
        result = aegis.run_demo()
        decisions = [r["decision"] for r in result["results"]]
        self.assertEqual(decisions,
                         ["ALLOW", "DENY", "DENY", "DENY", "ALLOW", "DENY", "DENY"])
        self.assertTrue(result["audit_log_valid"])
        self.assertTrue(result["tampered_entry_detected"])
        self.assertEqual(len(result["audit_head_to_anchor"]), 64)


class TestSecurityRegressions(unittest.TestCase):
    """Audit 2027-01-01: substring allowlist, fail-closed, tampered load."""

    def test_string_allowlist_rejected_not_split_into_chars(self):
        with self.assertRaises(ValueError):
            aegis.make_policy(1000, 2000, "alice", ["api-credits"],
                              "2027-01-31T00:00:00+00:00", 3, 3600)

    def test_handbuilt_string_allowlist_cannot_substring_bypass(self):
        policy = dict(make_guard().policy, allowlist="alice")
        result = aegis.evaluate(
            policy, {"amount_units": 10, "recipient": "ali", "scope": "api-credits"},
            now=NOW)
        self.assertEqual(result["decision"], "DENY")

    def test_malformed_policy_and_request_fail_closed(self):
        for policy, request in ((None, {}), ({}, None), (make_guard().policy, "x"),
                                (make_guard().policy, {"amount_units": 10 ** 16,
                                                 "recipient": "alice",
                                                 "scope": "api-credits"})):
            result = aegis.evaluate(policy, request, now=NOW)
            self.assertEqual(result["decision"], "DENY")

    def test_recipient_and_scope_whitespace_normalized(self):
        result = aegis.evaluate(
            make_guard().policy, {"amount_units": 10, "recipient": " alice ",
                            "scope": " api-credits "}, now=NOW)
        self.assertEqual(result["decision"], "ALLOW")
        self.assertEqual(result["recipient"], "alice")

    def test_malformed_history_denies_instead_of_resetting_budget(self):
        history = [{"decision": "ALLOW", "amount_units": "lots",
                    "evaluated_at": NOW}]
        result = aegis.evaluate(
            make_guard().policy, {"amount_units": 10, "recipient": "alice",
                            "scope": "api-credits"}, history, now=NOW)
        self.assertEqual(result["decision"], "DENY")

    def test_future_dated_allow_still_counts_toward_daily(self):
        guard = make_guard(daily_limit=2000)
        guard.check({"amount_units": 1000, "recipient": "alice",
                     "scope": "api-credits"}, now="2026-12-22T23:00:00+00:00")
        guard.check({"amount_units": 1000, "recipient": "alice",
                     "scope": "api-credits"}, now="2026-12-22T23:30:00+00:00")
        result = aegis.evaluate(
            guard.policy, {"amount_units": 10, "recipient": "alice",
                            "scope": "api-credits"}, guard.audit_log, now=NOW)
        self.assertEqual(result["decision"], "DENY")

    def test_guard_refuses_tampered_log_on_load(self):
        guard = aegis.Guard(make_guard().policy)
        guard.check({"amount_units": 500, "recipient": "alice",
                     "scope": "api-credits"}, now=NOW)
        state = guard.to_state()
        state["audit_log"][0]["amount_units"] = 1
        with self.assertRaises(ValueError):
            aegis.Guard.from_state(state)

    def test_verify_log_never_crashes_on_malformed(self):
        for bad in (None, "x", ["x"], [{}], [{"seq": "<script>"}]):
            ok, problems = aegis.verify_audit_log(bad)
            self.assertFalse(ok)
            self.assertTrue(problems)


if __name__ == "__main__":
    unittest.main()
