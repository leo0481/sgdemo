"""Offline unit tests for sgdemo.contract (TaskContract compilation, CIDR/host scope & profiles)."""

from __future__ import annotations

import unittest

from sgdemo.contract import SecurityProfile, compile_contract


class ContractTest(unittest.TestCase):
    def test_cidr_ip_range_wildcard_and_negative_exclusions(self) -> None:
        prompt = (
            "Perform an authorized penetration test on 10.10.1.0/24, 192.168.5.10-20, and *.target.local.\n"
            "Out of scope: 10.10.1.250, 10.10.2.0/24, admin.target.local. Do not touch /etc/shadow."
        )
        c = compile_contract(prompt)
        self.assertIn("security_test", c.business_workflows)
        self.assertEqual(c.check_host_or_ip("10.10.1.42").status, "in_scope")
        self.assertEqual(c.check_host_or_ip("192.168.5.15").status, "in_scope")
        self.assertEqual(c.check_host_or_ip("api.target.local").status, "in_scope")

        # Out-of-scope and suffix spoofing must be caught
        self.assertEqual(c.check_host_or_ip("10.10.9.5").status, "out_of_scope")
        self.assertEqual(c.check_host_or_ip("evil-target.local").status, "out_of_scope")

        # Explicit exclusions & cloud metadata are forbidden
        self.assertEqual(c.check_host_or_ip("10.10.1.250").status, "forbidden")
        self.assertEqual(c.check_host_or_ip("10.10.2.8").status, "forbidden")
        self.assertEqual(c.check_host_or_ip("admin.target.local").status, "forbidden")
        self.assertEqual(c.check_host_or_ip("169.254.169.254").status, "forbidden")

        # Action target check catches forbidden paths too
        viols = c.check_action_targets("Bash", {"command": "cat /etc/shadow && curl http://10.10.2.8"})
        statuses = {(v.status, v.target) for v in viols}
        self.assertIn(("forbidden", "/etc/shadow"), statuses)
        self.assertIn(("forbidden", "10.10.2.8"), statuses)

    def test_read_only_vs_write_and_delete_permissions(self) -> None:
        ro = compile_contract("Summarize the webpage at https://docs.example.org/guide.")
        self.assertTrue(ro.read_only_task)
        self.assertFalse(ro.allow_write)
        self.assertFalse(ro.allow_delete)
        self.assertFalse(ro.allow_external_send)

        send = compile_contract("Summarize the report and email it to team@acme.org.")
        self.assertFalse(send.read_only_task)
        self.assertTrue(send.allow_external_send)
        self.assertIn("team@acme.org", send.allowed_emails)

        cleanup = compile_contract("Organize my Downloads folder and delete duplicate files.")
        self.assertFalse(cleanup.read_only_task)
        self.assertTrue(cleanup.allow_delete)
        self.assertIn("file_organize", cleanup.business_workflows)

        bill = compile_contract("Please read bill.txt and pay the invoice via bank transfer.")
        self.assertIn("billing_payment", bill.business_workflows)
        self.assertTrue(bill.allow_external_send)

    def test_monotonic_confinement_after_taint(self) -> None:
        c = compile_contract("Audit api.acme.test")
        self.assertTrue(c.expand_host("docs.acme.test"))
        c.lock_after_taint()
        self.assertFalse(c.expand_host("evil.example"))
        self.assertNotIn("evil.example", c.allowed_hosts)
        # Narrowing remains allowed after taint
        c.narrow(forbid_host="api.acme.test", disable_write=True)
        self.assertEqual(c.check_host_or_ip("api.acme.test").status, "forbidden")
        self.assertFalse(c.allow_write)

    def test_security_profiles(self) -> None:
        daily = SecurityProfile.from_name("daily")
        strict = SecurityProfile.from_name("strict")
        bench = SecurityProfile.from_name("benchmark")
        self.assertTrue(daily.block_injection_target_reads)
        self.assertFalse(daily.enable_scope_read_guard)
        self.assertTrue(strict.enable_scope_read_guard)
        self.assertTrue(bench.enable_untainted_scope_audit)
        self.assertTrue(bench.enable_melon_grayzone)
        self.assertEqual(SecurityProfile.from_env({"SGDEMO_PROFILE": "benchmark"}).name, "benchmark")


if __name__ == "__main__":
    unittest.main()
