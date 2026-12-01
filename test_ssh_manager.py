import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from ssh_manager import Account, Reconciler, StubAnsible, StubOkta


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.account = Account("east", "project_rw")
        self.path = root / "east" / "project_rw" / "authorized_keys"
        self.key = "ssh-ed25519 DEMO_ALICE alice"
        self.okta = StubOkta({"alice"}, {"project": {"alice"}, "support": {"alice"}})
        self.ansible = StubAnsible(root)
        self.reconciler = Reconciler(
            self.okta, self.ansible, {self.account: {"project", "support"}}, {"alice": {self.key}}
        )
        self.reconcile()

    def reconcile(self):
        return self.reconciler.reconcile()[self.account]

    def test_alternate_grant_survives_removal_until_final_grant_is_lost(self):
        self.okta.groups["project"].clear()
        self.assertEqual(self.reconcile(), "verified (unchanged, 1 keys)")
        self.assertEqual(self.path.read_bytes(), f"{self.key}\n".encode())
        self.okta.groups["support"].clear()
        self.assertEqual(self.reconcile(), "verified (updated, 0 keys)")
        self.assertEqual(self.path.read_bytes(), b"")

    def test_okta_outage_preserves_file_and_retry_recovers_offline_revocation(self):
        self.okta.active_users.clear()
        self.okta.available = False
        self.assertTrue(self.reconcile().startswith("skipped:"))
        self.assertEqual(self.path.read_bytes(), f"{self.key}\n".encode())
        self.okta.available = True
        self.ansible.offline_servers.add("east")
        self.assertTrue(self.reconcile().startswith("pending:"))
        self.assertEqual(self.path.read_bytes(), f"{self.key}\n".encode())
        self.ansible.offline_servers.clear()
        self.assertEqual(self.reconcile(), "verified (updated, 0 keys)")
        self.assertEqual(self.path.read_bytes(), b"")

    def test_reconciliation_repairs_file_drift(self):
        self.path.write_bytes(b"unexpected key\n")
        self.assertEqual(self.reconcile(), "verified (updated, 1 keys)")
        self.assertEqual(self.path.read_bytes(), f"{self.key}\n".encode())
