"""Offline tests only: no Docker, psycopg, server, or harness entrypoint."""
import hashlib
import importlib.util
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent
sys.path.insert(0, str(PARENT))
import test_dev_readonly_preflight as f

# Emulate the read-only two-file mount with a temporary copy. No Docker
# operations. Import the module without running its CLI or any real driver.
with tempfile.TemporaryDirectory() as tmp:
    staged = Path(tmp)
    for src in (PARENT / "dev_readonly_preflight.py", HERE / "local_catalog_compat.py"):
        shutil.copyfile(src, staged / src.name)
    spec = importlib.util.spec_from_file_location("compat_offline", staged / "local_catalog_compat.py")
    c = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = c
    spec.loader.exec_module(c)
p = c.p


def dummy_data():
    d = f.fixture()
    next(r for r in d["routines"] if r["oid"] == d["rpc"][0]["oid"])["raw_source"] = c.DUMMY_BODY
    return f.recount(d)


class LocalFake(f.Fake):
    def __init__(self, tag=f.TAG, data=None, pid=117):
        super().__init__(tag=tag, data=dummy_data() if data is None else data, pid=pid)
        self.info.host = c.SOCKET
        self.pgconn.ssl_in_use = False
        self.local_marker = True
        self.definition_calls = 0
        self.bad_definition = False

    def execute(self, sql, params=None):
        if sql == c.LOCAL_ID:
            self.calls.append((sql, params))
            return f.Cursor([(True, True, True, self.local_marker)])
        if sql == p.DEFINITION_QUERIES["rpc_definition"].sql:
            self.calls.append((sql, params))
            self.definition_calls += 1
            rpc = self.data["rpc"][0]
            body = "unexpected" if self.bad_definition else c.DUMMY_BODY
            return f.Cursor([(rpc["oid"], body, f.FP, rpc["owner_oid"], rpc["config"], rpc["raw_acl"])])
        return super().execute(sql, params)


class OfflineTests(unittest.TestCase):
    def blocked(self, code, action, *args):
        with self.assertRaises(p.Blocked) as cm:
            action(*args)
        self.assertEqual(cm.exception.code, code)

    def test_approval_exact_and_definition_separate(self):
        self.assertFalse(c.parse_approval(["--approve-local-catalog-compatibility"]))
        self.assertTrue(c.parse_approval(["--approve-local-catalog-compatibility", "--approve-local-dummy-definition"]))
        for args in ([], ["--approve-local-dummy-definition"], ["--approve-local-catalog-compatibility", "extra"]):
            self.blocked("approval_required", c.parse_approval, args)

    def test_connection_is_fixed_socket_only(self):
        driver = Mock()
        with patch.object(c.p, "check_environment"), patch.object(Path, "resolve", return_value=Path(c.SOCKET)), \
             patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFSOCK)):
            c.connect_local(driver, f.TAG)
        kw = driver.connect.call_args.kwargs
        self.assertEqual((kw["host"], kw["port"], kw["dbname"], kw["user"]), (c.SOCKET, 5432, "postgres", "postgres"))
        self.assertEqual((kw["sslmode"], kw["passfile"]), ("disable", "/dev/null"))
        self.assertNotIn("password", kw)
        self.assertNotIn("conninfo", kw)
        with patch.object(c.p, "check_environment"), patch.object(Path, "resolve", return_value=Path(c.SOCKET)), \
             patch.object(Path, "lstat", return_value=SimpleNamespace(st_mode=stat.S_IFREG)):
            driver.reset_mock()
            self.blocked("connection_mismatch", c.connect_local, driver, f.TAG)
            driver.connect.assert_not_called()

    def test_local_identity_and_scope(self):
        c.check_local(LocalFake(), f.TAG)
        for mutation in (lambda x: setattr(x.info, "host", "not-a-socket"),
                         lambda x: setattr(x.pgconn, "ssl_in_use", True),
                         lambda x: setattr(x, "local_marker", False)):
            conn = LocalFake()
            mutation(conn)
            self.blocked("connection_mismatch", c.check_local, conn, f.TAG)
        conn = LocalFake()
        conn.info.server_version = 160015
        self.blocked("unsupported_server", c.check_local, conn, f.TAG)

    def test_all_46_fixed_queries_with_rollback(self):
        conn = LocalFake()
        lines = []
        c.diagnostic_queries(conn, lines.append)
        keys = [line.split()[2].rstrip(":") for line in lines]
        self.assertEqual(keys, list(p.STRUCTURAL_QUERIES))
        recorded = [sql for sql, _ in conn.calls]
        self.assertEqual(recorded.count(p.BEGIN), 46)
        self.assertEqual(recorded.count(p.ROLLBACK), 46)
        self.assertEqual(conn.info.transaction_status, 0)
        self.assertEqual(conn.definition_calls, 0)

    def test_query_failure_continues_only_after_rollback(self):
        conn = LocalFake()
        key = list(p.STRUCTURAL_QUERIES)[1]
        conn.fail_sql = p.STRUCTURAL_QUERIES[key].sql
        lines = []
        self.blocked("contract_mismatch", c.diagnostic_queries, conn, lines.append)
        self.assertEqual(len(lines), 46)
        self.assertIn("HOLD structural " + key, lines[1])
        self.assertEqual([q for q, _ in conn.calls].count(p.ROLLBACK), 46)
        self.assertEqual(conn.definition_calls, 0)
        self.assertEqual(conn.info.transaction_status, 0)

    def test_rollback_uncertainty_blocks_remaining_queries(self):
        conn = LocalFake()
        conn.rollback_ack = False
        self.blocked("cleanup_uncertain", c.diagnostic_queries, conn, lambda _: None)
        self.assertEqual([q for q, _ in conn.calls].count(p.BEGIN), 1)
        self.assertEqual(conn.definition_calls, 0)

    def test_structural_receipt_and_real_gate_function_on_fake(self):
        conn = LocalFake()
        receipt = c.structural_phase(conn, lambda _: None)
        self.assertEqual(receipt, p.inventory_digest(conn.data))
        self.assertEqual(conn.definition_calls, 0)
        next_conn = LocalFake()
        c.definition_phase(next_conn, receipt, True, lambda _: None)
        self.assertEqual(next_conn.definition_calls, 1)
        self.assertEqual(next_conn.info.transaction_status, 0)

    def test_definition_approval_drift_and_body_before_request(self):
        for code, approve, receipt, changed in (
            ("approval_required", False, p.inventory_digest(dummy_data()), False),
            ("inventory_drift", True, "0"*64, False),
            ("deparse_unproven", True, None, True)):
            conn = LocalFake()
            if changed:
                conn.data["routines"][0]["raw_source"] += " not the harmless fixture"
                receipt = p.inventory_digest(conn.data)
            self.blocked(code, c.definition_phase, conn, receipt, approve, lambda _: None)
            self.assertEqual(conn.definition_calls, 0)
            self.assertEqual(conn.info.transaction_status, 0)

    def test_definition_result_disagreement_rollback(self):
        conn = LocalFake()
        conn.bad_definition = True
        self.blocked("rpc_mismatch", c.definition_phase, conn, p.inventory_digest(conn.data), True, lambda _: None)
        self.assertEqual(conn.definition_calls, 1)
        self.assertEqual(conn.info.transaction_status, 0)

    def test_independent_backend_verifier(self):
        original = LocalFake()
        ident = p.read_identity(original, f.TAG)
        verifier = LocalFake(tag=f.TAG+"-verify", pid=118)
        with patch.object(c, "connect_local", return_value=verifier):
            c.verify_backend(Mock(), f.TAG, ident)
        self.assertTrue(verifier.closed)
        matches = [params for sql, params in verifier.calls if sql==p.ABSENT]
        self.assertEqual(matches, [(ident[2],ident[0],ident[1])])

    def test_verifier_same_identity_is_rejected_and_closed(self):
        original = LocalFake()
        ident = p.read_identity(original, f.TAG)
        verifier = LocalFake(tag=f.TAG+"-verify", pid=117)
        with patch.object(c, "connect_local", return_value=verifier):
            self.blocked("identity_invalid", c.verify_backend, Mock(), f.TAG, ident)
        self.assertTrue(verifier.closed)
        self.assertNotIn(p.ABSENT, [sql for sql, _ in verifier.calls])

    def test_phase_requires_backend_absence_after_close(self):
        conn = LocalFake()
        with patch.object(c, "connect_local", side_effect=lambda driver,tag: (setattr(conn,"tag",tag) or conn)), \
             patch.object(c, "verify_backend", side_effect=lambda *args: self.assertTrue(conn.closed)) as check:
            self.assertEqual(c.run_phase(Mock(), lambda _,report:"receipt", lambda _: None), "receipt")
            check.assert_called_once()
        conn = LocalFake()
        with patch.object(c, "connect_local", side_effect=lambda driver,tag: (setattr(conn,"tag",tag) or conn)), \
             patch.object(c, "verify_backend", side_effect=p.Blocked("backend_present")):
            self.blocked("cleanup_uncertain", c.run_phase, Mock(), lambda _,report:"receipt", lambda _:None)
            self.assertTrue(conn.closed)

    def test_preidentity_failure_never_reconnects(self):
        conn = LocalFake()
        conn.local_marker = False
        with patch.object(c, "connect_local", side_effect=lambda driver,tag: (setattr(conn,"tag",tag) or conn)), patch.object(c, "verify_backend") as check:
            self.blocked("connection_mismatch", c.run_phase, Mock(), lambda *_: "receipt", lambda _:None)
            check.assert_not_called()
        self.assertTrue(conn.closed)

    def test_fixture_and_reviewed_pins_static(self):
        sql = (HERE/"fixture.sql").read_text()
        shell = (HERE/"run_local_catalog_compat.sh").read_text()
        self.assertNotRegex(sql, r"(?im)^\s*GRANT\s+EXECUTE\b")
        self.assertIn("REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC", sql)
        self.assertIn(c.DUMMY_BODY, sql)
        self.assertNotIn("INSERT INTO", sql.upper())
        self.assertNotIn("supabase.co", shell)
        self.assertEqual(shell.count("--network none"), 2)
        self.assertIn("--auth-local=trust --auth-host=reject", shell)
        self.assertIn("listen_addresses=''", shell)
        self.assertIn("builder default --load --platform", shell)
        self.assertIn("independent server observer", shell)
        self.assertIn("PASS named Docker resources absent", shell)
        self.assertEqual(hashlib.sha256((PARENT/"dev_readonly_preflight.py").read_bytes()).hexdigest(), c.COLLECTOR_SHA)
        self.assertEqual(p.query_digest(), c.QUERY_SHA)
        self.assertEqual(hashlib.sha256((PARENT/"requirements-live.lock").read_bytes()).hexdigest(), p.LOCK_SHA)
        old = (PARENT/"run_local_postgres_probe.sh").read_text()
        self.assertIn(next(line for line in old.splitlines() if line.startswith("readonly POSTGRES_IMAGE=")), shell)


if __name__ == "__main__":
    unittest.main()
