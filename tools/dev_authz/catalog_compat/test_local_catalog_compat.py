"""Offline tests only: no Docker, psycopg, server, or harness entrypoint."""
import hashlib
from copy import deepcopy
from dataclasses import replace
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

    def test_112_dependencies_exact_duplicates_retained_with_count_and_receipt(self):
        old = dummy_data()
        data = deepcopy(old)
        edge = next(e for e in data["dependencies"] if e["object"] == 300)
        data["dependencies"].append(dict(edge))
        f.recount(data)
        conn = LocalFake(data=data)
        with c.read_transaction(conn):
            result = p.collect_catalogs(conn)
            self.assertEqual(result["catalogs"]["dependencies"], data["dependencies"])
            self.assertEqual(result["catalogs"]["graph_counts"][0]["dependencies"], len(data["dependencies"]))
            self.assertEqual(result["inventory_sha256"], p.inventory_digest(data))
            self.assertNotEqual(result["inventory_sha256"], p.inventory_digest(old))
        self.assertEqual(conn.info.transaction_status, 0)
        self.assertEqual(conn.definition_calls, 0)

    def test_112_dependency_duplicates_cannot_hide_count_or_missing_relationship(self):
        data = dummy_data()
        data["dependencies"].append(dict(data["dependencies"][0]))
        # Do NOT adjust the independent raw count.
        conn = LocalFake(data=data)
        self.blocked("dependency_unresolved", c.structural_phase, conn, lambda _: None)
        self.assertEqual(conn.definition_calls, 0)
        self.assertEqual(conn.info.transaction_status, 0)
        data = dummy_data()
        data["dependencies"] = [e for e in data["dependencies"] if e["object"] != 300]
        data["dependencies"].append(dict(data["dependencies"][0]))
        f.recount(data)  # same total, missing exact required index edge
        conn = LocalFake(data=data)
        self.blocked("dependency_unresolved", c.structural_phase, conn, lambda _: None)
        self.assertEqual(conn.definition_calls, 0)

    def test_112_full_row_duplicate_exception_is_exact_registry_only(self):
        self.assertEqual([k for k,q in p.QUERIES.items() if q.duplicate_full_rows], ["dependencies"])
        q = p.QUERIES["dependencies"]
        row = (1259, 17000, 0, 1259, 17001, 1, "n")
        self.assertEqual(len(p.validated_rows([row,row],q)),2)
        for wrong, detail in ((replace(q,key_count=6),"policy_invalid"),
                              (replace(p.QUERIES["memberships"],duplicate_full_rows=True),"policy_invalid")):
            with self.assertRaises(p.QueryIssue) as cm:
                p.validated_rows([row],wrong)
            self.assertEqual((cm.exception.code,cm.exception.detail),("result_invalid",detail))
        # Entry bounds, types and non-null keys still apply to pg_depend.
        for rows,code,detail in (([row]*(q.maximum+1),"result_limit","row_limit"),
                                 ([row[:-1]+(None,)],"result_invalid","field_type"),
                                 ([row[:-2]+(-1,"n")],"result_invalid","integer_range")):
            with self.assertRaises(p.QueryIssue) as cm:
                p.validated_rows(rows,q)
            self.assertEqual((cm.exception.code,cm.exception.detail),(code,detail))

    def test_112_other_duplicate_catalog_keys_still_rejected(self):
        data = dummy_data()
        for key in ("roles","target_acl","target_acl_counts","rpc_acl","table_rights","column_rights"):
            with self.subTest(key=key):
                q = p.QUERIES[key]
                rows=[tuple(r[n] for n,_ in q.fields) for r in data[key]]
                with self.assertRaises(p.QueryIssue) as cm:
                    p.validated_rows(rows+[rows[0]],q)
                self.assertEqual(cm.exception.detail,"duplicate_key")

    def test_112_native_column_acl_fallback_in_both_fixed_queries(self):
        needle = "coalesce(a.attacl,pg_catalog.acldefault('c',c.relowner))"
        for key in ("target_acl","target_acl_counts"):
            sql=p.STRUCTURAL_QUERIES[key].sql
            self.assertEqual(sql.count(needle),1)
            self.assertNotIn("'{}'::pg_catalog.aclitem[]",sql)
            self.assertIn("JOIN pg_catalog.pg_class c ON c.oid=t.oid",sql)
            self.assertIn("WHERE a.attnum>0 AND NOT a.attisdropped",sql)
            self.assertIn("pg_catalog.acldefault('r',c.relowner)",sql)
            self.assertIn("pg_catalog.acldefault('n',n.nspowner)",sql)
        # Mocked metadata, not execution of the fixed SQL: every NULL
        # column ACL has an independent count of zero and no exploded row.
        data=dummy_data()
        conn=LocalFake(data=data)
        receipt=c.structural_phase(conn,lambda _:None)
        self.assertEqual(receipt,p.inventory_digest(data))
        self.assertEqual(len([r for r in data["target_acl_counts"] if r["scope"]=="column" and r["count"]==0]),len(data["columns"]))
        self.assertFalse(any(r["scope"]=="column" for r in data["target_acl"]))

    def test_112_explicit_column_acl_and_grant_option_still_reconciled(self):
        data=dummy_data()
        col=data["columns"][0]; t,n=col["relation"],col["number"]
        col["acl"]="{anon=r*/postgres}"
        data["target_acl"].append(f.record("target_acl",relation=t,scope="column",column=n,
                                           grantor=1,grantee=2,privilege="SELECT",grantable=True))
        count=next(r for r in data["target_acl_counts"] if (r["relation"],r["scope"],r["column"])==(t,"column",n))
        count["count"]=1
        right=next(r for r in data["column_rights"] if (r["relation"],r["role"],r["column"])==(t,2,n))
        right.update(select=True,select_grant=True)
        conn=LocalFake(data=data)
        self.assertEqual(c.structural_phase(conn,lambda _:None),p.inventory_digest(data))
        for mutation in ("missing_entry","wrong_count","missing_option","missing_scope"):
            bad=deepcopy(data)
            if mutation=="missing_entry": bad["target_acl"].pop()
            elif mutation=="wrong_count":
                next(r for r in bad["target_acl_counts"] if (r["relation"],r["scope"],r["column"])==(t,"column",n))["count"]=0
            elif mutation=="missing_option":
                next(r for r in bad["column_rights"] if (r["relation"],r["role"],r["column"])==(t,2,n))["select_grant"]=False
            else: bad["target_acl_counts"]=[r for r in bad["target_acl_counts"] if (r["relation"],r["scope"],r["column"])!=(t,"column",n)]
            conn=LocalFake(data=bad)
            self.blocked("privilege_incomplete",c.structural_phase,conn,lambda _:None)
            self.assertEqual(conn.definition_calls,0)
            self.assertEqual(conn.info.transaction_status,0)

    def test_112_safe_sqlstate_and_rollback_diagnostics(self):
        class DriverFailure(Exception):
            sqlstate="22023"
        class ErrorFake(LocalFake):
            def execute(self,sql,params=None):
                if sql==p.STRUCTURAL_QUERIES["target_acl"].sql:
                    self.calls.append((sql,params))
                    self.info.transaction_status=3
                    raise DriverFailure("PRIVATE DRIVER DETAILS: do not print this")
                return super().execute(sql,params)
        conn=ErrorFake()
        lines=[]
        self.blocked("contract_mismatch",c.diagnostic_queries,conn,lines.append)
        self.assertEqual(len(lines),46)
        hold=[line for line in lines if line.startswith("HOLD")]
        self.assertEqual(len(hold),1)
        self.assertIn("detail catalog_query; SQLSTATE 22023; rollback acknowledged",hold[0])
        self.assertNotIn("PRIVATE", "\n".join(lines))
        self.assertEqual(conn.info.transaction_status,0)
        self.assertEqual(conn.definition_calls,0)
        self.assertEqual([q for q,_ in conn.calls].count(p.ROLLBACK),46)

    def test_112_malformed_diagnostic_values_are_withheld(self):
        for bad in ("password=secret","ABC\n1","abcde","123456",None,12345):
            issue=p.QueryIssue("query_failed","sensitive arbitrary detail",bad)
            self.assertEqual(c.diagnostic_detail(issue),"; detail policy_invalid; SQLSTATE unavailable")
        issue=p.QueryIssue("result_invalid","duplicate_key")
        self.assertEqual(c.diagnostic_detail(issue),"; detail duplicate_key; SQLSTATE unavailable")
        class BadDriver(Exception):
            @property
            def sqlstate(self):
                raise RuntimeError("private")
        self.assertIsNone(p.safe_sqlstate(BadDriver()))

    def test_112_duplicate_detail_and_failure_never_definition(self):
        conn=LocalFake()
        conn.data["roles"].append(dict(conn.data["roles"][0]))
        lines=[]
        self.blocked("contract_mismatch",c.diagnostic_queries,conn,lines.append)
        self.assertTrue(any(line.startswith("HOLD structural roles: result_invalid;") and
                            "detail duplicate_key" in line and "rollback acknowledged" in line for line in lines))
        self.assertEqual(conn.definition_calls,0)
        self.assertEqual(conn.info.transaction_status,0)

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
