import unittest
from types import SimpleNamespace
from unittest.mock import patch
from pathlib import Path
from tempfile import TemporaryDirectory
import dev_authz_rollback_runner as mod


class Cursor:
    description = [type('Column', (), {'name': name}) for name in ('test_count','passed','failed')]
    def __init__(self, count=(29,29,0)):
        self.count = count
    def fetchall(self): return [self.count]
    def nextset(self): return False


class FakeConnection:
    autocommit = True
    def __init__(self, fail_on_body=False, fail_on_rollback=False, altered_baseline=False, failed_count=False):
        self.calls = []
        self.fail_on_body=fail_on_body
        self.fail_on_rollback=fail_on_rollback
        self.altered_baseline=altered_baseline
        self.failed_count=failed_count
        self.closed=False
        self.baselines=0
        self.info=SimpleNamespace(transaction_status=0)
    def execute(self, sql, **kwargs):
        self.calls.append(sql)
        if sql == 'BEGIN':
            self.info.transaction_status=2
            return SimpleNamespace(statusmessage="BEGIN")
        if sql == 'ROLLBACK' and self.fail_on_rollback:
            raise RuntimeError('network interrupted')
        if sql == 'ROLLBACK':
            self.info.transaction_status=0
            return SimpleNamespace(statusmessage="ROLLBACK")
        if sql == 'TEST BODY':
            if self.fail_on_body: raise RuntimeError('simulated SQL error')
            return Cursor((29,28,1) if self.failed_count else (29,29,0))
        if sql == mod.BASELINE_SQL:
            self.baselines+=1
            values=[10]*7
            if self.baselines==2 and self.altered_baseline: values[-1]=11
            return type('Result',(),{'fetchone':lambda s:values})()
        return Cursor()
    def close(self): self.closed=True

class Tests(unittest.TestCase):
    def test_success_still_rolls_back_and_closes(self):
        conn=FakeConnection()
        self.assertEqual(mod.run_session(conn,'TEST BODY'),29)
        self.assertEqual(conn.calls.count('ROLLBACK'),1)
        self.assertTrue(conn.closed)
    def test_sql_error_also_rolls_back(self):
        conn=FakeConnection(fail_on_body=True)
        with self.assertRaises(mod.SafetyError): mod.run_session(conn,'TEST BODY')
        self.assertIn('ROLLBACK',conn.calls)
        self.assertTrue(conn.closed)
    def test_rollback_failure_fails_closed(self):
        conn=FakeConnection(fail_on_rollback=True)
        with self.assertRaisesRegex(mod.SafetyError,'Rollback cleanup unverified'): mod.run_session(conn,'TEST BODY')
        self.assertTrue(conn.closed)
    def test_failed_assertions_roll_back(self):
        conn=FakeConnection(failed_count=True)
        with self.assertRaises(mod.SafetyError): mod.run_session(conn,'TEST BODY')
        self.assertIn('ROLLBACK',conn.calls)
        self.assertTrue(conn.closed)
    def test_baseline_mismatch_fails(self):
        conn=FakeConnection(altered_baseline=True)
        with self.assertRaisesRegex(mod.SafetyError,'Baseline data differs'): mod.run_session(conn,'TEST BODY')
        self.assertTrue(conn.closed)
    def test_non_autocommit_connection_closes_before_rejection(self):
        conn=FakeConnection()
        conn.autocommit=False
        with self.assertRaisesRegex(mod.SafetyError,'autocommit'):
            mod.run_session(conn,'TEST BODY')
        self.assertTrue(conn.closed)
        self.assertEqual(conn.calls,[])
    def test_before_transaction_baseline_failure_closes(self):
        conn=FakeConnection()
        conn.execute=lambda sql, **kwargs: (_ for _ in ()).throw(RuntimeError('simulated baseline error'))
        with self.assertRaisesRegex(mod.SafetyError,'Preflight failed before BEGIN'):
            mod.run_session(conn,'TEST BODY')
        self.assertTrue(conn.closed)
    def test_unapproved_dsn_parameter_rejected(self):
        connection={'host':mod.DIRECT_HOST,'port':'5432','dbname':'postgres',
                    'user':'postgres','sslmode':'verify-full','target_session_attrs':'read-write'}
        with self.assertRaisesRegex(mod.SafetyError,'Disallowed connection setting'):
            mod.validate_dsn('dummy',lambda x: connection)
    def test_failed_begin_attempts_rollback_and_close(self):
        conn=FakeConnection()
        original=conn.execute
        def fail_begin(sql, **kwargs):
            if sql == 'BEGIN': raise RuntimeError('lost reply after BEGIN')
            return original(sql,**kwargs)
        conn.execute=fail_begin
        with self.assertRaises(mod.SafetyError): mod.run_session(conn,'TEST BODY')
        self.assertIn('ROLLBACK',conn.calls)
        self.assertTrue(conn.closed)
    def test_unreviewed_artifact_blocked(self):
        with TemporaryDirectory() as d:
            path=Path(d)/mod.SQL_FILENAME
            path.write_text('-- Step 50d.62\nBEGIN;\nSELECT 1;\nROLLBACK;\n')
            with self.assertRaisesRegex(mod.SafetyError,'differs from reviewed'): mod.prepare_sql(path)
    def test_wrong_host_rejected(self):
        connection={'host':'db.production.invalid','port':'5432','dbname':'postgres','user':'postgres','sslmode':'verify-full'}
        with self.assertRaises(mod.SafetyError): mod.validate_dsn('dummy',lambda x: connection)
    def test_pooler_port_rejected(self):
        connection={'host':mod.DIRECT_HOST,'port':'6543','dbname':'postgres','user':'postgres','sslmode':'verify-full'}
        with self.assertRaises(mod.SafetyError): mod.validate_dsn('dummy',lambda x: connection)
    def test_tls_verification_required(self):
        connection={'host':mod.DIRECT_HOST,'port':'5432','dbname':'postgres','user':'postgres','sslmode':'require'}
        with self.assertRaises(mod.SafetyError): mod.validate_dsn('dummy',lambda x: connection)
    def test_privilege_overrides_rejected(self):
        connection={'host':mod.DIRECT_HOST,'port':'5432','dbname':'postgres','user':'postgres','sslmode':'verify-full','options':'-c role=postgres'}
        with self.assertRaises(mod.SafetyError): mod.validate_dsn('dummy',lambda x: connection)



# Step 50d.69: offline-only multi-result-set driver contract simulations.
# These tests never import psycopg, open sockets, or execute database SQL.
class ResultSet:
    def __init__(self, columns=None, rows=(), error=None):
        self.description = None if columns is None else [
            type("Column", (), {"name": name}) for name in columns
        ]
        self.rows = list(rows)
        self.error = error


class MultiResultCursor:
    def __init__(self, sets, fail_next_at=None):
        self.sets = sets
        self.index = 0
        self.fail_next_at = fail_next_at

    @property
    def description(self):
        return self.sets[self.index].description

    def fetchall(self):
        result = self.sets[self.index]
        if result.error:
            raise RuntimeError(result.error)
        return result.rows

    def nextset(self):
        if self.fail_next_at == self.index:
            raise RuntimeError("simulated nextset failure")
        if self.index + 1 >= len(self.sets):
            return False
        self.index += 1
        return True


class MultiResultConnection(FakeConnection):
    def __init__(self, sets, fail_next_at=None):
        super().__init__()
        self.sets = sets
        self.fail_next_at = fail_next_at
        self.body_kwargs = None

    def execute(self, sql, **kwargs):
        if sql == "TEST BODY":
            self.calls.append(sql)
            self.body_kwargs = kwargs
            return MultiResultCursor(self.sets, self.fail_next_at)
        return super().execute(sql, **kwargs)


SUMMARY_COLUMNS = ("test_count", "passed", "failed")


class OfflineDriverCompatibilityTests(unittest.TestCase):
    def assert_closed_and_rolled_back(self, conn):
        self.assertEqual(conn.calls.count("BEGIN"), 1)
        self.assertEqual(conn.calls.count("ROLLBACK"), 1)
        self.assertTrue(conn.closed)
        self.assertEqual(conn.baselines, 2)
        self.assertEqual(conn.body_kwargs, {"prepare": False})

    def test_summary_after_non_row_and_other_row_sets(self):
        conn = MultiResultConnection([
            ResultSet(None),
            ResultSet(("other",), [(1,)]),
            ResultSet(SUMMARY_COLUMNS, [(29, 29, 0)]),
            ResultSet(None),
        ])
        self.assertEqual(mod.run_session(conn, "TEST BODY"), 29)
        self.assert_closed_and_rolled_back(conn)

    def test_summary_first_then_non_row_sets(self):
        conn = MultiResultConnection([
            ResultSet(SUMMARY_COLUMNS, [(29, 29, 0)]),
            ResultSet(None),
        ])
        self.assertEqual(mod.run_session(conn, "TEST BODY"), 29)
        self.assert_closed_and_rolled_back(conn)

    def test_missing_summary_rejected(self):
        conn = MultiResultConnection([ResultSet(None), ResultSet(("value",), [(1,)])])
        with self.assertRaises(mod.SafetyError):
            mod.run_session(conn, "TEST BODY")
        self.assert_closed_and_rolled_back(conn)

    def test_duplicate_summary_rejected(self):
        conn = MultiResultConnection([
            ResultSet(SUMMARY_COLUMNS, [(29, 29, 0)]),
            ResultSet(SUMMARY_COLUMNS, [(29, 29, 0)]),
        ])
        with self.assertRaises(mod.SafetyError):
            mod.run_session(conn, "TEST BODY")
        self.assert_closed_and_rolled_back(conn)

    def test_summary_more_than_one_row_rejected(self):
        conn = MultiResultConnection([
            ResultSet(SUMMARY_COLUMNS, [(29, 29, 0), (29, 29, 0)])
        ])
        with self.assertRaises(mod.SafetyError):
            mod.run_session(conn, "TEST BODY")
        self.assert_closed_and_rolled_back(conn)

    def test_summary_failed_counts_rejected(self):
        conn = MultiResultConnection([
            ResultSet(SUMMARY_COLUMNS, [(29, 28, 1)])
        ])
        with self.assertRaises(mod.SafetyError):
            mod.run_session(conn, "TEST BODY")
        self.assert_closed_and_rolled_back(conn)

    def test_nextset_exception_still_rolls_back(self):
        conn = MultiResultConnection([
            ResultSet(None), ResultSet(SUMMARY_COLUMNS, [(29, 29, 0)])
        ], fail_next_at=0)
        with self.assertRaises(mod.SafetyError):
            mod.run_session(conn, "TEST BODY")
        self.assert_closed_and_rolled_back(conn)

    def test_fetchall_exception_still_rolls_back(self):
        conn = MultiResultConnection([
            ResultSet(("some_column",), error="simulated fetchall failure")
        ])
        with self.assertRaises(mod.SafetyError):
            mod.run_session(conn, "TEST BODY")
        self.assert_closed_and_rolled_back(conn)

    def test_wrong_summary_labels_rejected(self):
        conn = MultiResultConnection([
            ResultSet(("test_count", "passed", "errors"), [(29, 29, 0)])
        ])
        with self.assertRaises(mod.SafetyError):
            mod.run_session(conn, "TEST BODY")
        self.assert_closed_and_rolled_back(conn)

    def test_empty_summary_rows_rejected(self):
        conn = MultiResultConnection([ResultSet(SUMMARY_COLUMNS, [])])
        with self.assertRaises(mod.SafetyError):
            mod.run_session(conn, "TEST BODY")
        self.assert_closed_and_rolled_back(conn)


class HardeningTests(unittest.TestCase):
    def test_rollback_nonidle_rejected(self):
        conn=FakeConnection()
        original=conn.execute
        def exec_bad(sql, **kwargs):
            result=original(sql, **kwargs)
            if sql=="ROLLBACK":
                conn.info.transaction_status=3
            return result
        conn.execute=exec_bad
        with self.assertRaisesRegex(mod.SafetyError, "Rollback cleanup unverified"):
            mod.run_session(conn,"TEST BODY")
        self.assertTrue(conn.closed)

    def test_rollback_acknowledgement_rejected(self):
        conn=FakeConnection()
        original=conn.execute
        def exec_bad(sql, **kwargs):
            result=original(sql, **kwargs)
            if sql=="ROLLBACK":
                result.statusmessage="UNKNOWN"
            return result
        conn.execute=exec_bad
        with self.assertRaisesRegex(mod.SafetyError, "Rollback cleanup unverified"):
            mod.run_session(conn,"TEST BODY")
        self.assertTrue(conn.closed)

    def test_nonidle_initial_connection_rejected(self):
        conn=FakeConnection()
        conn.info.transaction_status=3
        with self.assertRaisesRegex(mod.SafetyError, "Preflight failed"):
            mod.run_session(conn,"TEST BODY")
        self.assertNotIn("BEGIN",conn.calls)
        self.assertTrue(conn.closed)

    def test_unconfirmed_close_rejected(self):
        conn=FakeConnection()
        conn.close=lambda: None
        with self.assertRaisesRegex(mod.SafetyError, "Rollback cleanup unverified"):
            mod.run_session(conn,"TEST BODY")

    def test_baseline_drift_before_begin(self):
        conn=FakeConnection()
        with self.assertRaisesRegex(mod.SafetyError, "Preflight failed"):
            mod.run_session(conn,"TEST BODY", expected_baseline=(11,)*7)
        self.assertNotIn("BEGIN",conn.calls)

    def test_body_ended_transaction_rejected_even_if_summary_passes(self):
        conn=FakeConnection()
        original=conn.execute
        def exec_bad(sql, **kwargs):
            result=original(sql, **kwargs)
            if sql=="TEST BODY":
                conn.info.transaction_status=0
            return result
        conn.execute=exec_bad
        with self.assertRaisesRegex(mod.SafetyError, "Test failure"):
            mod.run_session(conn,"TEST BODY")

    def test_dsn_application_name_override_rejected(self):
        params={"host":mod.DIRECT_HOST,"port":"5432","dbname":"postgres",
                "user":"postgres","sslmode":"verify-full","application_name":"override"}
        with self.assertRaisesRegex(mod.SafetyError,"Disallowed"):
            mod.validate_dsn("dummy", lambda _:params)

    @staticmethod
    def snapshot_connection(rows=None, acl=None):
        if rows is None:
            rows=[(name,3,"a"*64) for name in mod.INTEGRITY_TABLES]
        if acl is None:
            acl=[("postgres","postgres",True,False,False,False,"b"*64)]
        conn=SimpleNamespace(info=SimpleNamespace(transaction_status=0))
        def execute(sql):
            if sql==mod.INTEGRITY_SQL:
                return SimpleNamespace(fetchall=lambda:rows)
            if sql==mod.PRIVILEGE_SQL:
                return SimpleNamespace(fetchall=lambda:acl)
            raise AssertionError("Unexpected query")
        conn.execute=execute
        return conn

    def test_full_snapshot_and_privileges(self):
        snapshot=mod.read_snapshot(self.snapshot_connection())
        self.assertEqual(len(snapshot[0]),10)
        self.assertEqual(snapshot[1][:6],("postgres","postgres",True,False,False,False))

    def test_same_count_modified_content_detected(self):
        before=mod.read_snapshot(self.snapshot_connection())
        rows=[(name,3,"a"*64) for name in mod.INTEGRITY_TABLES]
        rows[0]=(rows[0][0],3,"c"*64)
        after=mod.read_snapshot(self.snapshot_connection(rows=rows))
        self.assertNotEqual(before,after)
        conn=FakeConnection()
        with self.assertRaisesRegex(mod.SafetyError,"Baseline data differs"):
            with patch.object(mod,"read_snapshot",side_effect=[before,after]):
                mod.run_session(conn,"TEST BODY",baseline_reader=mod.read_snapshot)

    def test_snapshot_missing_table_rejected(self):
        rows=[(name,3,"a"*64) for name in mod.INTEGRITY_TABLES[:-1]]
        with self.assertRaisesRegex(mod.SafetyError,"Incomplete"):
            mod.read_snapshot(self.snapshot_connection(rows=rows))

    def test_snapshot_duplicate_table_rejected(self):
        rows=[(name,3,"a"*64) for name in mod.INTEGRITY_TABLES]
        rows[-1]=rows[0]
        with self.assertRaisesRegex(mod.SafetyError,"Malformed"):
            mod.read_snapshot(self.snapshot_connection(rows=rows))

    def test_unknown_privileges_rejected(self):
        for acl in ([], [("postgres","postgres",True,False,False,None,"b"*64)]):
            with self.subTest(acl=acl), self.assertRaises(mod.SafetyError):
                mod.read_snapshot(self.snapshot_connection(acl=acl))

    def test_any_unprivileged_execute_rejected(self):
        for index in (3,4,5):
            row=["postgres","postgres",True,False,False,False,"b"*64]
            row[index]=True
            with self.subTest(index=index), self.assertRaises(mod.SafetyError):
                mod.read_snapshot(self.snapshot_connection(acl=[tuple(row)]))

    @staticmethod
    def reviewed_snapshot():
        return (("opaque integrity",),("postgres","postgres",True,False,False,False,"b"*64))

    def test_wrong_rpc_fingerprint_blocks_before_test(self):
        with patch.object(mod,"supervise_phase",return_value=self.reviewed_snapshot()) as phase:
            with self.assertRaisesRegex(mod.SafetyError,"Installed RPC differs"):
                mod.execute_dev("TEST BODY","a"*64)
        self.assertEqual(phase.call_count,1)

    def test_missing_rpc_fingerprint_blocks_all_phases(self):
        with patch.object(mod,"supervise_phase") as phase:
            with self.assertRaisesRegex(mod.SafetyError,"fingerprint required"):
                mod.execute_dev("TEST BODY","")
        phase.assert_not_called()

    def test_independent_three_phase_success(self):
        snap=(("opaque integrity",),("postgres","postgres",True,False,False,False,"b"*64))
        with patch.object(mod,"supervise_phase",side_effect=[snap,29,snap]) as phase:
            self.assertEqual(mod.execute_dev("TEST BODY","b"*64),29)
        self.assertEqual([c.args[0] for c in phase.call_args_list],["before","test","after"])
        self.assertIsNone(phase.call_args_list[0].args[1])
        self.assertEqual(phase.call_args_list[1].args[3],snap)
        self.assertIsNone(phase.call_args_list[2].args[1])

    def test_independent_preflight_failure_blocks_test(self):
        with patch.object(mod,"supervise_phase",side_effect=mod.SafetyError("blocked")) as phase:
            with self.assertRaises(mod.SafetyError):
                mod.execute_dev("TEST BODY","b"*64)
        self.assertEqual(phase.call_count,1)

    def test_independent_postcheck_on_test_failure(self):
        for error in (mod.SafetyError("timeout"), KeyboardInterrupt()):
            with self.subTest(error=error), patch.object(mod,"supervise_phase",
                side_effect=[self.reviewed_snapshot(),error,self.reviewed_snapshot()]) as phase:
                with self.assertRaisesRegex(mod.SafetyError,"Test/cleanup failed"):
                    mod.execute_dev("TEST BODY","b"*64)
                self.assertEqual(phase.call_count,3)

    def test_independent_postcheck_mismatch_fails(self):
        with patch.object(mod,"supervise_phase",side_effect=[self.reviewed_snapshot(),29,("changed",)]):
            with self.assertRaisesRegex(mod.SafetyError,"Independent post-run data"):
                mod.execute_dev("TEST BODY","b"*64)

    def test_independent_postcheck_failure_fails(self):
        with patch.object(mod,"supervise_phase",
                          side_effect=[self.reviewed_snapshot(),29,mod.SafetyError("failed")]):
            with self.assertRaisesRegex(mod.SafetyError,"Independent post-run verification failed"):
                mod.execute_dev("TEST BODY","b"*64)

    def test_cli_approval_gates_block_live_entry_point(self):
        base=["--sql-file","dummy","--execute-dev","--project-id",mod.PROJECT_REF,
              "--separate-execution-approval"]
        for args in (base,base+["--confirmed-dev-preflight","--acknowledge-sequence-side-effects"]):
            with patch.object(mod,"prepare_sql",return_value=("TEST BODY","digest")), patch.object(
                    mod,"execute_dev") as execute:
                self.assertEqual(mod.main(args),1)
                execute.assert_not_called()

    def test_independent_verifier_rejects_active_backend(self):
        conn=SimpleNamespace(closed=False)
        conn.execute=lambda *args:SimpleNamespace(fetchone=lambda:(1,))
        def close():
            conn.closed=True
        conn.close=close
        with patch.object(mod,"connect_dev",return_value=conn), self.assertRaisesRegex(
                mod.SafetyError,"Mutation backend still present"):
            mod.phase_work("after",None,"tag",None)
        self.assertTrue(conn.closed)

    @staticmethod
    def runtime():
        return SimpleNamespace(__version__=mod.PSYCOPG_VERSION,
            pq=SimpleNamespace(__impl__="binary",version=lambda:mod.LIBPQ_VERSION))

    def runtime_context(self):
        from contextlib import ExitStack
        stack=ExitStack()
        stack.enter_context(patch.object(mod.platform,"python_implementation",return_value="CPython"))
        stack.enter_context(patch.object(mod.platform,"system",return_value="Linux"))
        stack.enter_context(patch.object(mod.platform,"machine",return_value="x86_64"))
        stack.enter_context(patch.object(mod.sys,"version_info",mod.PYTHON_VERSION))
        stack.enter_context(patch.object(mod.importlib.metadata,"version",
            side_effect=lambda name:mod.TYPING_EXTENSIONS_VERSION if name=="typing-extensions"
            else mod.PSYCOPG_VERSION))
        return stack

    def test_pinned_runtime_accepts_exact_metadata(self):
        with self.runtime_context():
            mod.verify_runtime(self.runtime())

    def test_pinned_runtime_rejects_versions_and_implementation(self):
        for field,value in (("__version__","0.0"),("__impl__","python"),("version",lambda:0)):
            fake=self.runtime()
            if field=="__version__":
                setattr(fake,field,value)
            else:
                setattr(fake.pq,field,value)
            with self.subTest(field=field), self.runtime_context(), self.assertRaises(mod.SafetyError):
                mod.verify_runtime(fake)

    def test_pinned_runtime_rejects_platform(self):
        with self.runtime_context(), patch.object(mod.platform,"system",return_value="Windows"):
            with self.assertRaises(mod.SafetyError):
                mod.verify_runtime(self.runtime())

    def test_watchdog_timeout_stops_worker(self):
        ctx=unittest.mock.MagicMock()
        recv,send=unittest.mock.MagicMock(),unittest.mock.MagicMock()
        ctx.Pipe.return_value=(recv,send)
        recv.poll.return_value=False
        proc=ctx.Process.return_value
        proc.is_alive.side_effect=[True,False,False,False,False]
        with patch.object(mod.multiprocessing,"get_context",return_value=ctx), patch.object(
                mod.os,"kill") as sig, self.assertRaisesRegex(mod.SafetyError,"phase timed out"):
            mod.supervise_phase("test","TEST BODY","tag")
        recv.poll.assert_called_once_with(mod.PHASE_TIMEOUTS["test"])
        sig.assert_called_once_with(proc.pid,mod.signal.SIGINT)
        recv.close.assert_called()
        proc.close.assert_called_once()

    def test_watchdog_escalates_if_worker_stuck(self):
        proc=unittest.mock.MagicMock()
        proc.is_alive.side_effect=[True,True,True,False]
        with patch.object(mod.os,"kill"):
            mod.stop_worker(proc)
        proc.terminate.assert_called_once()
        proc.kill.assert_called_once()

    def test_watchdog_rejects_failed_worker_payload(self):
        ctx=unittest.mock.MagicMock()
        recv,send=unittest.mock.MagicMock(),unittest.mock.MagicMock()
        ctx.Pipe.return_value=(recv,send)
        recv.poll.return_value=True
        recv.recv.return_value=(False,None)
        proc=ctx.Process.return_value
        proc.exitcode=0
        proc.is_alive.return_value=False
        with patch.object(mod.multiprocessing,"get_context",return_value=ctx):
            with self.assertRaisesRegex(mod.SafetyError,"phase failed"):
                mod.supervise_phase("before",None,"tag")


    def fake_driver(self, tls=True, settings=None):
        from types import ModuleType
        driver=ModuleType("psycopg")
        conninfo=ModuleType("psycopg.conninfo")
        conninfo.conninfo_to_dict=lambda _:{"host":mod.DIRECT_HOST,"port":"5432",
            "dbname":"postgres","user":"postgres","sslmode":"verify-full"}
        conn=SimpleNamespace(autocommit=True,closed=False,
             info=SimpleNamespace(host=mod.DIRECT_HOST,dbname="postgres",user="postgres",
                                   port=5432,transaction_status=0),
             pgconn=SimpleNamespace(ssl_in_use=tls))
        def close():
            conn.closed=True
        conn.close=close
        if settings is None:
            settings=("35s","3s","45s","tag","UTC","ISO, YMD","pg_catalog","off")
        conn.execute=unittest.mock.Mock(return_value=SimpleNamespace(fetchone=lambda:settings))
        driver.connect=unittest.mock.Mock(return_value=conn)
        return driver,conninfo,conn

    def test_live_connect_fixed_settings(self):
        driver,conninfo,conn=self.fake_driver()
        with patch.dict(mod.sys.modules,{"psycopg":driver,"psycopg.conninfo":conninfo}), patch.dict(
                mod.os.environ,{"HG_DEV_ROLLBACK_DSN":"dummy"},clear=True),patch.object(mod,"verify_runtime"):
            self.assertIs(mod.connect_dev("tag"),conn)
        driver.connect.assert_called_once_with("dummy",autocommit=True,connect_timeout=5,
              options=mod.SESSION_OPTIONS+" -c default_transaction_read_only=off",
              application_name="tag",gssencmode="disable")

    def test_live_read_only_verifier_settings(self):
        driver,conninfo,conn=self.fake_driver(settings=("35s","3s","45s","tag","UTC","ISO, YMD","pg_catalog","on"))
        with patch.dict(mod.sys.modules,{"psycopg":driver,"psycopg.conninfo":conninfo}), patch.dict(
                mod.os.environ,{"HG_DEV_ROLLBACK_DSN":"dummy"},clear=True),patch.object(mod,"verify_runtime"):
            self.assertIs(mod.connect_dev("tag",read_only=True),conn)
        self.assertTrue(driver.connect.call_args.kwargs["options"].endswith("default_transaction_read_only=on"))

    def test_live_connect_rejects_non_tls_and_closes(self):
        driver,conninfo,conn=self.fake_driver(tls=False)
        with patch.dict(mod.sys.modules,{"psycopg":driver,"psycopg.conninfo":conninfo}), patch.dict(
                mod.os.environ,{"HG_DEV_ROLLBACK_DSN":"dummy"},clear=True),patch.object(mod,"verify_runtime"):
            with self.assertRaisesRegex(mod.SafetyError,"TLS"):
                mod.connect_dev("tag")
        self.assertTrue(conn.closed)
        conn.execute.assert_not_called()

    def test_live_connect_runtime_mismatch_never_connects(self):
        driver,conninfo,conn=self.fake_driver()
        with patch.dict(mod.sys.modules,{"psycopg":driver,"psycopg.conninfo":conninfo}),patch.object(
                mod,"verify_runtime",side_effect=mod.SafetyError("mismatch")):
            with self.assertRaisesRegex(mod.SafetyError,"runtime"):
                mod.connect_dev("tag")
        driver.connect.assert_not_called()

    def test_live_connect_timeout_mismatch_closes(self):
        driver,conninfo,conn=self.fake_driver(settings=("0","3s","45s","tag","UTC","ISO, YMD","pg_catalog","off"))
        with patch.dict(mod.sys.modules,{"psycopg":driver,"psycopg.conninfo":conninfo}), patch.dict(
                mod.os.environ,{"HG_DEV_ROLLBACK_DSN":"dummy"},clear=True),patch.object(mod,"verify_runtime"):
            with self.assertRaisesRegex(mod.SafetyError,"session settings"):
                mod.connect_dev("tag")
        self.assertTrue(conn.closed)

    def test_live_connect_inherited_override_blocks(self):
        driver,conninfo,conn=self.fake_driver()
        with patch.dict(mod.sys.modules,{"psycopg":driver,"psycopg.conninfo":conninfo}), patch.dict(
                mod.os.environ,{"HG_DEV_ROLLBACK_DSN":"dummy","PGHOSTADDR":"x"},clear=True),patch.object(
                mod,"verify_runtime"):
            with self.assertRaisesRegex(mod.SafetyError,"Inherited"):
                mod.connect_dev("tag")
        driver.connect.assert_not_called()

if __name__=="__main__":
    unittest.main()
