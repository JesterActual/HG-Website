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
        if sql in ('BEGIN','BEGIN ISOLATION LEVEL REPEATABLE READ'):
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
            if sql==mod.SNAPSHOT_SQL:
                return SimpleNamespace(fetchall=lambda:[(rows,acl)])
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
        def fake_phase(kind, body, tag, expected=None, *, identities):
            if kind=="test":
                identities["mutation"]=(42,"2026-12-25T12:00:00+00:00",tag)
                return 29
            return snap
        with patch.object(mod,"supervise_phase",side_effect=fake_phase) as phase:
            self.assertEqual(mod.execute_dev("TEST BODY","b"*64),29)
        self.assertEqual([c.args[0] for c in phase.call_args_list],["before","test","after"])
        self.assertIsNone(phase.call_args_list[0].args[1])
        self.assertEqual(phase.call_args_list[1].args[3],snap)
        self.assertIsNone(phase.call_args_list[2].args[1])
        self.assertIn("mutation",phase.call_args_list[2].kwargs["identities"])

    def test_independent_preflight_failure_blocks_test(self):
        with patch.object(mod,"supervise_phase",side_effect=mod.SafetyError("blocked")) as phase:
            with self.assertRaises(mod.SafetyError):
                mod.execute_dev("TEST BODY","b"*64)
        self.assertEqual(phase.call_count,1)

    def test_independent_postcheck_on_test_failure(self):
        for error in (mod.SafetyError("timeout"), KeyboardInterrupt(),
                      mod.VerifiedSessionFailure("body_division_by_zero"), mod.WorkerTimeout("timed out")):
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
        conn=SimpleNamespace(closed=False,info=SimpleNamespace(transaction_status=0))
        conn.execute=lambda *args:SimpleNamespace(fetchone=lambda:(1,))
        def close():
            conn.closed=True
        conn.close=close
        with patch.object(mod,"connect_dev",return_value=conn), self.assertRaisesRegex(
                mod.SafetyError,"Mutation backend still present"):
            mod.phase_work("before",None,"tag",None)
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
        parent,child=unittest.mock.MagicMock(),unittest.mock.MagicMock()
        proc=ctx.Process.return_value
        proc.is_alive.side_effect=[True,False,False,False,False]
        with patch.object(mod.multiprocessing,"get_context",return_value=ctx), patch.object(
                mod.socket,"socketpair",return_value=(parent,child)), patch.object(
                mod,"send_packet"), patch.object(mod,"recv_packet",side_effect=TimeoutError), patch.object(
                mod.os,"kill") as sig, self.assertRaisesRegex(mod.SafetyError,"timed out"):
            mod.supervise_phase("test","TEST BODY","tag",identities={})
        sig.assert_called_once_with(proc.pid,mod.signal.SIGINT)
        parent.close.assert_called()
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
        parent,child=unittest.mock.MagicMock(),unittest.mock.MagicMock()
        proc=ctx.Process.return_value
        proc.exitcode=0
        proc.is_alive.return_value=False
        with patch.object(mod.multiprocessing,"get_context",return_value=ctx),patch.object(
                mod.socket,"socketpair",return_value=(parent,child)),patch.object(
                mod,"send_packet"),patch.object(mod,"recv_packet",return_value={"kind":"failure"}):
            with self.assertRaisesRegex(mod.SafetyError,"phase failed"):
                mod.supervise_phase("before",None,"tag")

    def test_partial_start_interrupt_never_sends_start(self):
        ctx=unittest.mock.MagicMock()
        parent,child=unittest.mock.MagicMock(),unittest.mock.MagicMock()
        proc=ctx.Process.return_value
        proc.pid=123
        proc.start.side_effect=KeyboardInterrupt
        proc.is_alive.return_value=False
        with patch.object(mod.multiprocessing,"get_context",return_value=ctx),patch.object(
                mod.socket,"socketpair",return_value=(parent,child)),patch.object(
                mod,"send_packet") as send,patch.object(mod,"stop_worker") as stop:
            with self.assertRaises(KeyboardInterrupt):
                mod.supervise_phase("test","TEST BODY","tag",identities={})
        send.assert_not_called()
        stop.assert_called_once_with(proc)
        parent.close.assert_called_once()

    def test_child_missing_start_cannot_call_connector(self):
        channel=unittest.mock.MagicMock()
        with patch.object(mod,"recv_packet",side_effect=TimeoutError),patch.object(
                mod,"send_packet") as send:
            work=unittest.mock.Mock()
            mod.phase_worker(channel,"test","TEST BODY","tag",None,None,work=work)
        work.assert_not_called()
        self.assertEqual(send.call_args.args[1],{"kind":"failure"})
        channel.close.assert_called_once()

    def test_child_missing_mutation_ack_never_executes_body(self):
        channel=unittest.mock.MagicMock()
        actions=[]
        def work(phase,body,tag,expected,*,identity,authorize):
            actions.append("connected")
            authorize((42,"2026-12-25T12:00:00+00:00",tag))
            actions.append("mutation")
        with patch.object(mod,"recv_packet",side_effect=[{"kind":"start"},TimeoutError]),patch.object(
                mod,"send_packet"):
            mod.phase_worker(channel,"test","TEST BODY","tag",None,None,work=work)
        self.assertEqual(actions,["connected"])

    def test_parent_retains_identity_before_mutation_ack(self):
        ctx=unittest.mock.MagicMock()
        parent,child=unittest.mock.MagicMock(),unittest.mock.MagicMock()
        proc=ctx.Process.return_value
        proc.exitcode=0
        proc.is_alive.return_value=False
        ids={}
        identity=(42,"2026-12-25T12:00:00+00:00","tag")
        def send(_channel,msg,_deadline):
            if msg["kind"]=="mutate":
                self.assertEqual(ids["mutation"],identity)
        with patch.object(mod.multiprocessing,"get_context",return_value=ctx),patch.object(
                mod.socket,"socketpair",return_value=(parent,child)),patch.object(
                mod,"send_packet",side_effect=send),patch.object(mod,"recv_packet",side_effect=[
                    {"kind":"ready","identity":identity},{"kind":"result","value":29}]):
            self.assertEqual(mod.supervise_phase("test","TEST BODY","tag",identities=ids),29)

    def test_parent_malformed_identity_never_releases_mutation(self):
        ctx=unittest.mock.MagicMock()
        parent,child=unittest.mock.MagicMock(),unittest.mock.MagicMock()
        proc=ctx.Process.return_value
        proc.is_alive.return_value=False
        with patch.object(mod.multiprocessing,"get_context",return_value=ctx),patch.object(
                mod.socket,"socketpair",return_value=(parent,child)),patch.object(
                mod,"send_packet") as send,patch.object(mod,"recv_packet",return_value={
                    "kind":"ready","identity":[42,"invalid","tag"]}):
            with self.assertRaises(mod.SafetyError):
                mod.supervise_phase("test","TEST BODY","tag",identities={})
        self.assertEqual([c.args[1]["kind"] for c in send.call_args_list],["start"])

    def test_rollback_after_drift_at_transaction_entry(self):
        conn=FakeConnection()
        with self.assertRaisesRegex(mod.SafetyError,"Test failure"):
            mod.run_session(conn,"TEST BODY",transaction_reader=lambda _:(99,)*7)
        self.assertIn("BEGIN ISOLATION LEVEL REPEATABLE READ",conn.calls)
        self.assertNotIn("TEST BODY",conn.calls)
        self.assertIn("ROLLBACK",conn.calls)
        self.assertTrue(conn.closed)

    def test_transaction_snapshot_matches_and_uses_repeatable_read(self):
        conn=FakeConnection()
        def reader(c):
            self.assertEqual(c.info.transaction_status,2)
            return (10,)*7
        self.assertEqual(mod.run_session(conn,"TEST BODY",transaction_reader=reader),29)
        self.assertIn("BEGIN ISOLATION LEVEL REPEATABLE READ",conn.calls)

    def test_single_coherent_snapshot_query(self):
        conn=self.snapshot_connection()
        conn.execute=unittest.mock.Mock(wraps=conn.execute)
        mod.read_snapshot(conn)
        conn.execute.assert_called_once_with(mod.SNAPSHOT_SQL)

    def test_backend_absence_uses_pid_and_start_even_if_tag_changes(self):
        identity=(42,"2026-12-25T12:00:00+00:00","tag")
        conn=SimpleNamespace(info=SimpleNamespace(transaction_status=0))
        conn.execute=unittest.mock.Mock(return_value=SimpleNamespace(fetchone=lambda:(1,)))
        with self.assertRaisesRegex(mod.SafetyError,"backend still present"):
            mod.check_backend_absence(conn,"tag",identity)
        conn.execute.assert_called_once_with(mod.ACTIVE_TEST_SQL,("tag",42,identity[1]))

    def test_backend_identity_matches_libpq_pid_and_tag(self):
        from datetime import datetime,timezone
        conn=SimpleNamespace(info=SimpleNamespace(transaction_status=0,backend_pid=42))
        conn.execute=lambda _sql:SimpleNamespace(fetchall=lambda:[(42,datetime(2026,12,25,tzinfo=timezone.utc),"tag")])
        self.assertEqual(mod.read_backend_identity(conn,"tag"),(42,"2026-12-25T00:00:00+00:00","tag"))
        conn.info.backend_pid=99
        with self.assertRaisesRegex(mod.SafetyError,"identity mismatch"):
            mod.read_backend_identity(conn,"tag")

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
                mod.os.environ,{"HG_DEV_ROLLBACK_DSN":"dummy"},clear=True),patch.object(mod,"verify_runtime_lock"),patch.object(mod,"verify_runtime"):
            self.assertIs(mod.connect_dev("tag"),conn)
        driver.connect.assert_called_once_with("dummy",autocommit=True,connect_timeout=5,
              options=mod.SESSION_OPTIONS+" -c default_transaction_read_only=off",
              application_name="tag",gssencmode="disable")

    def test_live_read_only_verifier_settings(self):
        driver,conninfo,conn=self.fake_driver(settings=("35s","3s","45s","tag","UTC","ISO, YMD","pg_catalog","on"))
        with patch.dict(mod.sys.modules,{"psycopg":driver,"psycopg.conninfo":conninfo}), patch.dict(
                mod.os.environ,{"HG_DEV_ROLLBACK_DSN":"dummy"},clear=True),patch.object(mod,"verify_runtime_lock"),patch.object(mod,"verify_runtime"):
            self.assertIs(mod.connect_dev("tag",read_only=True),conn)
        self.assertTrue(driver.connect.call_args.kwargs["options"].endswith("default_transaction_read_only=on"))

    def test_live_connect_rejects_non_tls_and_closes(self):
        driver,conninfo,conn=self.fake_driver(tls=False)
        with patch.dict(mod.sys.modules,{"psycopg":driver,"psycopg.conninfo":conninfo}), patch.dict(
                mod.os.environ,{"HG_DEV_ROLLBACK_DSN":"dummy"},clear=True),patch.object(mod,"verify_runtime_lock"),patch.object(mod,"verify_runtime"):
            with self.assertRaisesRegex(mod.SafetyError,"TLS"):
                mod.connect_dev("tag")
        self.assertTrue(conn.closed)
        conn.execute.assert_not_called()

    def test_live_connect_runtime_mismatch_never_connects(self):
        driver,conninfo,conn=self.fake_driver()
        with patch.dict(mod.sys.modules,{"psycopg":driver,"psycopg.conninfo":conninfo}),patch.object(
                mod,"verify_runtime_lock"),patch.object(mod,"verify_runtime",side_effect=mod.SafetyError("mismatch")):
            with self.assertRaisesRegex(mod.SafetyError,"runtime"):
                mod.connect_dev("tag")
        driver.connect.assert_not_called()

    def test_live_connect_timeout_mismatch_closes(self):
        driver,conninfo,conn=self.fake_driver(settings=("0","3s","45s","tag","UTC","ISO, YMD","pg_catalog","off"))
        with patch.dict(mod.sys.modules,{"psycopg":driver,"psycopg.conninfo":conninfo}), patch.dict(
                mod.os.environ,{"HG_DEV_ROLLBACK_DSN":"dummy"},clear=True),patch.object(mod,"verify_runtime_lock"),patch.object(mod,"verify_runtime"):
            with self.assertRaisesRegex(mod.SafetyError,"session settings"):
                mod.connect_dev("tag")
        self.assertTrue(conn.closed)

    def test_live_connect_inherited_override_blocks(self):
        driver,conninfo,conn=self.fake_driver()
        with patch.dict(mod.sys.modules,{"psycopg":driver,"psycopg.conninfo":conninfo}), patch.dict(
                mod.os.environ,{"HG_DEV_ROLLBACK_DSN":"dummy","PGHOSTADDR":"x"},clear=True),patch.object(mod,"verify_runtime_lock"),patch.object(
                mod,"verify_runtime"):
            with self.assertRaisesRegex(mod.SafetyError,"Inherited"):
                mod.connect_dev("tag")
        driver.connect.assert_not_called()


    def test_reviewed_runtime_lock_exact(self):
        with patch.object(mod,"RUNTIME_LOCK_PATH",Path(__file__).with_name("requirements-live.lock")):
            mod.verify_runtime_lock()

    def test_reviewed_runtime_lock_drift(self):
        with TemporaryDirectory() as directory:
            path=Path(directory)/"requirements-live.lock"
            path.write_text("modified")
            with patch.object(mod,"RUNTIME_LOCK_PATH",path), self.assertRaisesRegex(
                    mod.SafetyError,"lock differs"):
                mod.verify_runtime_lock()


    def test_runtime_recipe_uses_verified_lock_and_immutable_image(self):
        recipe=Path(__file__).with_name("Dockerfile.review-runtime").read_text()
        self.assertIn("FROM python@sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7",recipe)
        self.assertIn(mod.RUNTIME_LOCK_SHA256,recipe)
        self.assertIn("--only-binary=:all: --require-hashes",recipe)
        self.assertIn("python -m pip check",recipe)
        self.assertIn("USER 65534:65534",recipe)

    def test_runtime_recipe_precreates_root_owned_traversable_directory(self):
        recipe = Path(__file__).with_name("Dockerfile.review-runtime").read_text()
        instructions = [line for line in recipe.splitlines()
                        if line and not line.startswith("#")]
        create = "RUN install -d -o 0 -g 0 -m 0755 /opt/hg-reviewed-runtime"
        copy = "COPY --chown=0:0 --chmod=0444 requirements-live.lock " + str(mod.RUNTIME_LOCK_PATH)
        self.assertLess(instructions.index(create), instructions.index(copy))
        self.assertLess(instructions.index(copy), instructions.index("USER 65534:65534"))

    def test_runtime_recipe_final_gate_checks_unprivileged_access_and_hash(self):
        recipe = Path(__file__).with_name("Dockerfile.review-runtime").read_text()
        # Static recipe check only: never build or invoke any RUN instruction.
        instructions = [line for line in recipe.splitlines()
                        if line and not line.startswith("#")]
        user = instructions.index("USER 65534:65534")
        gate_lines = instructions[user + 1:]
        lock = str(mod.RUNTIME_LOCK_PATH)
        expected = [
            """RUN test "$(id -u):$(id -g)" = '65534:65534'""",
            '&& test -x /opt && test ! -w /opt',
            """&& test "$(stat -c '%u:%g:%a' /opt/hg-reviewed-runtime)" = '0:0:755'""",
            '&& test -x /opt/hg-reviewed-runtime && test ! -w /opt/hg-reviewed-runtime',
            f"""&& test "$(stat -c '%u:%g:%a' {lock})" = '0:0:444'""",
            f'&& test -r {lock}',
            f'&& test ! -w {lock}',
            f"&& printf '%s  %s\\n' '{mod.RUNTIME_LOCK_SHA256}' {lock} | sha256sum -c -",
        ]
        # Check that continuation lines really belong to one fail-closed RUN.
        self.assertTrue(all(line.endswith(" \\") for line in gate_lines[:-1]))
        self.assertEqual([line.removesuffix(" \\").strip() for line in gate_lines], expected)
        self.assertEqual(recipe.count(mod.RUNTIME_LOCK_SHA256), 2)

    def assert_lock_read_error(self, error, expected):
        with patch.object(mod.Path, "read_bytes", side_effect=error):
            with self.assertRaises(mod.SafetyError) as caught:
                mod.verify_runtime_lock()
        self.assertEqual(str(caught.exception), expected)
        self.assertTrue(caught.exception.__suppress_context__)

    def test_runtime_lock_missing_diagnostic(self):
        self.assert_lock_read_error(FileNotFoundError("private path"), "Reviewed runtime lock missing")

    def test_runtime_lock_permission_diagnostic(self):
        self.assert_lock_read_error(PermissionError("private path"), "Reviewed runtime lock access denied")

    def test_runtime_lock_other_io_diagnostic(self):
        self.assert_lock_read_error(OSError("private system detail"), "Reviewed runtime lock read failed")

    def test_missing_lock_blocks_before_driver_import(self):
        with TemporaryDirectory() as directory, patch.object(
                mod,"RUNTIME_LOCK_PATH",Path(directory)/"missing"), patch.object(
                mod,"verify_runtime") as verify, patch(
                "builtins.__import__", side_effect=AssertionError("driver import forbidden")) as importer:
            with self.assertRaisesRegex(mod.SafetyError,"Reviewed runtime lock missing"):
                mod.connect_dev("tag")
        verify.assert_not_called()
        importer.assert_not_called()

    def test_runtime_lock_failures_block_driver_and_connection(self):
        driver, conninfo, conn = self.fake_driver()
        for error, message in (
                (PermissionError("private path"), "Reviewed runtime lock access denied"),
                (OSError("private system detail"), "Reviewed runtime lock read failed"),
                (None, "Reviewed runtime lock differs")):
            with self.subTest(message=message), patch.dict(
                    mod.sys.modules, {"psycopg": driver, "psycopg.conninfo": conninfo}), patch.object(
                    mod.Path, "read_bytes", side_effect=error, return_value=b"modified"), patch.object(
                    mod, "verify_runtime") as verify:
                with self.assertRaises(mod.SafetyError) as caught:
                    mod.connect_dev("tag")
                self.assertEqual(str(caught.exception), message)
                verify.assert_not_called()
        driver.connect.assert_not_called()
        conn.execute.assert_not_called()


class VerifiedFailureTests(unittest.TestCase):
    class SimulatedDivisionError(RuntimeError):
        sqlstate = "22012"

    def division_connection(self, state=3, **options):
        conn = FakeConnection(**options)
        original = conn.execute
        def execute(sql, **kwargs):
            if sql == "TEST BODY":
                conn.calls.append(sql)
                conn.info.transaction_status = state
                raise self.SimulatedDivisionError("secret simulated driver detail")
            return original(sql, **kwargs)
        conn.execute = execute
        return conn

    def test_verified_division_requires_rollback_and_closure(self):
        conn = self.division_connection()
        with self.assertRaises(mod.VerifiedSessionFailure) as failure:
            mod.run_session(conn, "TEST BODY")
        self.assertEqual(failure.exception.code, "body_division_by_zero")
        self.assertNotIn("secret", str(failure.exception))
        self.assertEqual(conn.calls.count("ROLLBACK"), 1)
        self.assertEqual(conn.info.transaction_status, 0)
        self.assertTrue(conn.closed)

    def test_unrelated_body_error_not_verified(self):
        conn = FakeConnection(fail_on_body=True)
        with self.assertRaises(mod.SafetyError) as failure:
            mod.run_session(conn, "TEST BODY")
        self.assertNotIsInstance(failure.exception, mod.VerifiedSessionFailure)

    def test_division_without_aborted_transaction_not_verified(self):
        conn = self.division_connection(state=0)
        with self.assertRaises(mod.SafetyError) as failure:
            mod.run_session(conn, "TEST BODY")
        self.assertNotIsInstance(failure.exception, mod.VerifiedSessionFailure)

    def test_division_from_preflight_not_verified(self):
        conn = FakeConnection()
        def fail(_):
            raise self.SimulatedDivisionError("unrelated")
        with self.assertRaises(mod.SafetyError) as failure:
            mod.run_session(conn, "TEST BODY", baseline_reader=fail)
        self.assertNotIsInstance(failure.exception, mod.VerifiedSessionFailure)
        self.assertNotIn("BEGIN", conn.calls)

    def test_cleanup_or_content_uncertainty_revokes_verified_failure(self):
        for conn in (self.division_connection(fail_on_rollback=True),
                     self.division_connection(altered_baseline=True), self.division_connection()):
            if not conn.fail_on_rollback and not conn.altered_baseline:
                conn.close = lambda: None
            with self.subTest(conn=conn), self.assertRaises(mod.SafetyError) as failure:
                mod.run_session(conn, "TEST BODY")
            self.assertNotIsInstance(failure.exception, mod.VerifiedSessionFailure)

    def test_summary_failure_categories_are_distinct(self):
        cases = [([ResultSet(SUMMARY_COLUMNS, [(29,28,1)])], "summary_failed"),
                 ([ResultSet(("other",), [(1,)])], "summary_missing"),
                 ([ResultSet(SUMMARY_COLUMNS, [(29,29,0)])] * 2, "summary_duplicate")]
        for sets, code in cases:
            conn = MultiResultConnection(sets)
            with self.subTest(code=code), self.assertRaises(mod.VerifiedSessionFailure) as failure:
                mod.run_session(conn, "TEST BODY")
            self.assertEqual(failure.exception.code, code)
            self.assertTrue(conn.closed)

    def test_boundary_failure_withheld_and_acknowledged(self):
        conn = FakeConnection()
        with self.assertRaises(mod.VerifiedSessionFailure) as failure:
            mod.run_session(conn, "TEST BODY", transaction_reader=lambda c: (99,)*7)
        self.assertEqual(failure.exception.code, "transaction_entry_drift")
        self.assertNotIn("TEST BODY", conn.calls)
        self.assertIn("ROLLBACK", conn.calls)
        self.assertTrue(conn.closed)

    def test_unallowlisted_failure_code_rejected(self):
        with self.assertRaises(mod.SafetyError):
            mod.VerifiedSessionFailure("unreviewed raw diagnostic")

    def test_generic_worker_failure_has_no_verified_category(self):
        channel = unittest.mock.MagicMock()
        with patch.object(mod, "recv_packet", return_value={"kind":"start"}), patch.object(
                mod, "send_packet") as send:
            mod.phase_worker(channel, "test", "TEST BODY", "tag", None, None,
                work=unittest.mock.Mock(side_effect=mod.SafetyError("secret detail")))
        self.assertEqual(send.call_args.args[1], {"kind":"failure"})

    def test_parent_rejects_malformed_or_unallowlisted_failure_packets(self):
        for msg in ({"kind":"failure","verified_code":"unknown"},
                    {"kind":"failure","verified_code":["summary_failed"]},
                    {"kind":"failure","verified_code":"summary_failed","raw":"detail"}):
            ctx = unittest.mock.MagicMock()
            ctx.Process.return_value.is_alive.return_value = False
            with self.subTest(msg=msg), patch.object(mod.multiprocessing,"get_context",return_value=ctx), patch.object(
                    mod.socket,"socketpair",return_value=(unittest.mock.MagicMock(),unittest.mock.MagicMock())), patch.object(
                    mod,"send_packet"), patch.object(mod,"recv_packet", side_effect=[
                    {"kind":"ready","identity":[42,"2026-12-25T12:00:00+00:00","tag"]},msg]):
                with self.assertRaises(mod.SafetyError) as failure:
                    mod.supervise_phase("test", "TEST BODY", "tag", identities={})
                self.assertNotIsInstance(failure.exception, mod.VerifiedSessionFailure)


class BackendPollingTests(unittest.TestCase):
    identity = (42, "2026-12-25T12:00:00+00:00", "tag")

    def connection(self, rows):
        conn = SimpleNamespace(info=SimpleNamespace(transaction_status=0))
        conn.execute = unittest.mock.Mock(side_effect=[SimpleNamespace(fetchone=lambda r=r:r) for r in rows])
        return conn

    def test_positive_then_absent_uses_fresh_queries(self):
        conn = self.connection([(1,), (1,), (0,)])
        with patch.object(mod.time, "sleep") as wait:
            mod.check_backend_absence(conn, "tag", self.identity, wait_for_exit=True)
        self.assertEqual(conn.execute.call_count, 3)
        self.assertEqual(wait.call_count, 2)
        for call in conn.execute.call_args_list:
            self.assertEqual(call.args, (mod.ACTIVE_TEST_SQL, ("tag",42,self.identity[1])))

    def test_persistent_backend_expires_without_retry_after_deadline(self):
        conn = self.connection([(1,), (1,)])
        clock = [0.0]
        def sleep(seconds):
            clock[0] += seconds
        with patch.object(mod,"BACKEND_EXIT_WAIT",0.5), patch.object(mod.time,"monotonic",side_effect=lambda:clock[0]), patch.object(mod.time,"sleep",side_effect=sleep):
            with self.assertRaisesRegex(mod.SafetyError,"deadline exceeded"):
                mod.check_backend_absence(conn,"tag",self.identity,wait_for_exit=True)
        self.assertEqual(conn.execute.call_count,2)

    def test_late_zero_does_not_certify_absence(self):
        conn = self.connection([(0,)])
        with patch.object(mod.time,"monotonic",side_effect=[0,0,mod.BACKEND_EXIT_WAIT+1]):
            with self.assertRaisesRegex(mod.SafetyError,"deadline exceeded"):
                mod.check_backend_absence(conn,"tag",self.identity,wait_for_exit=True)

    def test_malformed_observation_and_query_error_never_retry(self):
        for row in (None, (False,), (-1,), (1,2)):
            conn = self.connection([row])
            with self.subTest(row=row), self.assertRaisesRegex(mod.SafetyError,"Invalid backend absence"):
                mod.check_backend_absence(conn,"tag",self.identity,wait_for_exit=True)
            self.assertEqual(conn.execute.call_count,1)
        conn = self.connection([])
        conn.execute.side_effect = RuntimeError("simulated query failure")
        with self.assertRaises(RuntimeError):
            mod.check_backend_absence(conn,"tag",self.identity,wait_for_exit=True)
        self.assertEqual(conn.execute.call_count,1)

    def test_nonidle_observation_is_not_retried(self):
        conn = self.connection([(1,)])
        conn.info.transaction_status = 2
        with self.assertRaisesRegex(mod.SafetyError,"transaction state"):
            mod.check_backend_absence(conn,"tag",self.identity,wait_for_exit=True)
        conn.execute.assert_not_called()


# Pure IPC/process tests. These entry points never import Psycopg or connect
# to any database; only private AF_UNIX socketpairs and synthetic messages.
def no_database_phase(phase, body, tag, expected, *, identity, authorize):
    if phase == "test":
        authorize((42,"2026-12-25T12:00:00+00:00",tag))
        return 29
    return ("synthetic",identity)


def no_database_worker(channel, phase, body, tag, expected, identity):
    mod.phase_worker(channel,phase,body,tag,expected,identity,work=no_database_phase)


def no_database_verified_failure_worker(channel, phase, body, tag, expected, identity):
    def work(kind, body, tag, baseline, *, identity, authorize):
        authorize((42,"2026-12-25T12:00:00+00:00",tag))
        return mod.run_session(FakeConnection(failed_count=True), "TEST BODY")
    mod.phase_worker(channel,phase,body,tag,expected,identity,work=work)


def stalled_no_database_worker(channel, phase, body, tag, expected, identity):
    # A disposable process, not a query/DB session. Survive INT/TERM to verify
    # the final kill branch and prove the child is reaped.
    mod.signal.signal(mod.signal.SIGINT,mod.signal.SIG_IGN)
    mod.signal.signal(mod.signal.SIGTERM,mod.signal.SIG_IGN)
    try:
        mod.recv_packet(channel,mod.time.monotonic()+5)
        mod.time.sleep(30)
    finally:
        channel.close()


class ProcessProtocolTests(unittest.TestCase):
    def test_real_spawn_verified_failure_category_and_reaping_no_database(self):
        children = {p.pid for p in mod.multiprocessing.active_children()}
        ids = {}
        with self.assertRaises(mod.VerifiedSessionFailure) as failure:
            mod.supervise_phase("test","not SQL","ipc-tag",identities=ids,
                worker_entry=no_database_verified_failure_worker)
        self.assertEqual(failure.exception.code,"summary_failed")
        self.assertIn("mutation",ids)
        self.assertEqual({p.pid for p in mod.multiprocessing.active_children()},children)

    def test_real_spawn_start_identity_mutate_result_no_database(self):
        identities={}
        before=mod.supervise_phase("before",None,"ipc-tag",identities=identities,
                                   worker_entry=no_database_worker)
        self.assertEqual(before,("synthetic",None))
        self.assertEqual(mod.supervise_phase("test","not SQL","ipc-tag",before,
            identities=identities,worker_entry=no_database_worker),29)
        self.assertEqual(identities["mutation"],(42,"2026-12-25T12:00:00+00:00","ipc-tag"))
        after=mod.supervise_phase("after",None,"ipc-tag",identities=identities,
                                  worker_entry=no_database_worker)
        self.assertEqual(after,("synthetic",identities["mutation"]))

    def test_real_spawn_wrong_start_rejected(self):
        parent,child=mod.socket.socketpair(mod.socket.AF_UNIX,mod.socket.SOCK_SEQPACKET)
        proc=mod.multiprocessing.get_context("spawn").Process(target=no_database_worker,
            args=(child,"test","not SQL","ipc-tag",None,None))
        try:
            proc.start()
            child.close()
            deadline=mod.time.monotonic()+5
            mod.send_packet(parent,{"kind":"abort"},deadline)
            self.assertEqual(mod.recv_packet(parent,deadline),{"kind":"failure"})
            proc.join(5)
            self.assertEqual(proc.exitcode,0)
        finally:
            parent.close()
            child.close()
            mod.stop_worker(proc)
            proc.close()

    def test_real_spawn_mutation_not_released(self):
        parent,child=mod.socket.socketpair(mod.socket.AF_UNIX,mod.socket.SOCK_SEQPACKET)
        proc=mod.multiprocessing.get_context("spawn").Process(target=no_database_worker,
            args=(child,"test","not SQL","ipc-tag",None,None))
        try:
            proc.start()
            child.close()
            deadline=mod.time.monotonic()+5
            mod.send_packet(parent,{"kind":"start"},deadline)
            self.assertEqual(mod.recv_packet(parent,deadline),{"kind":"ready",
                "identity":[42,"2026-12-25T12:00:00+00:00","ipc-tag"]})
            mod.send_packet(parent,{"kind":"abort"},deadline)
            self.assertEqual(mod.recv_packet(parent,deadline),{"kind":"failure"})
            proc.join(5)
            self.assertEqual(proc.exitcode,0)
        finally:
            parent.close()
            child.close()
            mod.stop_worker(proc)
            proc.close()

    def test_real_spawn_timeout_reaps_disposable_worker(self):
        before={p.pid for p in mod.multiprocessing.active_children()}
        with patch.dict(mod.PHASE_TIMEOUTS,{"before":2}),patch.object(mod,"STOP_GRACE",0.2):
            with self.assertRaisesRegex(mod.SafetyError,"timed out"):
                mod.supervise_phase("before",None,"ipc-tag",worker_entry=stalled_no_database_worker)
        self.assertEqual({p.pid for p in mod.multiprocessing.active_children()},before)

    def test_packet_message_limit_and_invalid_json(self):
        parent,child=mod.socket.socketpair(mod.socket.AF_UNIX,mod.socket.SOCK_SEQPACKET)
        try:
            deadline=mod.time.monotonic()+2
            with self.assertRaisesRegex(mod.SafetyError,"size"):
                mod.send_packet(parent,{"kind":"x","value":"x"*mod.MAX_PACKET},deadline)
            child.send(b'not json')
            with self.assertRaises(ValueError):
                mod.recv_packet(parent,deadline)
        finally:
            parent.close()
            child.close()


if __name__=="__main__":
    unittest.main()
