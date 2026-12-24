import unittest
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
    def execute(self, sql, **kwargs):
        self.calls.append(sql)
        if sql == 'ROLLBACK' and self.fail_on_rollback:
            raise RuntimeError('network interrupted')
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

if __name__=='__main__': unittest.main()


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
