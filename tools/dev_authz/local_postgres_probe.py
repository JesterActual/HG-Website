"""Disposable local-only probe. No authorization SQL or Supabase connection."""
from functools import partial
import multiprocessing
import os
import signal
import socket
import time
from unittest.mock import patch
import uuid
import psycopg
from psycopg import pq
import dev_authz_rollback_runner as runner

SOCKET = "/probe-socket"
BASELINE = "SELECT count(*), 0, 0, 0, 0, 0, 0 FROM public.probe_rows"
SUCCESS = """
INSERT INTO public.probe_rows VALUES (2);
SELECT 'unrelated' AS other;
SELECT 29 AS test_count, 29 AS passed, 0 AS failed;
UPDATE public.probe_rows SET id = 3 WHERE id = 2;
"""
FAILURE = """
INSERT INTO public.probe_rows VALUES (2);
SELECT 1 / 0;
"""
BAD_SUMMARY = """
INSERT INTO public.probe_rows VALUES (2);
SELECT 29 AS test_count, 28 AS passed, 1 AS failed;
"""
MISSING_SUMMARY = """
INSERT INTO public.probe_rows VALUES (2);
SELECT 1 AS unrelated;
"""
DUPLICATE_SUMMARY = """
INSERT INTO public.probe_rows VALUES (2);
SELECT 29 AS test_count, 29 AS passed, 0 AS failed;
SELECT 29 AS test_count, 29 AS passed, 0 AS failed;
"""
# Watchdog-only fixture: the worker waits while this one synthetic write is
# still uncommitted. It never submits the real authorization artifact.
WATCHDOG_BODY = "INSERT INTO public.probe_rows VALUES (2)"
WATCHDOG_MARKER = b"synthetic-write-in-transaction"

# Reuse the live query construction/validation against unrelated, disposable
# tables and a trivial dummy function. Never load the PR #52 SQL, auth schema,
# actual authorization RPC, DEV DSN or external credentials.
PROBE_TABLES = ("public.probe_rows", "public.probe_other")
PROBE_PRIVILEGE_SQL = (runner.PRIVILEGE_SQL
    .replace(runner.RPC_SIGNATURE, "public.hg_probe_dummy()")
    .replace("'anon'", "'hg_probe_anon'")
    .replace("'authenticated'", "'hg_probe_authenticated'"))
PROBE_SNAPSHOT_SQL = runner.make_snapshot_sql(
    runner.make_integrity_sql(PROBE_TABLES), PROBE_PRIVILEGE_SQL)


def connect(application_name="hg-local-probe", *, read_only=False):
    if any(k.startswith("PG") or k == "HG_DEV_ROLLBACK_DSN" for k in os.environ):
        raise RuntimeError("Unexpected inherited database configuration")
    runner.verify_runtime_lock()
    runner.verify_runtime(psycopg)
    mode = "on" if read_only else "off"
    conn = psycopg.connect(host=SOCKET, port=5432, dbname="probe",
                           user="probe", autocommit=True, connect_timeout=5,
                           options=runner.SESSION_OPTIONS + f" -c default_transaction_read_only={mode}",
                           application_name=application_name)
    try:
        if conn.info.host != SOCKET or conn.info.dbname != "probe" or conn.info.user != "probe":
            raise RuntimeError("Unexpected connection identity")
        if conn.execute("""SELECT inet_server_addr() IS NULL, current_database(),
          current_user, pg_catalog.current_setting('transaction_read_only')""").fetchone() != (
              True, "probe", "probe", mode):
            raise RuntimeError("Not the intended Unix-socket database/mode")
        if conn.info.server_version != 160016:
            raise RuntimeError("Unexpected PostgreSQL server version")
        runner.require_state(conn, 0)
        return conn
    except BaseException:
        conn.close()
        raise


def snapshot(conn, state=0):
    return runner.read_snapshot_for(conn, PROBE_SNAPSHOT_SQL, PROBE_TABLES, "probe", state)


def transaction_snapshot(conn):
    runner.require_state(conn, 2)
    if conn.execute("SELECT pg_catalog.current_setting('transaction_isolation')").fetchone() != ("repeatable read",):
        raise RuntimeError("Expected repeatable-read fixture transaction")
    return snapshot(conn, 2)


def independent_snapshot():
    with connect(read_only=True) as conn:
        return snapshot(conn)


def verify_rows():
    with connect(read_only=True) as conn:
        if conn.execute("SELECT id FROM public.probe_rows ORDER BY id").fetchall() != [(1,)]:
            raise AssertionError("Independent row-content verification failed")


def fixture_setup():
    with connect() as conn:
        # All writes are only to this disposable local database. The dummy
        # function has no authorization logic and is never invoked. Default
        # PUBLIC EXECUTE is revoked in the same local setup transaction.
        with conn.transaction():
            conn.execute("CREATE TABLE public.probe_rows (id integer PRIMARY KEY)")
            conn.execute("INSERT INTO public.probe_rows VALUES (1)")
            conn.execute("CREATE TABLE public.probe_other (id integer PRIMARY KEY)")
            conn.execute("INSERT INTO public.probe_other VALUES (10), (20)")
            conn.execute("CREATE ROLE hg_probe_anon NOLOGIN")
            conn.execute("CREATE ROLE hg_probe_authenticated NOLOGIN")
            conn.execute("""CREATE FUNCTION public.hg_probe_dummy() RETURNS integer
                            LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS 'SELECT 1'""")
            conn.execute("REVOKE EXECUTE ON FUNCTION public.hg_probe_dummy() FROM PUBLIC")
        print("Psycopg", psycopg.__version__, "libpq", pq.version(),
              "PostgreSQL", conn.info.server_version)


def original_scenarios():
    with patch.object(runner, "BASELINE_SQL", BASELINE):
        conn = connect()
        if runner.run_session(conn, SUCCESS) != 29 or not conn.closed:
            raise AssertionError("Successful probe did not close")
        verify_rows()
        for body, expected_code in ((FAILURE, "body_division_by_zero"),
                                    (BAD_SUMMARY, "summary_failed"),
                                    (MISSING_SUMMARY, "summary_missing"),
                                    (DUPLICATE_SUMMARY, "summary_duplicate")):
            conn = connect()
            try:
                runner.run_session(conn, body)
            except runner.VerifiedSessionFailure as exc:
                if exc.code != expected_code:
                    raise
            else:
                raise AssertionError("Failure was accepted")
            if not conn.closed:
                raise AssertionError("Connection left open")
            verify_rows()
    print("PASS: five legacy synthetic scenarios, independent row-content checks")


def probe_phase_work(phase, body, tag, expected, *, identity, authorize):
    return runner.phase_work(phase, body, tag, expected, identity=identity,
        authorize=authorize, connector=connect, snapshot_reader=snapshot,
        transaction_reader=transaction_snapshot)


def probe_worker(channel, phase, body, tag, expected, identity):
    runner.phase_worker(channel, phase, body, tag, expected, identity, work=probe_phase_work)


def supervised_fixture(body, expected_failure=None):
    tag = "hg-probe-" + uuid.uuid4().hex
    identities = {}
    before = runner.supervise_phase("before", None, tag, identities=identities, worker_entry=probe_worker)
    observed_failure = None
    try:
        result = runner.supervise_phase("test", body, tag, before,
            identities=identities, worker_entry=probe_worker)
        if result != 29 or expected_failure is not None:
            raise AssertionError("Unexpected supervised success result")
    except runner.VerifiedSessionFailure as exc:
        if exc.code != expected_failure:
            raise
        observed_failure = exc.code
    finally:
        after = runner.supervise_phase("after", None, tag, identities=identities, worker_entry=probe_worker)
        if before != after:
            raise AssertionError("Independent snapshot changed")
    if observed_failure != expected_failure or "mutation" not in identities:
        raise AssertionError("Unexpected supervised fixture result/identity")


class TraceConnection:
    """Local-only instrumentation; no raw query or connection data logged."""
    def __init__(self, conn):
        self.conn = conn
        self.body_calls = 0
        self.rollback_ack = False

    def __getattr__(self, name):
        return getattr(self.conn, name)

    def execute(self, sql, **kwargs):
        if sql == SUCCESS:
            self.body_calls += 1
        result = self.conn.execute(sql, **kwargs)
        if sql == "ROLLBACK":
            self.rollback_ack = (result.statusmessage == "ROLLBACK"
                                 and self.conn.info.transaction_status == 0)
        return result


def transaction_drift_fixture(baseline):
    """Commit a same-count change on another local connection before BEGIN."""
    trace = TraceConnection(connect())
    observations = {}

    def baseline_reader(conn):
        value = snapshot(conn)
        if "initial" not in observations:
            observations["initial"] = value
            if value != baseline:
                raise AssertionError("Unexpected initial fixture state")
            with connect() as writer:
                if writer.execute("UPDATE public.probe_other SET id=30 WHERE id=20").rowcount != 1:
                    raise AssertionError("Fixture drift update did not affect exactly one row")
                observations["updated"] = True
            observations["changed"] = independent_snapshot()
        else:
            observations["after"] = value
        return value

    def boundary_reader(conn):
        value = transaction_snapshot(conn)  # The real repeatable-read query.
        observations["boundary"] = value
        return value

    try:
        try:
            runner.run_session(trace, SUCCESS, baseline_reader=baseline_reader,
                expected_baseline=baseline, transaction_reader=boundary_reader)
        except runner.SafetyError as exc:
            # The separate committed fixture change is intentionally still
            # present after rollback. It must fail the post-baseline check.
            if str(exc) != "Baseline data differs after rollback":
                raise
        else:
            raise AssertionError("Transaction boundary mismatch accepted")
        changed = observations.get("changed")
        if (changed is None or changed == baseline or changed[1] != baseline[1]
                or tuple(x[:2] for x in changed[0]) != tuple(x[:2] for x in baseline[0])
                or observations.get("boundary") != changed
                or observations.get("after") != changed
                or trace.body_calls != 0 or not trace.rollback_ack or not trace.closed
                or independent_snapshot() != changed):
            raise AssertionError("Real drift, body withholding or rollback evidence missing")
    finally:
        # Restore only this known synthetic update, independently of the test
        # transaction; no other rows or database resources are touched.
        if not trace.closed:
            trace.close()
        if observations.get("updated"):
            with connect() as writer:
                if writer.execute("UPDATE public.probe_other SET id=20 WHERE id=30").rowcount != 1:
                    raise AssertionError("Drift fixture restoration did not affect exactly one row")
    if independent_snapshot() != baseline:
        raise AssertionError("Drift fixture restoration mismatch")
    print("PASS: real transaction-entry drift, body withheld, rollback and restoration verified")


class WatchdogConnection:
    def __init__(self, conn, evidence):
        self.conn = conn
        self.evidence = evidence

    def __getattr__(self, name):
        return getattr(self.conn, name)

    def execute(self, sql, **kwargs):
        result = self.conn.execute(sql, **kwargs)
        if sql == WATCHDOG_BODY:
            runner.require_state(self.conn, 2)
            if result.rowcount != 1 or self.conn.execute(
                    "SELECT id FROM public.probe_rows ORDER BY id").fetchall() != [(1,), (2,)]:
                raise AssertionError("Synthetic uncommitted write not observed")
            # Only this local fixture deliberately stalls/ignores soft signals.
            # The parent's normal escalation must reap it. No rollback ACK
            # is claimed on a forced kill; separate backend/data checks follow.
            signal.signal(signal.SIGINT, signal.SIG_IGN)
            signal.signal(signal.SIGTERM, signal.SIG_IGN)
            self.evidence.settimeout(1)
            if self.evidence.send(WATCHDOG_MARKER) != len(WATCHDOG_MARKER):
                raise AssertionError("Watchdog evidence incomplete")
            time.sleep(60)
            raise AssertionError("Watchdog failed to terminate synthetic worker")
        return result


def watchdog_probe_worker(channel, phase, body, tag, expected, identity, *, evidence):
    def work(kind, sql, name, baseline, *, identity, authorize):
        if kind != "test" or sql != WATCHDOG_BODY:
            raise AssertionError("Unexpected watchdog fixture phase/body")

        def connector(application_name, *, read_only):
            if read_only:
                raise AssertionError("Expected mutation fixture")
            return WatchdogConnection(connect(application_name), evidence)

        return runner.phase_work(kind, sql, name, baseline, identity=identity,
            authorize=authorize, connector=connector, snapshot_reader=snapshot,
            transaction_reader=transaction_snapshot)
    try:
        runner.phase_worker(channel, phase, body, tag, expected, identity, work=work)
    finally:
        evidence.close()


def watchdog_fixture(baseline):
    tag = "hg-probe-watchdog-" + uuid.uuid4().hex
    identities = {}
    before = runner.supervise_phase("before", None, tag, identities=identities, worker_entry=probe_worker)
    if before != baseline:
        raise AssertionError("Unexpected watchdog preflight snapshot")
    children = {p.pid for p in multiprocessing.active_children()}
    reader, writer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    expired = False
    try:
        try:
            # Only the local fixture's parent deadline is shortened; neither
            # the live CLI nor the child connection settings are overridden.
            with patch.dict(runner.PHASE_TIMEOUTS, {"test": 12}):
                runner.supervise_phase("test", WATCHDOG_BODY, tag, before,
                    identities=identities, worker_entry=partial(watchdog_probe_worker, evidence=writer))
        except runner.WorkerTimeout:
            expired = True
        finally:
            writer.close()
            after = runner.supervise_phase("after", None, tag, identities=identities, worker_entry=probe_worker)
            if after != before:
                raise AssertionError("Watchdog independent snapshot changed")
        reader.settimeout(1)
        if (not expired or "mutation" not in identities
                or {p.pid for p in multiprocessing.active_children()} != children
                or reader.recv(128) != WATCHDOG_MARKER):
            raise AssertionError("Watchdog timeout, live transaction marker or reaping evidence missing")
    finally:
        reader.close()
        writer.close()
    verify_rows()
    print("PASS: connected watchdog expired, worker reaped, backend absent and independent contents unchanged (no rollback ACK claimed)")


def expanded_scenarios():
    baseline = independent_snapshot()
    # Real same-count content drift, detected without returning records.
    with connect() as conn:
        conn.execute("UPDATE public.probe_other SET id=30 WHERE id=20")
    changed = independent_snapshot()
    if tuple((x[0], x[1]) for x in baseline[0]) != tuple((x[0], x[1]) for x in changed[0]) or changed == baseline:
        raise AssertionError("Same-count content drift not detected")
    with connect() as conn:
        conn.execute("UPDATE public.probe_other SET id=20 WHERE id=30")
    if independent_snapshot() != baseline:
        raise AssertionError("Content restoration mismatch")
    print("PASS: coherent snapshot and same-count drift")

    with connect() as conn:
        conn.execute("""CREATE OR REPLACE FUNCTION public.hg_probe_dummy() RETURNS integer
                         LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS 'SELECT 2'""")
    if independent_snapshot()[1][6] == baseline[1][6]:
        raise AssertionError("Dummy function definition fingerprint did not change")
    with connect() as conn:
        conn.execute("""CREATE OR REPLACE FUNCTION public.hg_probe_dummy() RETURNS integer
                         LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS 'SELECT 1'""")
    if independent_snapshot() != baseline:
        raise AssertionError("Dummy fingerprint/ACL restoration mismatch")
    print("PASS: dummy function fingerprint and effective EXECUTE denial")

    with connect(read_only=True) as conn:
        try:
            conn.execute("INSERT INTO public.probe_other VALUES (99)")
        except psycopg.errors.ReadOnlySqlTransaction:
            pass
        else:
            raise AssertionError("Read-only verifier accepted a write")
    if independent_snapshot() != baseline:
        raise AssertionError("Read-only verifier changed data")
    print("PASS: independent read-only verifier")

    tag = "hg-probe-identity-" + uuid.uuid4().hex
    with connect(tag) as live:
        identity = runner.read_backend_identity(live, tag)
        # Postcheck must still detect the backend after its mutable tag changes.
        live.execute("SELECT pg_catalog.set_config('application_name','hg-probe-retagged',false)")
        with connect(read_only=True) as verifier:
            try:
                runner.check_backend_absence(verifier, tag, identity)
            except runner.SafetyError as exc:
                if not str(exc).startswith("Mutation backend still present"):
                    raise
            else:
                raise AssertionError("Retagged backend escaped PID/start check")
    with connect(read_only=True) as verifier:
        runner.check_backend_absence(verifier, tag, identity, wait_for_exit=True)
    print("PASS: independent backend identity and cleanup")

    # Recheck inside the repeatable-read transaction, with independent before
    # and after sessions, and real parent START/READY/MUTATE/result protocol.
    supervised_fixture(SUCCESS)
    supervised_fixture(FAILURE, "body_division_by_zero")
    if independent_snapshot() != baseline:
        raise AssertionError("Supervised fixture left changed data or privileges")
    print("PASS: two supervised synthetic scenarios, boundary snapshot, rollback and backend cleanup")

    transaction_drift_fixture(baseline)
    watchdog_fixture(baseline)


def main():
    fixture_setup()
    original_scenarios()
    expanded_scenarios()
    print("PASS: expanded isolated synthetic regression; no authorization SQL or external database")


if __name__ == "__main__":
    main()
