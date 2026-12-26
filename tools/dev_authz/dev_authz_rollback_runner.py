"""HostileGround DEV: offline-by-default, fail-closed rollback test runner.

Prepared for review ONLY; do not execute against a database before separately approved.
This runner never issues COMMIT and requires an exact reviewed SQL file.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
from datetime import datetime, timedelta
import multiprocessing
import os
import platform
import signal
import socket
import time
import uuid
from pathlib import Path
import re
import sys

class SafetyError(RuntimeError):
    pass


# Only these fixed categories may cross the control channel. They describe
# a failed test with acknowledged ROLLBACK, IDLE, matching pre/post baseline,
# and confirmed closure, not authorization success or a successful DEV run.
VERIFIED_FAILURE_CODES = frozenset({
    "body_division_by_zero", "summary_failed", "summary_missing",
    "summary_duplicate", "transaction_entry_drift",
})


class VerifiedSessionFailure(SafetyError):
    def __init__(self, code):
        if not isinstance(code, str) or code not in VERIFIED_FAILURE_CODES:
            raise SafetyError("Invalid verified failure category")
        self.code = code
        super().__init__("Test failure; rollback confirmed and counts unchanged")


class WorkerTimeout(SafetyError):
    pass


PROJECT_REF = "msyfebqblforuvohwxpr"
DIRECT_HOST = f"db.{PROJECT_REF}.supabase.co"
SQL_FILENAME = "step-50d62-authz-rollback-tests.sql"
APPROVED_GIT_BLOB = "cd50eab19d42916991d23a4d03fe0d934988ea05"
APPROVED_SHA256 = "e9bb20ac49221123c344321bf2634936ac9135b93ed023b1e4b866ec717921f6"
EXPECTED_TESTS = 29
PYTHON_VERSION = (3, 12, 16)
PSYCOPG_VERSION = "3.2.9"
LIBPQ_VERSION = 170005
TYPING_EXTENSIONS_VERSION = "4.15.0"
RUNTIME_LOCK_PATH = Path("/opt/hg-reviewed-runtime/requirements-live.lock")
RUNTIME_LOCK_SHA256 = "e1241b65be82b20333f796a1322d044a1fea70a54ae1fed0c4c68f8e491ed090"
# Fixed connection options are supplied by this program, never by the DSN.
SESSION_OPTIONS = ("-c statement_timeout=35000 -c lock_timeout=3000 "
                   "-c idle_in_transaction_session_timeout=45000 "
                   "-c TimeZone=UTC -c DateStyle=ISO,YMD -c search_path=pg_catalog")
PHASE_TIMEOUTS = {"before": 50, "test": 180, "after": 50}
STOP_GRACE = 5
HANDSHAKE_TIMEOUT = 10
BACKEND_EXIT_WAIT = 8.0
BACKEND_POLL_INTERVAL = 0.25
MAX_PACKET = 8192
RPC_SIGNATURE = "public.hg_admin_change_authorization(uuid,text,text,text,text,bigint,text)"
INTEGRITY_TABLES = (
    "auth.users", "auth.sessions", "auth.mfa_factors",
    "app_private.member_role_grants", "app_private.member_permission_overrides",
    "app_private.member_permission_revisions", "app_private.permission_audit_events",
    "app_private.permission_catalog", "app_private.role_permission_defaults",
    "public.member_profiles",
)
# The server returns counts and ordered digests of fixed-width row hashes, not
# user records. Sort with the C collation; multiplicity is preserved. All ten
# reads share a statement snapshot. Only fixed source-code identifiers enter SQL.
def make_integrity_sql(tables):
    # Internal fixed code identifiers only. No CLI/environment override.
    if not tables or len(set(tables)) != len(tables) or any(
            not re.fullmatch(r"[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*", t) for t in tables):
        raise SafetyError("Invalid integrity table identifiers")
    return "\nUNION ALL\n".join(
        f"""SELECT '{table}' AS table_name, count(*) AS row_count,
          pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
            coalesce(pg_catalog.string_agg(row_hash, '' ORDER BY row_hash COLLATE "C"), ''),
            'UTF8')), 'hex') AS digest
          FROM (SELECT pg_catalog.encode(pg_catalog.sha256(
            pg_catalog.convert_to(pg_catalog.to_jsonb(t)::text, 'UTF8')), 'hex') AS row_hash
            FROM {table} AS t) AS hashed"""
        for table in tables
    )


INTEGRITY_SQL = make_integrity_sql(INTEGRITY_TABLES)
# Verify effective privileges rather than merely searching ACL text.
# Fingerprint the full function definition/owner/ACL, including grantors.
PRIVILEGE_SQL = f"""SELECT current_user, session_user, p.prosecdef,
    pg_catalog.has_function_privilege('anon', p.oid, 'EXECUTE'),
    pg_catalog.has_function_privilege('authenticated', p.oid, 'EXECUTE'),
    EXISTS (SELECT 1 FROM pg_catalog.aclexplode(
      coalesce(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
      WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'),
    pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
      pg_catalog.jsonb_build_array(pg_catalog.pg_get_functiondef(p.oid),
      p.proowner, p.proconfig, coalesce(p.proacl, pg_catalog.acldefault('f',p.proowner)))::text,
      'UTF8')), 'hex')
  FROM pg_catalog.pg_proc p
  WHERE p.oid = pg_catalog.to_regprocedure('{RPC_SIGNATURE}')"""
def make_snapshot_sql(integrity_sql, privilege_sql):
    # One statement, one MVCC snapshot for data and catalog observations.
    return f"""WITH integrity AS ({integrity_sql}),
      acl(login_role, session_role, definer, anon_exec, auth_exec, public_exec, fingerprint)
        AS ({privilege_sql})
      SELECT
        (SELECT pg_catalog.jsonb_agg(
          pg_catalog.jsonb_build_array(table_name, row_count, digest)
          ORDER BY table_name COLLATE "C") FROM integrity),
        (SELECT pg_catalog.jsonb_agg(pg_catalog.jsonb_build_array(
          login_role, session_role, definer, anon_exec, auth_exec, public_exec, fingerprint))
          FROM acl)"""


SNAPSHOT_SQL = make_snapshot_sql(INTEGRITY_SQL, PRIVILEGE_SQL)
BACKEND_IDENTITY_SQL = """SELECT pid, backend_start, application_name
    FROM pg_catalog.pg_stat_activity WHERE pid = pg_catalog.pg_backend_pid()"""
ACTIVE_TEST_SQL = """SELECT count(*) FROM pg_catalog.pg_stat_activity
    WHERE (application_name = %s
      OR (pid = %s AND backend_start = %s::timestamptz))
      AND pid <> pg_catalog.pg_backend_pid()"""
BASELINE_SQL = """SELECT
    (SELECT count(*) FROM auth.users),
    (SELECT count(*) FROM auth.sessions),
    (SELECT count(*) FROM auth.mfa_factors),
    (SELECT count(*) FROM app_private.member_role_grants),
    (SELECT count(*) FROM app_private.member_permission_overrides),
    (SELECT count(*) FROM app_private.member_permission_revisions),
    (SELECT count(*) FROM app_private.permission_audit_events)
"""


def git_blob_sha1(data: bytes) -> str:
    return hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest()


def prepare_sql(path: Path) -> tuple[str, str]:
    """Offline-only: verify exact PR #52 blob and extract transaction body."""
    if path.name != SQL_FILENAME:
        raise SafetyError("Unexpected SQL filename")
    data = path.read_bytes()
    if (git_blob_sha1(data) != APPROVED_GIT_BLOB
            or hashlib.sha256(data).hexdigest() != APPROVED_SHA256):
        raise SafetyError("SQL differs from reviewed PR #52 blob; requires new review")
    text = data.decode("utf-8")
    if not text.startswith("-- Step 50d.62"):
        raise SafetyError("Unexpected SQL header")
    begins = list(re.finditer(r"^BEGIN;[ \t]*$", text, re.M))
    rollbacks = list(re.finditer(r"^ROLLBACK;[ \t]*$", text, re.M))
    if len(begins) != 1 or len(rollbacks) != 1 or begins[0].end() >= rollbacks[0].start():
        raise SafetyError("Expected exactly one outer BEGIN and final ROLLBACK")
    if text[rollbacks[0].end():].strip():
        raise SafetyError("Unexpected SQL after ROLLBACK")
    body = text[begins[0].end():rollbacks[0].start()]
    if re.search(r"^\s*(?:COMMIT|GRANT|REVOKE|TRUNCATE|COPY)\b", body, re.I | re.M):
        raise SafetyError("Disallowed SQL statement in test")
    if "Expected exactly 29 test cases" not in body:
        raise SafetyError("Missing test count assertion")
    return body, hashlib.sha256(data).hexdigest()


def validate_dsn(dsn: str, parser) -> dict:
    """Reject poolers, wrong projects, missing TLS verification and overrides."""
    if not dsn:
        raise SafetyError("Missing HG_DEV_ROLLBACK_DSN")
    try:
        params = parser(dsn)
    except Exception as exc:
        raise SafetyError("Invalid connection configuration") from exc
    for k, v in {"host": DIRECT_HOST, "port": "5432", "dbname": "postgres",
                 "user": "postgres", "sslmode": "verify-full"}.items():
        if str(params.get(k, "")) != v:
            raise SafetyError(f"DEV database or TLS mismatch: {k}")
    # The destination and TLS policy must not be adjustable via libpq
    # connection-string extensions or inherited PG* environment variables.
    permitted = {"host", "port", "dbname", "user", "password",
                 "sslmode", "sslrootcert"}
    unexpected = sorted(set(params) - permitted)
    if unexpected:
        raise SafetyError("Disallowed connection setting: " + unexpected[0])
    return params


def require_state(conn, expected: int) -> None:
    # libpq PQTRANS_IDLE=0; PQTRANS_INTRANS=2. Missing/unknown is failure.
    if getattr(conn.info, "transaction_status", None) != expected:
        raise SafetyError("Unexpected PostgreSQL transaction state")


def count_baseline(conn) -> tuple:
    values = tuple(conn.execute(BASELINE_SQL).fetchone())
    if len(values) != 7:
        raise SafetyError("Invalid baseline")
    return values


def read_snapshot_for(conn, query, tables, user, expected_state=0):
    require_state(conn, expected_state)
    result = conn.execute(query).fetchall()
    if len(result) != 1 or len(result[0]) != 2:
        raise SafetyError("Incomplete integrity/privilege snapshot")
    rows, acl = result[0]
    if not isinstance(rows, (list, tuple)) or len(rows) != len(tables):
        raise SafetyError("Incomplete integrity snapshot")
    names = set()
    for row in rows:
        if not isinstance(row, (list, tuple)) or len(row) != 3:
            raise SafetyError("Malformed integrity snapshot")
        name, count, digest = row
        if (name not in tables or name in names
                or type(count) is not int or count < 0
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise SafetyError("Malformed integrity snapshot")
        names.add(name)
    if (not isinstance(acl, (list, tuple)) or len(acl) != 1
            or not isinstance(acl[0], (list, tuple)) or len(acl[0]) != 7
            or tuple(acl[0][:2]) != (user, user)
            or acl[0][2] is not True or any(x is not False for x in acl[0][3:6])
            or not isinstance(acl[0][6], str) or not re.fullmatch(r"[0-9a-f]{64}", acl[0][6])):
        raise SafetyError("DEV RPC identity or EXECUTE privileges not verified")
    require_state(conn, expected_state)
    return tuple(sorted(tuple(row) for row in rows)), tuple(acl[0])


def read_snapshot(conn, expected_state=0):
    return read_snapshot_for(conn, SNAPSHOT_SQL, INTEGRITY_TABLES, "postgres", expected_state)


def read_transaction_snapshot(conn):
    require_state(conn, 2)
    if tuple(conn.execute("SELECT pg_catalog.current_setting('transaction_isolation')").fetchone()) != ("repeatable read",):
        raise SafetyError("Unexpected mutation transaction isolation")
    return read_snapshot(conn, expected_state=2)


def run_session(conn, sql_body: str, *, baseline_reader=count_baseline,
                expected_baseline=None, transaction_reader=None) -> int:
    """One dedicated autocommit connection, explicit ROLLBACK on every path.

    Driver must support multi-statement cursor.nextset(). Failure to issue
    ROLLBACK is not reported as success, even though closing the connection
    normally rolls back its open transaction server-side.
    """
    if getattr(conn, "autocommit", None) is not True:
        # Even a rejected connection must not remain open.
        try:
            conn.close()
        finally:
            raise SafetyError("Dedicated autocommit connection required")
    attempted_begin = False
    rollback_done = False
    cleanup_problem = None
    main_problem = None
    baseline_problem = None
    before = after = summary = None
    failure_code = None
    body_started = False
    try:
        require_state(conn, 0)
        before = baseline_reader(conn)
        require_state(conn, 0)
        if expected_baseline is not None and before != expected_baseline:
            raise SafetyError("Independent baseline differs before BEGIN")
        attempted_begin = True
        conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ" if transaction_reader else "BEGIN")
        require_state(conn, 2)
        if transaction_reader is not None:
            # Recheck inside the same transaction/snapshot used for the test.
            if transaction_reader(conn) != before:
                failure_code = "transaction_entry_drift"
                raise SafetyError("Integrity or RPC fingerprint drift at transaction entry")
            require_state(conn, 2)
        body_started = True
        cur = conn.execute(sql_body, prepare=False)
        while True:
            if cur.description:
                labels = tuple(col.name for col in cur.description)
                rows = cur.fetchall()
                if labels == ("test_count", "passed", "failed"):
                    if summary is not None:
                        failure_code = "summary_duplicate"
                        raise SafetyError("Unexpected test summary")
                    if len(rows) != 1:
                        raise SafetyError("Unexpected test summary")
                    summary = tuple(rows[0])
            if not cur.nextset():
                break
        require_state(conn, 2)
        if summary != (EXPECTED_TESTS, EXPECTED_TESTS, 0):
            failure_code = "summary_missing" if summary is None else "summary_failed"
            raise SafetyError("Test failures or missing summary")
    except BaseException as exc:
        main_problem = exc
        # Restrict SQLSTATE recognition to the body/result-draining stage and
        # only the known synthetic arithmetic error. No raw driver message.
        if body_started and failure_code is None and getattr(exc, "sqlstate", None) == "22012":
            failure_code = "body_division_by_zero"
        if failure_code is not None:
            # Explicitly observe the transaction still open (or aborted after
            # the SQL error) before cleanup. A no-op ROLLBACK on an already
            # ended transaction is not verified negative-test evidence.
            try:
                require_state(conn, 3 if failure_code == "body_division_by_zero" else 2)
            except BaseException:
                failure_code = None
    finally:
        if attempted_begin:
            try:
                result = conn.execute("ROLLBACK")
                if result.statusmessage != "ROLLBACK":
                    raise SafetyError("ROLLBACK acknowledgement missing")
                require_state(conn, 0)
                rollback_done = True
            except BaseException as exc:
                cleanup_problem = exc
        if rollback_done:
            try:
                after = baseline_reader(conn)
                require_state(conn, 0)
            except BaseException as exc:
                baseline_problem = exc
        try:
            conn.close()
            if conn.closed is not True:
                raise SafetyError("Connection closure unverified")
        except BaseException as exc:
            cleanup_problem = cleanup_problem or exc
    if not attempted_begin:
        # A failed initial read never opened our explicit transaction.
        # Closing the connection is sufficient; do not claim rollback.
        if cleanup_problem is not None:
            raise SafetyError("Preflight failed and connection cleanup was unverified") from cleanup_problem
        raise SafetyError("Preflight failed before BEGIN; connection closed") from main_problem
    if not rollback_done or cleanup_problem is not None:
        raise SafetyError("Rollback cleanup unverified; inspect DEV independently") from cleanup_problem
    if baseline_problem is not None or before != after:
        raise SafetyError("Baseline data differs after rollback") from baseline_problem
    if main_problem is not None:
        if failure_code is not None:
            raise VerifiedSessionFailure(failure_code) from main_problem
        raise SafetyError("Test failure; rollback confirmed and counts unchanged") from main_problem
    return EXPECTED_TESTS


def verify_runtime_lock() -> None:
    # Check the immutable recipe input before importing the driver. A marker
    # is not image attestation: the operator must use the trusted built image.
    try:
        data = RUNTIME_LOCK_PATH.read_bytes()
    except FileNotFoundError:
        raise SafetyError("Reviewed runtime lock missing") from None
    except PermissionError:
        raise SafetyError("Reviewed runtime lock access denied") from None
    except OSError:
        raise SafetyError("Reviewed runtime lock read failed") from None
    if hashlib.sha256(data).hexdigest() != RUNTIME_LOCK_SHA256:
        raise SafetyError("Reviewed runtime lock differs")


def verify_runtime(psycopg) -> None:
    # Reuse precisely the verified Linux binary-wheel environment; metadata
    # is a runtime guard, not an attestation of the installed package bytes.
    if (platform.python_implementation() != "CPython"
            or tuple(sys.version_info[:3]) != PYTHON_VERSION
            or platform.system() != "Linux" or platform.machine() != "x86_64"
            or psycopg.__version__ != PSYCOPG_VERSION
            or psycopg.pq.__impl__ != "binary"
            or psycopg.pq.version() != LIBPQ_VERSION
            or importlib.metadata.version("psycopg") != PSYCOPG_VERSION
            or importlib.metadata.version("psycopg-binary") != PSYCOPG_VERSION
            or importlib.metadata.version("typing-extensions") != TYPING_EXTENSIONS_VERSION):
        raise SafetyError("Live runtime differs from reviewed pinned environment")


def connect_dev(application_name: str, *, read_only: bool = False):
    # The lock guard emits only fixed, sanitized diagnostics. Keep the exact
    # category here; the worker protocol still emits a generic failure.
    try:
        verify_runtime_lock()
    except SafetyError:
        raise
    except Exception:
        raise SafetyError("Reviewed runtime unavailable or mismatched") from None
    try:
        import psycopg
        from psycopg.conninfo import conninfo_to_dict
        verify_runtime(psycopg)
    except Exception:
        raise SafetyError("Reviewed runtime unavailable or mismatched") from None
    dsn = os.environ.get("HG_DEV_ROLLBACK_DSN", "")
    unsafe_env = sorted(k for k in os.environ
                        if k.startswith("PG") and k not in
                        {"PGPASSWORD", "PGSSLROOTCERT"})
    if unsafe_env:
        raise SafetyError("Inherited libpq environment setting is not allowed")
    validate_dsn(dsn, conninfo_to_dict)
    # Session-level timeouts cover baseline queries, including those after
    # ROLLBACK. The immutable SQL additionally sets transaction-local limits.
    # Credentials are not passed as command arguments or printed.
    mode = "on" if read_only else "off"
    conn = psycopg.connect(dsn, autocommit=True, connect_timeout=5,
                           options=SESSION_OPTIONS + f" -c default_transaction_read_only={mode}",
                           application_name=application_name,
                           gssencmode="disable")
    try:
        resolved = (conn.info.host, conn.info.dbname, conn.info.user, conn.info.port)
        if resolved != (DIRECT_HOST, "postgres", "postgres", 5432):
            raise SafetyError("Resolved connection is not the intended DEV database")
        if conn.autocommit is not True or not conn.pgconn.ssl_in_use:
            raise SafetyError("Verified TLS/autocommit connection required")
        require_state(conn, 0)
        # Ensure the intended timeout and identity settings took effect.
        settings = conn.execute("""SELECT
          pg_catalog.current_setting('statement_timeout'),
          pg_catalog.current_setting('lock_timeout'),
          pg_catalog.current_setting('idle_in_transaction_session_timeout'),
          pg_catalog.current_setting('application_name'),
          pg_catalog.current_setting('TimeZone'),
          pg_catalog.current_setting('DateStyle'),
          pg_catalog.current_setting('search_path'),
          pg_catalog.current_setting('transaction_read_only')""").fetchone()
        if tuple(settings) != ("35s", "3s", "45s", application_name, "UTC", "ISO, YMD", "pg_catalog", mode):
            raise SafetyError("Unexpected DEV session settings")
        require_state(conn, 0)
    except BaseException:
        conn.close()
        raise
    return conn


def validate_backend_identity(identity, tag):
    if (not isinstance(identity, (tuple, list)) or len(identity) != 3
            or type(identity[0]) is not int or not 0 < identity[0] <= 2147483647
            or not isinstance(identity[1], str) or len(identity[1]) > 40
            or identity[2] != tag):
        raise SafetyError("Invalid mutation backend identity")
    try:
        stamp = datetime.fromisoformat(identity[1])
        if stamp.utcoffset() != timedelta(0):
            raise ValueError("Expected UTC backend timestamp")
    except (ValueError, TypeError, OverflowError):
        raise SafetyError("Invalid backend start timestamp") from None
    return tuple(identity)


def read_backend_identity(conn, tag):
    require_state(conn, 0)
    rows = conn.execute(BACKEND_IDENTITY_SQL).fetchall()
    if len(rows) != 1 or len(rows[0]) != 3:
        raise SafetyError("Mutation backend identity missing")
    pid, started, app = rows[0]
    if pid != conn.info.backend_pid or not isinstance(started, datetime):
        raise SafetyError("Mutation backend identity mismatch")
    require_state(conn, 0)
    return validate_backend_identity((pid, started.isoformat(), app), tag)


def check_backend_absence(conn, tag, identity, *, wait_for_exit=False):
    pid, started, _ = validate_backend_identity(identity, tag) if identity is not None else (None, None, tag)
    deadline = time.monotonic() + BACKEND_EXIT_WAIT
    while True:
        if wait_for_exit and time.monotonic() >= deadline:
            raise SafetyError("Mutation backend still present or absence deadline exceeded; inspect DEV independently")
        # Autocommit/IDLE checks mean each observation is a fresh statement,
        # not a repeated read of cached activity in an open transaction.
        require_state(conn, 0)
        row = conn.execute(ACTIVE_TEST_SQL, (tag, pid, started)).fetchone()
        require_state(conn, 0)
        if (not isinstance(row, (tuple, list)) or len(row) != 1
                or type(row[0]) is not int or row[0] < 0):
            raise SafetyError("Invalid backend absence observation")
        now = time.monotonic()
        if row[0] == 0 and (not wait_for_exit or now <= deadline):
            return
        if not wait_for_exit or now >= deadline:
            raise SafetyError("Mutation backend still present or absence deadline exceeded; inspect DEV independently")
        # Retry only a valid, positive presence observation; query errors or
        # malformed observations propagate immediately. No backend termination.
        time.sleep(min(BACKEND_POLL_INTERVAL, deadline - now))


def phase_work(phase, sql_body, tag, expected, *, identity=None, authorize=None,
               connector=None, snapshot_reader=None, transaction_reader=None):
    # Internal dependency injection is for local synthetic fixtures only.
    # The live CLI always uses the fixed default connector and SQL.
    if phase not in PHASE_TIMEOUTS or (phase != "test" and sql_body is not None):
        raise SafetyError("Invalid worker phase")
    connector = connect_dev if connector is None else connector
    snapshot_reader = read_snapshot if snapshot_reader is None else snapshot_reader
    transaction_reader = read_transaction_snapshot if transaction_reader is None else transaction_reader
    name = tag if phase == "test" else f"{tag}-{phase}"
    conn = connector(name, read_only=phase != "test")
    try:
        if phase == "test":
            if authorize is None:
                raise SafetyError("Parent mutation authorization missing")
            # Parent MUST retain the identity before permitting BEGIN.
            authorize(read_backend_identity(conn, tag))
            return run_session(conn, sql_body, baseline_reader=snapshot_reader,
                               expected_baseline=expected, transaction_reader=transaction_reader)
        check_backend_absence(conn, tag, identity, wait_for_exit=phase == "after")
        return snapshot_reader(conn)
    finally:
        if conn.closed is not True:
            conn.close()
        if conn.closed is not True:
            raise SafetyError("Worker connection closure unverified")


def freeze(value):
    return tuple(freeze(x) for x in value) if isinstance(value, list) else value


def remaining(deadline):
    seconds = deadline - time.monotonic()
    if seconds <= 0:
        raise WorkerTimeout("Worker phase timed out")
    return seconds


def send_packet(channel, message, deadline):
    # Linux AF_UNIX SOCK_SEQPACKET keeps each bounded JSON message atomic.
    # No unbounded pipe recv after a readiness poll and no pickle input.
    payload = json.dumps(message, separators=(",", ":"), allow_nan=False).encode()
    if not payload or len(payload) > MAX_PACKET:
        raise SafetyError("Invalid worker message size")
    channel.settimeout(remaining(deadline))
    if channel.send(payload) != len(payload):
        raise SafetyError("Incomplete worker message")


def recv_packet(channel, deadline):
    channel.settimeout(remaining(deadline))
    data = channel.recv(MAX_PACKET + 1)
    if not data or len(data) > MAX_PACKET:
        raise SafetyError("Missing or oversized worker message")
    value = json.loads(data)
    if not isinstance(value, dict) or not isinstance(value.get("kind"), str):
        raise SafetyError("Malformed worker message")
    return value


def phase_worker(channel, phase, sql_body, tag, expected, identity, *, work=phase_work):
    try:
        # A worker spawned during an interrupted start cannot even connect
        # without a complete parent START message. EOF/timeout fails closed.
        if recv_packet(channel, time.monotonic() + HANDSHAKE_TIMEOUT) != {"kind": "start"}:
            raise SafetyError("Parent start authorization missing")

        def authorize(backend):
            deadline = time.monotonic() + HANDSHAKE_TIMEOUT
            send_packet(channel, {"kind": "ready", "identity": backend}, deadline)
            if recv_packet(channel, deadline) != {"kind": "mutate"}:
                raise SafetyError("Parent mutation authorization missing")

        value = work(phase, sql_body, tag, expected, identity=identity, authorize=authorize)
        send_packet(channel, {"kind": "result", "value": value},
                    time.monotonic() + HANDSHAKE_TIMEOUT)
    except VerifiedSessionFailure as exc:
        try:
            # Only report a verified failure on the mutation phase. The code
            # is allowlisted; exception text and DB diagnostics never cross.
            failure = {"kind": "failure"}
            if phase == "test" and exc.code in VERIFIED_FAILURE_CODES:
                failure["verified_code"] = exc.code
            send_packet(channel, failure, time.monotonic() + 1)
        except BaseException:
            pass
    except BaseException:
        # No DSN, driver diagnostics, raw records or fingerprints in logs.
        try:
            send_packet(channel, {"kind": "failure"}, time.monotonic() + 1)
        except BaseException:
            pass
    finally:
        channel.close()


def stop_worker(proc):
    if proc.is_alive():
        try:
            os.kill(proc.pid, signal.SIGINT)
        except ProcessLookupError:
            pass
        proc.join(STOP_GRACE)
    if proc.is_alive():
        proc.terminate()
        proc.join(STOP_GRACE)
    if proc.is_alive():
        proc.kill()
        proc.join(STOP_GRACE)
    if proc.is_alive():
        raise SafetyError("Worker termination unverified; inspect DEV independently")


def supervise_phase(phase, sql_body, tag, expected=None, *, identities=None,
                    worker_entry=phase_worker):
    if phase not in PHASE_TIMEOUTS:
        raise SafetyError("Unknown phase")
    if phase == "test" and identities is None:
        raise SafetyError("Mutation identity retention required")
    identity = identities.get("mutation") if identities is not None else None
    ctx = multiprocessing.get_context("spawn")
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    proc = ctx.Process(target=worker_entry, args=(child, phase, sql_body, tag, expected, identity))
    deadline = time.monotonic() + PHASE_TIMEOUTS[phase]
    started = False
    try:
        proc.start()
        started = True
        child.close()
        send_packet(parent, {"kind": "start"}, deadline)
        if phase == "test":
            msg = recv_packet(parent, deadline)
            if set(msg) != {"kind", "identity"} or msg["kind"] != "ready":
                raise SafetyError("Mutation backend handshake failed")
            identities["mutation"] = validate_backend_identity(msg["identity"], tag)
            # Safe operational identifier, useful for independent inspection.
            print("Mutation backend PID/start:", *identities["mutation"][:2], flush=True)
            send_packet(parent, {"kind": "mutate"}, deadline)
        msg = recv_packet(parent, deadline)
        verified_failure = (phase == "test" and set(msg) == {"kind", "verified_code"}
                            and msg["kind"] == "failure"
                            and isinstance(msg["verified_code"], str)
                            and msg["verified_code"] in VERIFIED_FAILURE_CODES)
        if not verified_failure and (set(msg) != {"kind", "value"} or msg["kind"] != "result"):
            raise SafetyError(f"{phase} phase failed or cleanup unverified")
        proc.join(min(STOP_GRACE, remaining(deadline)))
        if proc.is_alive() or proc.exitcode != 0:
            raise SafetyError(f"{phase} phase failed or cleanup unverified")
        if verified_failure:
            raise VerifiedSessionFailure(msg["verified_code"])
        return freeze(msg["value"])
    except TimeoutError:
        raise WorkerTimeout(f"{phase} worker communication timed out") from None
    except (OSError, ValueError) as exc:
        raise SafetyError(f"{phase} worker communication failed") from None
    finally:
        # Close control first: a partially launched child waiting for START
        # cannot connect, and a child awaiting MUTATE cannot enter BEGIN.
        # Defer INT/TERM in this thread during the bounded cleanup sequence.
        # The old mask is restored afterward; hard kill/host loss is still
        # outside the guarantee. The worker never inherits this cleanup mask.
        old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
        try:
            parent.close()
            child.close()
            # pid may exist when start raises/interruption occurs before started=True.
            if started or proc.pid is not None:
                try:
                    stop_worker(proc)
                finally:
                    if not proc.is_alive():
                        proc.close()
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)


def execute_dev(sql_body: str, expected_rpc_fingerprint: str) -> int:
    tag = "hg-authz84-" + uuid.uuid4().hex
    print("Review session tag:", tag, flush=True)
    identities = {}
    if not re.fullmatch(r"[0-9a-f]{64}", expected_rpc_fingerprint):
        raise SafetyError("Separately reviewed RPC fingerprint required")
    before = supervise_phase("before", None, tag, identities=identities)
    if before[1][6] != expected_rpc_fingerprint:
        raise SafetyError("Installed RPC differs from separately reviewed fingerprint")
    failed = False
    result = None
    try:
        result = supervise_phase("test", sql_body, tag, before, identities=identities)
    except BaseException:
        failed = True
    try:
        after = supervise_phase("after", None, tag, identities=identities)
    except BaseException:
        raise SafetyError("Independent post-run verification failed; inspect DEV") from None
    if before != after:
        raise SafetyError("Independent post-run data or privilege state differs")
    if failed or result != EXPECTED_TESTS or "mutation" not in identities:
        raise SafetyError("Test/cleanup failed; independent snapshot matches, inspect DEV") from None
    return EXPECTED_TESTS


def main(args=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sql-file", type=Path, required=True)
    parser.add_argument("--execute-dev", action="store_true")
    parser.add_argument("--project-id", default="")
    parser.add_argument("--separate-execution-approval", action="store_true")
    parser.add_argument("--confirmed-dev-preflight", action="store_true")
    parser.add_argument("--acknowledge-sequence-side-effects", action="store_true")
    parser.add_argument("--expected-rpc-fingerprint", default="")
    x = parser.parse_args(args)
    try:
        body, digest = prepare_sql(x.sql_file)
        if not x.execute_dev:
            print("Offline validation passed; no database access performed.")
            print("SHA256:", digest)
            return 0
        if x.project_id != PROJECT_REF or not x.separate_execution_approval:
            raise SafetyError("Separate DEV execution approval and exact project ID required")
        if not x.confirmed_dev_preflight or not x.acknowledge_sequence_side_effects:
            raise SafetyError("Reviewed DEV preflight and sequence side-effect acknowledgement required")
        if not re.fullmatch(r"[0-9a-f]{64}", x.expected_rpc_fingerprint):
            raise SafetyError("Separately reviewed RPC fingerprint required")
        def interrupted(_signum, _frame):
            raise KeyboardInterrupt
        previous = signal.signal(signal.SIGTERM, interrupted)
        try:
            n = execute_dev(body, x.expected_rpc_fingerprint)
        finally:
            signal.signal(signal.SIGTERM, previous)
        print("Transaction idle, connection closed, independent data/privilege checks passed; test assertions passed:", n)
        return 0
    except (SafetyError, OSError, UnicodeError) as exc:
        print("Blocked:", exc, file=sys.stderr)
        return 1
    except BaseException:
        print("Unexpected failure; verify rollback and state independently", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
