"""HostileGround DEV: offline-by-default, fail-closed rollback test runner.

Prepared for review ONLY; do not execute against a database before separately approved.
This runner never issues COMMIT and requires an exact reviewed SQL file.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import multiprocessing
import os
import platform
import signal
import uuid
from pathlib import Path
import re
import sys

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
# Fixed connection options are supplied by this program, never by the DSN.
SESSION_OPTIONS = ("-c statement_timeout=35000 -c lock_timeout=3000 "
                   "-c idle_in_transaction_session_timeout=45000 "
                   "-c TimeZone=UTC -c DateStyle=ISO,YMD -c search_path=pg_catalog")
PHASE_TIMEOUTS = {"before": 50, "test": 180, "after": 50}
STOP_GRACE = 5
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
INTEGRITY_SQL = "\nUNION ALL\n".join(
    f"""SELECT '{table}' AS table_name, count(*) AS row_count,
      pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
        coalesce(pg_catalog.string_agg(row_hash, '' ORDER BY row_hash COLLATE "C"), ''),
        'UTF8')), 'hex') AS digest
      FROM (SELECT pg_catalog.encode(pg_catalog.sha256(
        pg_catalog.convert_to(pg_catalog.to_jsonb(t)::text, 'UTF8')), 'hex') AS row_hash
        FROM {table} AS t) AS hashed"""
    for table in INTEGRITY_TABLES
)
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
ACTIVE_TEST_SQL = """SELECT count(*) FROM pg_catalog.pg_stat_activity
    WHERE application_name = %s AND pid <> pg_catalog.pg_backend_pid()"""
BASELINE_SQL = """SELECT
    (SELECT count(*) FROM auth.users),
    (SELECT count(*) FROM auth.sessions),
    (SELECT count(*) FROM auth.mfa_factors),
    (SELECT count(*) FROM app_private.member_role_grants),
    (SELECT count(*) FROM app_private.member_permission_overrides),
    (SELECT count(*) FROM app_private.member_permission_revisions),
    (SELECT count(*) FROM app_private.permission_audit_events)
"""


class SafetyError(RuntimeError):
    pass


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


def read_snapshot(conn) -> tuple:
    require_state(conn, 0)
    rows = conn.execute(INTEGRITY_SQL).fetchall()
    if len(rows) != len(INTEGRITY_TABLES):
        raise SafetyError("Incomplete integrity snapshot")
    names = set()
    for name, count, digest in rows:
        if (name not in INTEGRITY_TABLES or name in names
                or type(count) is not int or count < 0
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise SafetyError("Malformed integrity snapshot")
        names.add(name)
    acl = conn.execute(PRIVILEGE_SQL).fetchall()
    if (len(acl) != 1 or len(acl[0]) != 7
            or tuple(acl[0][:2]) != ("postgres", "postgres")
            or acl[0][2] is not True or any(x is not False for x in acl[0][3:6])
            or not isinstance(acl[0][6], str) or not re.fullmatch(r"[0-9a-f]{64}", acl[0][6])):
        raise SafetyError("DEV RPC identity or EXECUTE privileges not verified")
    require_state(conn, 0)
    return tuple(sorted(tuple(row) for row in rows)), tuple(acl[0])


def run_session(conn, sql_body: str, *, baseline_reader=count_baseline,
                expected_baseline=None) -> int:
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
    try:
        require_state(conn, 0)
        before = baseline_reader(conn)
        require_state(conn, 0)
        if expected_baseline is not None and before != expected_baseline:
            raise SafetyError("Independent baseline differs before BEGIN")
        attempted_begin = True
        conn.execute("BEGIN")
        require_state(conn, 2)
        cur = conn.execute(sql_body, prepare=False)
        while True:
            if cur.description:
                labels = tuple(col.name for col in cur.description)
                rows = cur.fetchall()
                if labels == ("test_count", "passed", "failed"):
                    if summary is not None or len(rows) != 1:
                        raise SafetyError("Unexpected test summary")
                    summary = tuple(rows[0])
            if not cur.nextset():
                break
        require_state(conn, 2)
        if summary != (EXPECTED_TESTS, EXPECTED_TESTS, 0):
            raise SafetyError("Test failures or missing summary")
    except BaseException as exc:
        main_problem = exc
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
        raise SafetyError("Test failure; rollback confirmed and counts unchanged") from main_problem
    return EXPECTED_TESTS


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


def phase_work(phase, sql_body, tag, expected):
    # Each invocation uses a separate connection and process. The verifier
    # never loads or executes the test body. A unique tag enables an explicit
    # absence check for the mutation backend, even after a client interruption.
    if phase not in PHASE_TIMEOUTS or (phase != "test" and sql_body is not None):
        raise SafetyError("Invalid worker phase")
    name = tag if phase == "test" else f"{tag}-{phase}"
    conn = connect_dev(name, read_only=phase != "test")
    if phase == "test":
        return run_session(conn, sql_body, baseline_reader=read_snapshot,
                           expected_baseline=expected)
    try:
        if tuple(conn.execute(ACTIVE_TEST_SQL, (tag,)).fetchone()) != (0,):
            raise SafetyError("Mutation backend still present; inspect DEV independently")
        snapshot = read_snapshot(conn)
        return snapshot
    finally:
        conn.close()
        if conn.closed is not True:
            raise SafetyError("Verifier connection closure unverified")


def phase_worker(pipe, phase, sql_body, tag, expected):
    try:
        pipe.send((True, phase_work(phase, sql_body, tag, expected)))
    except BaseException:
        # Deliberately withhold driver exceptions, DSN, result rows and hashes.
        pipe.send((False, None))
    finally:
        pipe.close()


def stop_worker(proc):
    if proc.is_alive():
        # First allow Python/Psycopg to unwind and attempt its finally path.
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


def supervise_phase(phase, sql_body, tag, expected=None):
    ctx = multiprocessing.get_context("spawn")
    recv, send = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=phase_worker, args=(send, phase, sql_body, tag, expected))
    started = False
    try:
        proc.start()
        started = True
        send.close()
        # The independent watchdog covers client stalls, not just server-side
        # statement limits. A timeout is always a failure even if cleanup works.
        if not recv.poll(PHASE_TIMEOUTS[phase]):
            raise SafetyError(f"{phase} phase timed out; inspect DEV independently")
        ok, value = recv.recv()
        proc.join(STOP_GRACE)
        if proc.is_alive() or proc.exitcode != 0 or ok is not True:
            raise SafetyError(f"{phase} phase failed or cleanup unverified")
        return value
    finally:
        try:
            if started:
                stop_worker(proc)
        finally:
            recv.close()
            send.close()
            if started and not proc.is_alive():
                proc.close()


def execute_dev(sql_body: str, expected_rpc_fingerprint: str) -> int:
    tag = "hg-authz82-" + uuid.uuid4().hex
    print("Review session tag:", tag, flush=True)
    # Before and after use separate connection processes. Do not send the
    # authorization body to either independent verifier process.
    if not re.fullmatch(r"[0-9a-f]{64}", expected_rpc_fingerprint):
        raise SafetyError("Separately reviewed RPC fingerprint required")
    before = supervise_phase("before", None, tag)
    if before[1][6] != expected_rpc_fingerprint:
        raise SafetyError("Installed RPC differs from separately reviewed fingerprint")
    failed = False
    result = None
    try:
        result = supervise_phase("test", sql_body, tag, before)
    except BaseException:
        failed = True
    try:
        after = supervise_phase("after", None, tag)
    except BaseException:
        raise SafetyError("Independent post-run verification failed; inspect DEV") from None
    if before != after:
        raise SafetyError("Independent post-run data or privilege state differs")
    if failed or result != EXPECTED_TESTS:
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
