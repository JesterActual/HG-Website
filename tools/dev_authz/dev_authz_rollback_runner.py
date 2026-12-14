"""HostileGround DEV: offline-by-default, fail-closed rollback test runner.

Prepared for review ONLY; do not execute against a database before separately approved.
This runner never issues COMMIT and requires an exact reviewed SQL file.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import re
import sys

PROJECT_REF = "msyfebqblforuvohwxpr"
DIRECT_HOST = f"db.{PROJECT_REF}.supabase.co"
SQL_FILENAME = "step-50d62-authz-rollback-tests.sql"
APPROVED_GIT_BLOB = "cd50eab19d42916991d23a4d03fe0d934988ea05"
EXPECTED_TESTS = 29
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
    if git_blob_sha1(data) != APPROVED_GIT_BLOB:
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
                 "sslmode", "sslrootcert", "application_name"}
    unexpected = sorted(set(params) - permitted)
    if unexpected:
        raise SafetyError("Disallowed connection setting: " + unexpected[0])
    return params


def run_session(conn, sql_body: str) -> int:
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
        before = tuple(conn.execute(BASELINE_SQL).fetchone())
        if len(before) != 7:
            raise SafetyError("Invalid baseline")
        attempted_begin = True
        conn.execute("BEGIN")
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
        if summary != (EXPECTED_TESTS, EXPECTED_TESTS, 0):
            raise SafetyError("Test failures or missing summary")
    except BaseException as exc:
        main_problem = exc
    finally:
        if attempted_begin:
            try:
                conn.execute("ROLLBACK")
                rollback_done = True
            except BaseException as exc:
                cleanup_problem = exc
        if rollback_done:
            try:
                after = tuple(conn.execute(BASELINE_SQL).fetchone())
            except BaseException as exc:
                baseline_problem = exc
        try:
            conn.close()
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


def execute_dev(sql_body: str) -> int:
    try:
        import psycopg
        from psycopg.conninfo import conninfo_to_dict
    except ImportError as exc:
        raise SafetyError("psycopg driver unavailable") from exc
    dsn = os.environ.get("HG_DEV_ROLLBACK_DSN", "")
    # PGHOSTADDR, PGSERVICE, PGOPTIONS and other libpq environment
    # parameters can silently change the target or connection behavior.
    # The only permitted PG* variables are credential/CA input.
    unsafe_env = sorted(k for k in os.environ
                        if k.startswith("PG") and k not in
                        {"PGPASSWORD", "PGSSLROOTCERT"})
    if unsafe_env:
        raise SafetyError("Inherited libpq environment setting is not allowed")
    validate_dsn(dsn, conninfo_to_dict)
    # No context manager: it might COMMIT on normal exit.
    conn = psycopg.connect(dsn, autocommit=True, connect_timeout=5)
    try:
        resolved = (conn.info.host, conn.info.dbname, conn.info.user, conn.info.port)
    except BaseException:
        conn.close()
        raise
    if resolved != (DIRECT_HOST, "postgres", "postgres", 5432):
        conn.close()
        raise SafetyError("Resolved connection is not the intended DEV database")
    return run_session(conn, sql_body)


def main(args=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--sql-file", type=Path, required=True)
    parser.add_argument("--execute-dev", action="store_true")
    parser.add_argument("--project-id", default="")
    parser.add_argument("--separate-execution-approval", action="store_true")
    x = parser.parse_args(args)
    try:
        body, digest = prepare_sql(x.sql_file)
        if not x.execute_dev:
            print("Offline validation passed; no database access performed.")
            print("SHA256:", digest)
            return 0
        if x.project_id != PROJECT_REF or not x.separate_execution_approval:
            raise SafetyError("Separate DEV execution approval and exact project ID required")
        n = execute_dev(body)
        print("Transaction rolled back; test assertions passed:", n)
        return 0
    except (SafetyError, OSError, UnicodeError) as exc:
        print("Blocked:", exc, file=sys.stderr)
        return 1
    except BaseException:
        print("Unexpected failure; verify rollback and state independently", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
