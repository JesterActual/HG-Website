"""Synthetic local-only probe. No authorization SQL or Supabase connection."""
import os
from unittest.mock import patch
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

def connect():
    if any(k.startswith("PG") or k == "HG_DEV_ROLLBACK_DSN" for k in os.environ):
        raise RuntimeError("Unexpected inherited database configuration")
    if psycopg.__version__ != "3.2.9":
        raise RuntimeError("Unexpected Psycopg version")
    conn = psycopg.connect(host=SOCKET, port=5432, dbname="probe",
                           user="probe", autocommit=True, connect_timeout=5)
    try:
        if conn.info.host != SOCKET or conn.info.dbname != "probe" or conn.info.user != "probe":
            raise RuntimeError("Unexpected connection identity")
        if conn.execute("SELECT inet_server_addr() IS NULL").fetchone() != (True,):
            raise RuntimeError("Not a Unix socket connection")
        if conn.info.server_version // 10000 != 16:
            raise RuntimeError("Unexpected PostgreSQL major version")
        return conn
    except BaseException:
        conn.close()
        raise

def verify_rows():
    with connect() as conn:
        if conn.execute("SELECT id FROM public.probe_rows ORDER BY id").fetchall() != [(1,)]:
            raise AssertionError("Independent row-content verification failed")

def main():
    with connect() as conn:
        conn.execute("CREATE TABLE public.probe_rows (id integer PRIMARY KEY)")
        conn.execute("INSERT INTO public.probe_rows VALUES (1)")
        print("Psycopg", psycopg.__version__, "libpq", pq.version(),
              "PostgreSQL", conn.info.server_version)
    with patch.object(runner, "BASELINE_SQL", BASELINE):
        conn = connect()
        if runner.run_session(conn, SUCCESS) != 29 or not conn.closed:
            raise AssertionError("Successful probe did not close")
        verify_rows()
        for body in (FAILURE, BAD_SUMMARY, MISSING_SUMMARY, DUPLICATE_SUMMARY):
            conn = connect()
            try:
                runner.run_session(conn, body)
            except runner.SafetyError as exc:
                if str(exc) != "Test failure; rollback confirmed and counts unchanged":
                    raise
            else:
                raise AssertionError("Failure was accepted")
            if not conn.closed:
                raise AssertionError("Connection left open")
            verify_rows()
    print("PASS: five synthetic scenarios, independent row-content checks")

if __name__ == "__main__":
    main()
