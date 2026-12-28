"""Manual local-only PG16 catalog compatibility client (never a DEV connector)."""
from __future__ import annotations
import hashlib
import importlib.util
from contextlib import contextmanager
from pathlib import Path
import os
import signal
import stat
import sys
import uuid

COLLECTOR_SHA = "ae048b584ca77580f7e2fbcda269541d248643fa4650b89126d21c9b6be3b1f2"
QUERY_SHA = "10934a9b8599f3d0aa270087393c33079178c373aa7dd31aa0de74aabdaf77b3"
SOCKET = "/probe-socket"
SERVER_VERSION = 160016
DUMMY_BODY = "BEGIN RAISE EXCEPTION 'HG_LOCAL_COMPATIBILITY_DUMMY_NEVER_CALL'; END;"
LOCAL_ID = """SELECT pg_catalog.inet_server_addr() IS NULL,
 pg_catalog.inet_client_addr() IS NULL,
 pg_catalog.current_setting('listen_addresses')='',
 pg_catalog.to_regclass('hg_local_compat.disposable_marker') IS NOT NULL"""


def load_collector():
    # -I deliberately excludes the script directory from sys.path. Load only
    # the separately mounted, hash-verified reviewed source, never its CLI.
    path = Path(__file__).resolve().with_name("dev_readonly_preflight.py")
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != COLLECTOR_SHA:
        raise SystemExit("HOLD: collector source mismatch")
    spec = importlib.util.spec_from_file_location("reviewed_catalog_collector", path)
    if spec is None or spec.loader is None:
        raise SystemExit("HOLD: collector import unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    if module.query_digest() != QUERY_SHA or len(module.STRUCTURAL_QUERIES) != 46 or tuple(module.DEFINITION_QUERIES) != ("rpc_definition",):
        raise SystemExit("HOLD: collector inventory mismatch")
    return module


p = load_collector()


def check_local(conn, tag):
    p.require((conn.info.host, conn.info.port, conn.info.dbname, conn.info.user) ==
              (SOCKET, 5432, "postgres", "postgres") and conn.pgconn.ssl_in_use is False,
              "connection_mismatch")
    p.require(conn.info.server_version == SERVER_VERSION, "unsupported_server")
    p.require_state(conn, 0)
    expected = (("postgres", "postgres", "postgres") +
                (("1s", "500ms", "3s") if tag.endswith("-verify") else ("35s", "3s", "45s")) +
                (tag, "UTC", "ISO, YMD", "pg_catalog", "on", "on", str(SERVER_VERSION)))
    p.require(p.one(conn, p.SETTINGS, 0) == expected, "settings_mismatch")
    # Independent literal local fixture identity; never accept TCP, a pooler,
    # a different database, a missing marker or a server listening on TCP.
    cur = conn.execute(LOCAL_ID)
    p.require(cur.fetchmany(2) == [(True, True, True, True)], "connection_mismatch")
    p.require_state(conn, 0)


def connect_local(driver, tag):
    p.require(bool(p.TAG.fullmatch(tag)), "identity_invalid")
    p.check_environment(os.environ)
    path = Path(SOCKET) / ".s.PGSQL.5432"
    p.require(path.parent.resolve(strict=True) == path.parent and stat.S_ISSOCK(path.lstat().st_mode), "connection_mismatch")
    # No DSN, password, configurable host or network/TLS fallback. The only
    # connection endpoint is the disposable container's socket mount.
    return driver.connect(host=SOCKET, port=5432, dbname="postgres", user="postgres",
                          sslmode="disable", gssencmode="disable", passfile="/dev/null",
                          connect_timeout=5, autocommit=True, application_name=tag,
                          options=p.VERIFY_OPTIONS if tag.endswith("-verify") else p.SESSION_OPTIONS)


@contextmanager
def read_transaction(conn):
    # No successful result can escape an unacknowledged rollback. Preserve
    # both error classes rather than treating a close as rollback evidence.
    primary = None
    try:
        p.start_readonly(conn)
        yield
    except BaseException as exc:
        primary = exc
        raise
    finally:
        try:
            p.rollback(conn)
        except BaseException:
            if primary is not None:
                raise p.PhaseFailure(p.code_of(primary), ["cleanup_uncertain"]) from None
            raise p.Blocked("cleanup_uncertain") from None


def location(exc):
    # Only a line number in the known source; never SQL, errors, values or paths.
    line = 0
    tb = exc.__traceback__
    while tb is not None:
        if Path(tb.tb_frame.f_code.co_filename).name == "dev_readonly_preflight.py" and tb.tb_frame.f_code.co_name not in {"require", "require_result"}:
            line = tb.tb_lineno
        tb = tb.tb_next
    return line


def diagnostic_detail(exc):
    # Never use repr/str(exc), server message, SQL text, or catalog values.
    if isinstance(exc, p.QueryIssue):
        detail = exc.detail if type(exc.detail) is str and exc.detail in p.QUERY_DETAILS else "policy_invalid"
        state = exc.sqlstate
        state = state if type(state) is str and p.re.fullmatch(r"[0-9A-Z]{5}", state) else "unavailable"
        return f"; detail {detail}; SQLSTATE {state}"
    return ""


def diagnostic_queries(conn, report=print):
    # Every structural key gets a separate read-only transaction. A query or
    # shape failure can be followed by the next key only after acknowledged
    # rollback. Never combine these results into a coherent snapshot.
    failures = []
    for key in p.STRUCTURAL_QUERIES:
        problem = None
        with read_transaction(conn):
            try:
                rows = p.query_metadata(conn, key)
            except p.Blocked as exc:
                if exc.code not in {"query_failed", "result_invalid", "result_limit"}:
                    raise
                problem = exc
        if problem is None:
            report(f"PASS structural {key}: {len(rows)} rows; rollback acknowledged")
        else:
            failures.append(key)
            report(f"HOLD structural {key}: {problem.code}; collector line {location(problem)}{diagnostic_detail(problem)}; rollback acknowledged")
    p.require(not failures, "contract_mismatch")


def verify_dummy(data):
    rpc = data["rpc"][0]
    matches = [r for r in data["routines"] if r["oid"] == rpc["oid"]]
    p.require(len(matches) == 1 and matches[0]["schema"] == "public" and
              matches[0]["name"] == "hg_admin_change_authorization" and
              matches[0]["raw_source"] == DUMMY_BODY and matches[0]["raw_binary"] is None and
              matches[0]["raw_sql_body"] is None and not any(rpc[k] for k in
              ("anon_execute", "authenticated_execute", "public_execute")), "deparse_unproven")


def structural_phase(conn, report=print):
    diagnostic_queries(conn, report)
    with read_transaction(conn):
        result = p.collect_catalogs(conn, stage="structural")
        verify_dummy(result["catalogs"])
        receipt = result["inventory_sha256"]
    report("PASS coherent structural contract; rollback acknowledged")
    report(f"Synthetic inventory SHA-256: {receipt}")
    return receipt


def definition_phase(conn, receipt, approved, report=print):
    p.require(approved is True and isinstance(receipt, str) and bool(p.HEX.fullmatch(receipt)), "approval_required")
    with read_transaction(conn):
        # Recollect, check the exact harmless body and establish the genuine
        # reviewed definition gate in the SAME snapshot before the query.
        result = p.collect_catalogs(conn, stage="structural")
        data = result["catalogs"]
        verify_dummy(data)
        gate = p.DefinitionGate(p.approve_definition(data, receipt, approved), id(conn))
        definition = p.query_metadata(conn, "rpc_definition", definition_gate=gate)[0]
        rpc = data["rpc"][0]
        p.require(definition["oid"] == rpc["oid"] and bool(p.HEX.fullmatch(definition["fingerprint"])) and
                  definition["owner"] == rpc["owner_oid"] and definition["config"] == rpc["config"] and
                  definition["acl"] == rpc["raw_acl"] and DUMMY_BODY in definition["definition"], "rpc_mismatch")
        fingerprint = definition["fingerprint"]
    report("PASS separately acknowledged dummy definition; rollback acknowledged")
    report(f"Synthetic definition SHA-256: {fingerprint}")


def verify_backend(driver, tag, identity):
    verifier = connect_local(driver, tag + "-verify")
    primary = None
    try:
        check_local(verifier, tag + "-verify")
        current = p.read_identity(verifier, tag + "-verify")
        p.require(p.distinct_backends(identity, current, tag), "identity_invalid")
        p.verify_absence(verifier, tag, identity)
    except BaseException as exc:
        primary = exc
        raise
    finally:
        try:
            p.close_checked(verifier)
        except BaseException:
            if primary is not None:
                raise p.PhaseFailure(p.code_of(primary), ["cleanup_uncertain"]) from None
            raise


def run_phase(driver, phase, report=print):
    tag = "hg-preflight97-" + uuid.uuid4().hex
    conn = None
    identity = None
    primary = None
    cleanup = []
    closed = False
    result = None
    try:
        conn = connect_local(driver, tag)
        check_local(conn, tag)
        identity = p.read_identity(conn, tag)
        result = phase(conn, report)
    except BaseException as exc:
        primary = exc
        if isinstance(exc, p.PhaseFailure):
            cleanup.extend(exc.cleanup)
    finally:
        if conn is not None:
            try:
                if not conn.closed and conn.info.transaction_status != 0:
                    p.rollback(conn)
            except BaseException:
                cleanup.append("cleanup_uncertain")
            try:
                p.close_checked(conn)
                closed = True
            except BaseException:
                cleanup.append("cleanup_uncertain")
        # Independent backend observation is eligible only after a trusted
        # original identity. No retry/fallback on unverified identity.
        if identity is not None and closed:
            try:
                verify_backend(driver, tag, identity)
                report("PASS independent exact backend absence; verifier closed")
            except BaseException as exc:
                cleanup.append(p.code_of(exc))
                if isinstance(exc, p.PhaseFailure):
                    cleanup.extend(exc.cleanup)
        else:
            cleanup.append("cleanup_uncertain")
    if primary is not None:
        report(f"HOLD {p.code_of(primary)}; collector line {location(primary)}{diagnostic_detail(primary)}")
    if cleanup:
        report("HOLD backend cleanup: " + ",".join(cleanup))
    if primary is not None or cleanup:
        raise p.PhaseFailure(p.code_of(primary) if primary is not None else "cleanup_uncertain", cleanup)
    return result


def parse_approval(argv):
    if argv == ["--approve-local-catalog-compatibility"]:
        return False
    if argv == ["--approve-local-catalog-compatibility", "--approve-local-dummy-definition"]:
        return True
    raise p.Blocked("approval_required")


def main(argv=None):
    try:
        definition = parse_approval(sys.argv[1:] if argv is None else argv)
        p.check_environment(os.environ)
        driver = p.check_runtime()
        # SIGTERM becomes an interruption, not a purported clean pass.
        def stop(_signum, _frame):
            raise KeyboardInterrupt
        signal.signal(signal.SIGTERM, stop)
        receipt = run_phase(driver, structural_phase)
        if definition:
            run_phase(driver, lambda conn, report: definition_phase(conn, receipt, True, report))
        else:
            print("Definition stage withheld: separate acknowledgement absent")
        print("PASS local catalog compatibility (requested stages only)")
        return 0
    except BaseException as exc:
        print(f"HOLD local catalog compatibility: {p.code_of(exc)}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
