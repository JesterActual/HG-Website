"""Offline-only validation of the explicitly inspected default Buildx builder.

No Docker invocation, sockets, database imports, or network operations.
Unrecognized/ambiguous inspection output must be rejected.
"""
import sys


def is_local_default_builder(inspection: str, expected_endpoint: str) -> bool:
    if not expected_endpoint.startswith("unix:///") or expected_endpoint == "unix:///":
        return False
    header = []
    node = []
    seen_nodes = False
    for line in inspection.splitlines():
        # Buildx emits builder/node identity fields at column zero. Nested
        # device Name fields and labels are indented and not node metadata.
        if line.rstrip() == "Nodes:":
            if seen_nodes:
                return False
            seen_nodes = True
            continue
        key, separator, value = line.partition(":")
        if separator and key in {"Name", "Driver", "Endpoint", "Status"}:
            (node if seen_nodes else header).append((key, value.strip()))
    # Exact field counts prevent duplicates, extra nodes, missing identity,
    # unexpected fields, and a remote/non-running endpoint from passing.
    if not seen_nodes or len(header) != 2 or dict(header) != {
        "Name": "default", "Driver": "docker"
    }:
        return False
    fields = dict(node)
    return (
        len(node) == 3
        and len(fields) == 3
        and fields.get("Name") == "default"
        and fields.get("Endpoint") in {"default", expected_endpoint}
        and fields.get("Status") == "running"
    )


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Expected exactly one verified Unix socket endpoint")
    if not is_local_default_builder(sys.stdin.read(), sys.argv[1]):
        raise SystemExit("Unverified default Buildx builder metadata")
