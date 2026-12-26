# Steps 50d.75–50d.78 — disposable PostgreSQL driver probe

Review only. No automatic integration execution. Each future execution requires separate approval.

Requires a trusted local Linux Docker daemon, Bash, GNU timeout and Python 3.
The manual command is `bash tools/dev_authz/run_local_postgres_probe.sh --approve-local-synthetic-probe`.
The reviewed platform is **linux/amd64** only (Debian Bookworm, glibc,
CPython 3.12). The shell uses fixed official image manifest digests, an explicit
platform for pull/build/run, and a hash-locked wheel-only pip install. No
environment-supplied dependency pins or mutable tags are accepted.

### Immutable dependency evidence — 2026-12-24

Docker Hub's official library tag metadata was matched to the registry index
and its linux/amd64 child manifest. The raw index, child manifest and image
configuration bytes were independently SHA-256 hashed and matched to their
descriptors; the configuration confirms OS/architecture and version. Image
layers were not pulled or executed during Step 50d.75.

- [Docker Hub postgres:16-bookworm](https://hub.docker.com/v2/repositories/library/postgres/tags/16-bookworm)
  - Index: `sha256:13549a9e842d6c688c77087e518976f54fa998fb961eeb642e9f86ff0af27caa`
  - linux/amd64 manifest (used): `sha256:da65aeb3d0418e47f1939a325595e6d33d2679bba09a8b52dbca501ce9f705f6`
  - Config: `sha256:2124713147eba71a96bc8d4ba2614cb30f5ff42da4326afaaaff0f53cfdd5164`
  - Version: PG_MAJOR=16, PG_VERSION=16.16-1.pgdg12+1
- [Docker Hub python:3.12-slim-bookworm](https://hub.docker.com/v2/repositories/library/python/tags/3.12-slim-bookworm)
  - Index: `sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2`
  - linux/amd64 manifest (used): `sha256:139b4d7d7a59d354cc889099e972f4b3e1652b71ee03209024e74c76660d8ac7`
  - Config: `sha256:979e616872f487315bfcbf0363702aec93e81d3caa74ffd134082fa0e0631c68`
  - Version: PYTHON_VERSION=3.12.16

PyPI release JSON was checked against SHA-256 calculated over each downloaded
wheel; wheel METADATA was read without installing or importing packages.

- [psycopg 3.2.9](https://pypi.org/pypi/psycopg/3.2.9/json)
  - Wheel: `psycopg-3.2.9-py3-none-any.whl`
  - SHA-256: `01a8dadccdaac2123c916208c96e06631641c0566b22005493f09663c7a8d3b6`
- [psycopg-binary 3.2.9](https://pypi.org/pypi/psycopg-binary/3.2.9/json)
  - Wheel: `psycopg_binary-3.2.9-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl`
  - SHA-256: `76eddaf7fef1d0994e3d536ad48aa75034663d3a07f6f7e3e601105ae73aeff6`
- [typing-extensions 4.15.0](https://pypi.org/pypi/typing-extensions/4.15.0/json)
  - Wheel: `typing_extensions-4.15.0-py3-none-any.whl`
  - SHA-256: `f0fa19c6845758ab08074a0cfa8b7aecb71c999ca73d62883bc25cc018c4e548`

Psycopg's wheel METADATA requires typing-extensions >=4.6 on Python <3.13;
4.15.0 satisfies that requirement and has no further runtime dependencies.
The backports.zoneinfo marker applies only below Python 3.9 and tzdata only
on Windows. No optional extras are requested; psycopg-binary is explicitly
pinned and has no additional runtime dependencies. Any newly required
dependency fails the hash-locked install rather than being silently installed.
The build also runs pip check.

Step 50d.75 static checks: Bash syntax parsing and Python AST parsing of the probe and
rollback runner only. No imports, execution, containers, SQL, or databases
were used. Hash verification is not a vulnerability scan or runtime test.
Record the image digests, platform, server and libpq versions in any later
approved run report.

Both runtime containers use --network none and a dedicated Unix socket volume;
no ports are published. Only the baseline query is patched to refer to a synthetic
table. No authorization SQL file is mounted, loaded or executed. No Supabase
credentials are supplied. Registry access is needed for acquisition/build only.
Individual Docker operations and the client run have time limits.
Cleanup checks named containers, volumes and generated image tag for absence.
Base images and build cache may remain. Daemon failure, asynchronous build
completion or forced termination may require manual inspection; do not claim
cleanup verified when the daemon cannot be queried.

Five scenarios: successful multi-result handling, SQL error, failed summary,
missing summary and duplicate summary. Independent row-content checks follow each.
This is not a test of authorization SQL, JWTs, permissions, Supabase configuration
or nontransactional effects. The runtime evidence below applies only to the synthetic probe and its tested platform.
Keep PR #52 and PR #57 unmerged pending separate approval.

## Step 50d.76 — local integration acceptance (2026-12-25)

Evidence scope: workstation operator-provided terminal screenshots, including the
detached Git checkout, preflight, execution output and subsequent Docker inventory.
The execution was performed on the operator's workstation, not in CI or by the
review service. Local logs were retained by the operator; this is a summary of
the observed terminal evidence rather than an attached raw log.

- Exact tested commit: `d009d838a2ebae5fe68feaab442a59f464bf3555`.
- Windows Docker Desktop 4.103.0, WSL2 3.0.5.0, Ubuntu 24.04.5 LTS,
  Docker CLI 29.10.2, Linux x86_64 engine; default local Unix socket
  (`unix:///var/run/docker.sock`), default local Docker builder.
- Working tree clean before and after execution; no containers, volumes or
  images before the initial attempt. No Docker host, context or builder
  overrides present at preflight. Bash syntax check passed.
- First attempt exited 1 at image acquisition because the configured Windows
  Docker credential helper was not on the WSL PATH. Named-resource cleanup
  reported success; no test scenarios ran.
- Second attempt used a separate temporary credential-free Docker CLI
  configuration for public-image acquisition, with the default context and
  local engine rechecked. The original Docker configuration was not edited.
  The hash-locked install selected all three reviewed wheels; pip check
  reported `No broken requirements found.`
- Observed runtime: Psycopg 3.2.9, libpq 170005 (17.5),
  PostgreSQL 160016 (16.16); reviewed linux/amd64 images and wheel pins above.
- All five scenarios passed: multi-result success, SQL error, failed summary,
  missing summary, duplicate summary. In every case the probe required a
  closed connection and independently verified the unchanged synthetic row
  content on a separate connection, in addition to runner baseline checks.

Observed successful terminal output:

```text
Psycopg 3.2.9 libpq 170005 PostgreSQL 160016
PASS: five synthetic scenarios, independent row-content checks
Named probe resources absent after cleanup
Harness exit code: 0
```

Post-run independent inventory: `docker ps -a` and `docker volume ls`
were empty; `docker image ls` showed only the approved PostgreSQL base
image at its pinned digest (no generated probe image); `git status --short`
was empty. Base image retention and uninspected build cache are expected;
no global Docker prune was performed. First and second attempt logs remain
local to the operator. The successful run does not constitute execution or
validation of the separate authorization SQL.

## Step 50d.77 — technical and security review

Review scope is the exact tested commit and its unchanged rollback runner.

- Dependency integrity: immutable linux/amd64 image manifests, exact wheel
  hashes including the transitive dependency, wheel-only hash-enforced install.
- Execution gates and isolation: explicit manual acknowledgement, default
  context and Unix-socket endpoint checks, separate uniquely named containers
  and volumes, no published ports, network-none at runtime; read-only client
  filesystem and source mounts, non-root user, dropped capabilities and
  no-new-privileges. Local trust authentication is confined to the disposable
  socket-only database; it is not a DEV or production authentication pattern.
- Connection and test behavior: fixed local database/socket/user, inherited
  PG* and DEV DSN variables rejected by the probe, server version and Unix
  connection verified. Only the synthetic baseline and bodies are exercised;
  the separate authorization SQL is never mounted or loaded, and the module's
  DEV execution entry point is not called.
- Cleanup and time bounds: bounded Docker operations, readiness and client
  run, EXIT/INT/TERM handling with named-resource absence verification. The
  successful run and independent inventory corroborate cleanup.
- Existing offline CI: at the tested commit, the [offline workflow run
  51654033171](https://github.com/JesterActual/HG-Website/actions/runs/51654033171)
  completed successfully. Its logged Python compilation and 24 simulated
  connection unit tests passed, with an empty DEV DSN; no probe or database
  execution. CI compiles the pre-existing runner and its tests, not the
  new probe/shell script; the latter had separate static checks.

Step 50d.77 operational conditions and limitations (historical): before each separately approved run,
verify the exact checkout, trusted local daemon and selected local builder,
and reject DOCKER_HOST, DOCKER_CONTEXT and BUILDX_BUILDER overrides; use a
credential-free temporary CLI config if the public registry credential helper
is unavailable. The harness checks host and context, but does not itself
reject BUILDX_BUILDER or independently establish that the selected builder is
local; this manual preflight is mandatory. It must not be used on a shared,
untrusted or remote daemon. Forced termination or daemon failure can prevent
cleanup; verify inventory independently. No vulnerability scan, concurrency,
actual authorization SQL, real JWT/permission enforcement, DEV/production
connectivity or nontransactional effects were tested. The synthetic run
validates the driver/rollback mechanism only, not readiness to enable writes.

No executable files were changed by Step 50d.77; no authorization SQL was
executed, no Supabase connections made, no EXECUTE grants or administrative
writes enabled, and no production changes made. PR #52 and PR #57 remain
draft and unmerged pending separate approval.

## Step 50d.78 — local builder enforcement and offline CI hardening

Before image acquisition or resource creation, the manual harness now rejects
nonempty DOCKER_HOST, DOCKER_CONTEXT, BUILDX_BUILDER, BUILDX_CONFIG, BUILDKIT_HOST
and DOCKER_BUILDKIT overrides. It checks that the selected context is default
and that the inspected endpoint is an existing local absolute Unix socket.
With that context explicitly selected it inspects only the named default
builder (no bootstrap or enumeration of other builders). Inspection failure,
unrecognized output, duplicate identifying fields, non-default or non-running
nodes, multiple nodes, non-Docker drivers, or an endpoint other than the
verified context/socket block execution. The pure metadata parser reads
inspection text only. The actual build explicitly uses
`docker --context default buildx build --builder default --load`; all
container, volume, image and cleanup operations explicitly use the default
context. Image digests, wheel hashes, synthetic SQL, rollback runner and
client probe remain unchanged.

Docker's [builder documentation](https://docs.docker.com/build/builders/) and
[Docker driver documentation](https://docs.docker.com/build/builders/drivers/docker/)
describe the default Engine-backed builder. The
[inspection command](https://docs.docker.com/reference/cli/docker/buildx/inspect/)
returns human-readable metadata; unknown layouts deliberately fail closed.
The probe still assumes a trusted workstation/daemon/CLI/config and cannot
attest that a Unix socket is not a proxy. Operator preflight and independent
cleanup inventory remain required. DOCKER_CONFIG may point to a separate,
trusted credential-free configuration for public registry downloads; do not
use an untrusted config or change the context during execution.

Offline CI now parses the Bash harness with bash -n, compiles the Python
probe, verifier and rollback runner/tests without importing the probe, and
runs pure text-fixture tests for the builder verifier alongside the existing
24 fake-connection tests. There are no Docker, network or database calls
in the verifier tests and no integration harness execution in CI.

The prior 5/5 runtime results apply to the exact Step 50d.76 commit, not
the newly changed shell/build selection. A later separately approved
local execution must revalidate compatibility of the hardened preflight
and build invocation. No authorization SQL, Supabase access, grants,
administrative writes or production changes are authorized.

## Step 50d.86 — expanded regression acceptance criteria (not executed)

The previously recorded five-scenario passes apply to earlier commits only.
At the new reviewed head, the isolated probe also requires coherent snapshot
and same-count drift, dummy fingerprint and denial, read-only rejection,
retagged PID/start verification, supervised success and the exact verified
division-by-zero failure, actual transaction-entry drift (no body submission,
acknowledged rollback, independent restoration), and a connected watchdog
timeout with a confirmed uncommitted synthetic write. The watchdog worker
is deliberately reaped; an independent fresh read-only check must find its
backend absent and the original row/privilege fingerprint unchanged. No
explicit rollback acknowledgement is expected from a force-killed worker.
The 8-second backend observation window is bounded by the existing server
and outer phase timeouts; query failures are not retried. The final named
Docker resource absence check and independent before/after inventory still
apply, including preservation of unrelated resources and expected base
image/build-cache retention. Only the approved, trusted local Docker
environment may be used, and only after separate execution approval.

## Step 50d.88 — operator regression blocked; cleanup verified

On the trusted Windows Docker Desktop/WSL2 Ubuntu workstation, the operator
checked out the exact PR #58 head
`97b298348c39cfba9f230c80b2b0a39d845f4f59`, with a clean worktree and
passing Bash syntax/local default Docker builder preflight. The pinned
Python image built; the root-stage runtime-lock SHA-256 verification,
hash-locked Psycopg 3.2.9 / psycopg-binary 3.2.9 / typing-extensions 4.15.0
wheel install and pip check passed. The initial probe fixture connection
was blocked by the runtime lock guard: `Reviewed runtime lock missing`.
The harness returned 1; the log recording returned 0. No expanded synthetic
scenario, transaction rollback, or connected watchdog result was reached.

The harness reported named resources absent after cleanup. Independent
operator screenshots of the default context showed zero containers, zero
volumes, no temporary probe image, the same five pre-existing images
(including unrelated project images and the pinned PostgreSQL base), the
unchanged reviewed HEAD, and clean Git status. Expected base image/build
cache retention is not a cleanup failure. No global prune was requested.
This is evidence of a failed regression with successful resource cleanup,
not a passing integration run or independent backend rollback proof.

Step 50d.89 corrects the likely runtime-lock parent-directory access issue
and the ambiguous error message. The exact permission failure was not
independently observed because the old diagnostic grouped all OSError
instances and the disposable image was cleaned up. Before retrying,
review the new exact commit and approve the local execution separately.
The next build must pass the final non-root access and hash gate. It must
then pass every expanded scenario and all independent rollback/backend
and Docker cleanup checks specified above. No authorization SQL or
Supabase connection is permitted.
