# Step 50d.75 — disposable PostgreSQL driver probe

Review only. No automatic CI execution. Do not run until separately approved.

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
layers were not pulled or executed.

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
A future approved build will also run pip check.

Static checks: Bash syntax parsing and Python AST parsing of the probe and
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
or nontransactional effects. The driver and environment remain unvalidated at runtime.
Keep PR #52 and PR #57 unmerged pending separate approval.
