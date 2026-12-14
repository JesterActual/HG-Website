# Step 50d.64 — DEV rollback runner (offline review)

**Status: review-only. No Supabase SQL execution or production changes.**

This directory holds the fail-closed test runner and fake-connection unit tests for PR #52. The runner validates the exact reviewed SQL Git blob by default and refuses to connect to a database unless separate execution approval flags and the correct HostileGround-DEV connection configuration are provided.

Run the **offline-only** unit tests:

```sh
cd tools/dev_authz
python -m unittest -v test_dev_authz_rollback_runner.py
```

No SQL has been executed against Supabase. The 14 offline tests use fake connections and check cleanup after success, SQL errors, rollback failures, assertion failures, baseline mismatches, and unsafe connection settings. Fake tests are not proof of real Psycopg execution, PostgreSQL syntax, JWT security, or concurrent requests.

**Do not** run the database execution mode as part of this PR. Do not enable administrative writes or grant EXECUTE to application roles. Keep PR #52 unmerged and production unchanged. The full technical review and original locally tested artifact are in the Step 50d.64 review package.
The dedicated GitHub Actions workflow (`DEV rollback runner offline tests`) runs only Python syntax checks and fake-connection tests. It contains no database credential, no live execution flag and no remote SQL step. The runner rejects unexpected libpq parameters and inherited `PG*` environment options; a separate approval is required before any live run.
