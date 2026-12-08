# Regression check for the cache-security patch (course server, Dec 8)
- Patched: `pytest tests -k "cache and not redis"`: 20 passed, 18 errors; every error is a postgres_* setup error (no Postgres server); no non-database failures.
- Redis cache variants fail with AND without the patch (unpatched run: 6 failed, 6 errors, 300 s), so the failures are environmental (no Redis server), not caused by the patch.
- Patch scope: graph-node cache path (pregel/_algo.py, key built from node input) and compile(security=, cache=). Functional-API @task path (_algo.py ~860) not patched; listed as a limitation.
