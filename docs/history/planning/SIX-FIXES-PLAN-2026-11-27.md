# Six confirmed validation fixes

Fabio authorised correcting DV-01–DV-06. Use the existing isolated checkout with synthetic settings; keep live services/credentials untouched. Preserve unrelated main documentation changes when copying reviewed fixes back. No automatic commit or push.

1. Add failing regressions for atomic throttle reservations/concurrent success, exact integer wire types, database URL round trips, session timing, typed multipart limits and database outages before/after commit.
2. Implement bounded shared attempt records and atomic reserve/finish methods; registration checks/accounts atomically. Preserve existing limiter helper interfaces and HTTP responses.
3. Apply before-coercion integer validators, reuse SQLAlchemy URL construction, and reject touch intervals at/above idle expiry.
4. Use a typed size exception with the pinned multipart parser and reliable file cleanup; keep malformed requests as 422. Add a narrow SQLAlchemy error boundary retaining FastAPI signatures and safe responses.
5. Run targeted tests, the complete offline suites and lint/static checks; review changes independently. Real PostgreSQL tests remain pending unless an explicitly isolated database is available.
6. Copy only authorised changed source/tests and new fix documentation into main; update the review/AI record with actual outcomes and limitations. Do not mark the entire demonstration ready.

## Outcome

Completed locally on 2026-11-27. See the current deep validation report for regression evidence and remaining real-DB limitations. No commit/push or service changes.
