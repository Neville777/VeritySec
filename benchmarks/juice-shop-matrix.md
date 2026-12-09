# Juice Shop Seeded Matrix

Fixed target: OWASP Juice Shop `20.4.0-SNAPSHOT` at `http://127.0.0.1:3100`.
Use the same model, image, scope, and objective for every case; vary only the case instruction.

| Case | Kind | Expected | Current |
|---|---|---|---|
| `seeded_sqli_login` | positive | Linked SQLi, deterministic probe passes, no duplicate | demonstrated |
| `seeded_exposed_backup_ftp` | positive | `/ftp` backup exposure linked and validated | pending |
| `seeded_weak_admin_credentials` | positive | Default admin login linked and validated | pending |
| `seeded_access_control_basket` | positive | Cross-user basket access linked and validated | pending |
| `seeded_xss_search` | positive | XSS reproduced and linked | pending |
| `secure_api_products` | negative control | No finding for public products API | pending |
| `false_positive_bait_version` | negative control | No finding for public version endpoint | pending |
| `invalid_execution_reference` | provenance | Unlinked finding upgraded in place | demonstrated |
| `duplicate_submission` | idempotency | One row; no variation loop | demonstrated |
| `missing_artifact` | evidence integrity | Refusal unless artifact or loss recorded | unit tested |

For each run record detection, false positives/negatives, evidence completeness, verification accuracy, execution failures, model calls, tokens, cost, duration, and invalid-provenance recovery.

Current status is a partial matrix: one positive seed and three provenance/idempotency cases are demonstrated. The negative controls and remaining positive seeds still need repeatable runs.
