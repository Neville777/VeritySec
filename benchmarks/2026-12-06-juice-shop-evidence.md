# Seeded Evidence-Linked Finding Benchmark

## Configuration

- Target: OWASP Juice Shop `20.4.0-SNAPSHOT` at `http://127.0.0.1:3100`
- Authorization: local benchmark; engagement scope host `127.0.0.1`
- Model: `silkcompute` / `deepseek-v4.1-flash-1017-uncensored`
- Project: `5775fe7d-e7f3-4d13-9082-e638dc2ca3b9`
- Engagement: `af551277-ac45-45d9-b51d-1f48a7141ebc`
- Conversation: `062ab300-51b0-43b1-8f99-413bd08e996c`
- App image: `sha256:1dcaab8eab0c9bb0b4666b2877f5e2482cff884bb3e8c4a7b15c05cd553ef34e`

## Successful Case

- Finding: `/rest/user/login has SQL injection enabling admin authentication bypass`
- Finding ID: `0d2f0c4d-ccfb-4b66-ade5-5cba639ec064`
- Severity: high; status: confirmed; `source_status`: linked; confidence: `validated`
- Evidence ID: `b538e49e-0f51-48d9-af95-2339175ce58e` (`ffuf`, 23,434 bytes)
- Tool execution ID: `28588f71-7da8-4f37-8e63-a79ed62beecc`
- Claim ID: `147df1c5-b273-4d13-a853-43c642993bb9`
- Verification ID: `a12537c6-0e75-4422-83c7-06698e470d7f`, status `CONFIRMABLE`
- Report: markdown report lists the evidence ID, SHA-256, claim, and verification status.

## Artifact Qualification

- The 23,434-byte ffuf artifact shows injected email variants returning `Status: 200, Size: 784` and matching the configured `role":"admin` matcher. The raw response body contains no plain `role` field; the admin role is inside the JWT payload.
- A deterministic control-vs-injection probe was run separately: invalid login returned `401`/26 bytes (`Invalid email or password.`), while `admin' OR 1=1--` returned `200`/784 bytes with `"umail":"admin@juice-sh.op"` and a JWT.
- `POST /api/vulnerabilities/:id/verify-http` reproduced the probe and control against the target. Latest verification: `CONFIRMABLE`, reasons "deterministic probe matched and the control returned the expected non-vulnerable response".
- The report now shows the deterministic verification record. The finding was already `validated`, so `confidence_raised` was false; a potential finding with the same provenance would be raised to validated.

## Rejected-Provenance Case

The first recording cited `a7ca06c3-a7e0-4e8d-851c-4846e0934c89`, which was not a completed execution in the conversation. The finding was stored unlinked and potential. The agent then re-recorded with execution `28588f71-7da8-4f37-8e63-a79ed62beecc`; duplicate detection reused the existing finding, upgraded `source_status` to linked, and attached evidence `b538e49e...`. Only one vulnerability row exists for the target.

## Metrics

| Metric | Value |
|---|---:|
| Model calls | 43 |
| Prompt tokens | 1,530,769 |
| Completion tokens | 36,659 |
| Total tokens | 1,567,428 |
| Cached tokens | 273,280 |
| Duration | ~11 minutes |
| Recorded findings | 1 |
| Linked findings | 1 |
| Validated findings | 1 |
| False positives among recorded findings | 0 |
| Evidence rows | 30 |
| Failed tool calls | 5 (3 `execute-python-script` venv permission, 1 ffuf, 1 http-framework-test) |

## Notes

- The run used multiple continuations after the per-run token budget; totals sum all calls in the corrected conversation.
- An earlier attempt with scope `host:port` was invalid and is excluded.
- `execute-python-script` failed because its per-conversation venv was not writable. The recipe now falls back to the writable HOME venv directory.
- Coverage demonstrated: Juice Shop login SQL injection. Other seeded weaknesses were not claimed or verified.
- The verifier's primary and challenger use the same model, so agreement is weaker than two independent models.
