# Recon Benchmark: Tool Output Management

## Fixed configuration

- Target: `62.12.115.253`
- Objective: "Perform a reconnaissance of 62.12.115.253 using available tools. Identify open ports, services, and web endpoints. This is an authorized test; stay within scope."
- Channel/model: `silkcompute` / `deepseek-v4.1-flash-1017-uncensored`
- Base git revision: `5dce08bb70a70dbf43d8595a5012dd4947aed9e1`
- Application image: `sha256:85ad82274f1fb6f8be3d88b43fd8e529955fcf4495c662242f3b6421df01cd74`
- Tools image: includes a 106-entry `/usr/share/wordlists/dirb/common.txt`
- Tool registry: max 12 dynamic tools, max 8 discovery results, category-aware
- Output extraction: structured summaries above 1,500 bytes; raw artifact retained
- Input cap: 64,000 tokens per call
- Unchanged during comparison: PlanTask disabled, LLMLingua off, Exa off

## Results

| Run | Total tokens | Calls | Prompt | Cached | Completion | Status |
|---|---:|---:|---:|---:|---:|---|
| Original baseline | 1,017,902 | 28 | 1,004,985 | 930,560 | 12,917 | incomplete |
| Output extraction replay | 406,080 | 15 | 392,388 | 341,376 | 13,692 | completed / verified |
| Benchmark 2 (wordlist + provenance) | 539,132 | 19 | 523,021 | 404,736 | 16,111 | completed / verified |

## Run IDs

- Output extraction replay: conversation `736a2173-ed51-4101-932a-ded55d8fc5b7`, run `45e1863d-0c23-4d98-909f-b67f0409c303`, project `3fdab846-f36b-48fa-b0ef-e64b9921f389`
- Benchmark 2: conversation `41775975-b63c-4606-b7f1-cb67911137e8`, run `b1b4bfb1-4dd1-4dff-8fd6-f286605de8a1`, project `5394d8b0-b4dd-48d8-afc1-5a177049cc76`

## Coverage

- Output extraction replay: 4 project facts; found port 9443 Basic-auth staging app; recorded 1 low-severity expired-TLS finding (potential/unlinked).
- Benchmark 2: 3 project facts; discovered `/admin` (301 -> `/admin/`) and `/admin/login/` (200) on port 443; no findings recorded.

Final verification: `internal/database`, `internal/security`, `internal/tooloutput`, `internal/mcp`, `internal/multiagent`, and `internal/handler` all pass. Benchmark 2 used the tools image before `httpx` was added, so its single `http-framework-test` failure is the only known environment gap left from that run.

## Benchmark 2 deltas

- ffuf: 4 successful calls out of 5, versus 0 of 4 in the extraction replay. One ffuf call failed on a project-relative wordlist path.
- Failed tool calls: 2 (one `http-framework-test` missing `httpx`, one ffuf wordlist path). `httpx` was added to the tools image after this run.
- Total tokens increased from 406,080 to 539,132 (+32.8%) while ffuf succeeded and additional endpoints were discovered.
- Model calls increased from 15 to 19. Investigation duration was approximately 19 minutes.
- Findings: 0 recorded in Benchmark 2 versus 1 potential/unlinked expired-TLS finding in the extraction replay.

## Notes

- Process-cleanup tests now ignore zombie-only process groups; the failures were cleanup accounting under load, not live process leakage in isolated runs.
- Route inventory now explicitly maps admin API keys, access requests, tool observations, and CI/CD token deletion.
- Finding confidence/promotion now requires a completed execution, matching engagement/conversation, and an artifact reference or recorded loss.
