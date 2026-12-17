<p align="center">
  <img src="./images/logo.png" alt="VeritySec" width="120">
</p>

<h1 align="center">VeritySec</h1>

<p align="center">
  <strong>Intelligent security assessment — from objective to evidence.</strong>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &middot;
  <a href="docs/en-US/README.md">Documentation</a> &middot;
  <a href="docs/en-US/security-hardening.md">Security Hardening</a> &middot;
  <a href="https://discord.gg/R3jqXn2Gn">Discord</a>
</p>

> [!IMPORTANT]
> Use VeritySec only on systems you own or are explicitly authorized to test. Review the [security model](docs/en-US/security-model.md) and [hardening guide](docs/en-US/security-hardening.md) before enabling WebShell, C2, or high-risk tool capabilities.

---

## What is VeritySec?

**The user should not need to be a security expert to request a security assessment.**

VeritySec is a self-hosted security assessment environment. You describe what you want tested — a web application, an API, a network, an APK, a cloud account. The system understands the target, determines what needs to be examined, identifies the capabilities required, executes authorized tests, preserves evidence, and communicates what has and has not been established.

A pentesting tool executes security tests. An assessment system determines which tests are necessary. VeritySec is an assessment environment: it discovers what needs testing, identifies missing capabilities, coordinates execution, preserves evidence, and evaluates what has actually been verified — across multiple sessions, models, and restarts.

The intelligence can change. The assessment, its evidence, its knowledge, and its progress persist.

---

## How it works

```
User objective
      │
      ▼
Understand the target
      │
      ▼
Discover its components
      │
      ▼
Determine assessment requirements
      │
      ▼
Construct assessment plan
      │
      ▼
Check available capabilities
      │
      ▼
Execute authorized tests
      │
      ▼
Collect and preserve evidence
      │
      ▼
Evaluate findings
      │
      ▼
Evaluate assessment coverage
      │
      ▼
Produce report
      │
      ▼
Preserve assessment state
```

The agent does not decide that the assessment is complete merely because it has stopped calling tools. The environment evaluates completion against the assessment objectives, required evidence, and unresolved work.

Each step is durable. If a session ends mid-assessment, the environment preserves the state — what was tested, what was found, what evidence was collected, what still needs work. The next session picks up from where it left off.

---

## What it can assess

| Domain | Status | Description |
|---|---|---|
| **Web applications** | Implemented | Recon, authentication, authorization, injection, XSS, business logic, data exposure, configuration |
| **APIs** | Implemented | Discovery, authentication, BOLA/BFLA authorization, input validation, rate limiting, data exposure |
| **Cloud infrastructure** | Implemented | IAM, storage, network, compute, containers, secrets management, logging |
| **Mobile applications** | Planned | Static analysis, storage, network, authentication, cryptography, runtime, backend APIs |
| **IoT devices** | Planned | Firmware analysis, authentication, network services, update mechanisms, cloud communication |

**Implemented** — the assessment domain definition, intent classification, and plan generation exist in the codebase.

**Planned** — the domain is defined and the classifier can identify these targets, but end-to-end assessment workflows have not been completed.

The Assessment Intelligence layer accepts any target — a URL, a file, an IP, an app store link, a PDF, a screenshot — and classifies it into the appropriate assessment domains. File classification supports APKs, IPAs, firmware images, PDFs (with OCR), images (with OCR), network captures, source code, archives, certificates, configuration files, and infrastructure-as-code.

---

## Architecture

### The Environment

The central concept is the **Environment** — a persistent context that owns the state of a security engagement:

```
Environment: Acme Corp Assessment
│
├── System Memory       verified facts, scope, architecture notes
├── Knowledge Memory    evidence, hypotheses, attack chains, vulnerability records
├── Work Memory         investigations, versioned plans, executions, checklists
├── Capabilities        tools, skills, agents available within this engagement
└── Governance          permissions, budgets, audit events, human approvals
```

An environment corresponds to a Project. Multiple agents, models, and sessions can operate within the same environment. When a session ends, the environment doesn't.

### Assessment Intelligence

The Assessment Intelligence layer sits between user intent and the environment's execution machinery:

| Responsibility | What it does |
|---|---|
| **Intent interpretation** | Natural language → assessment objectives and matched domains |
| **Target classification** | Files, URLs, IPs, app store links → assessment domains with confidence scores |
| **Plan generation** | Domain objectives → platform-filtered assessment plan with required and optional checks |
| **Plan expansion** | Runtime discoveries (e.g., mobile app reveals backend API) → expanded objectives |
| **Coverage analysis** | What was tested, what was blocked, what was not tested, and why |

### Capabilities

Capabilities are organized around what they accomplish, not which tool implements them:

| Capability | Possible implementations |
|---|---|
| Network discovery | Nmap, Masscan, Rustscan |
| Web fingerprinting | httpx, Nuclei, custom HTTP checks |
| Web vulnerability assessment | Nuclei, SQLMap, Nikto, Dalfox |
| API schema analysis | GraphQL scanner, Arjun, API schema analyzer |
| Cloud configuration assessment | Prowler, Scout Suite, Checkov, Terrascan |
| Binary analysis | Binwalk, Ghidra, Radare2 |
| Container security | Trivy, Docker Bench, Kube-bench |
| Credential testing | Hashcat, John the Ripper |

The agent requests an outcome. The environment resolves the appropriate implementation based on availability, authorization, trust, and execution requirements.

90+ security tools are available as YAML recipes, executed in isolated Docker containers with bounded resources.

### Persistent Investigations

An investigation is a durable record that tracks what an agent is trying to answer, what it has tested, what evidence it has found, and what still needs work:

- **Checklists** — required questions the agent must answer with evidence before concluding
- **Versioned plans** — plans persist; replanning supersedes old plans without losing execution history
- **Action gate** — after N tool calls without a checklist update, the agent is blocked until it records a result
- **Budget tracking** — token budgets per investigation, enforced across continuations
- **Event history** — every decision, plan generation, step execution, and evidence link is recorded as a durable append-only event
- **Crash recovery** — on restart, running steps are reconciled against their execution records

### Governance

- **RBAC** — users, roles, scoped permissions, resource ownership
- **HITL** — approval modes, tool allowlists, audit-agent review, traceable decisions
- **Tool authorization** — every tool dispatch goes through the authorization layer; authorization cannot be bypassed by generating a plan
- **Evidence chain** — evidence must be tied to a specific tool execution before a finding is accepted; arbitrary evidence cannot be substituted
- **Prompt-injection guard** — tool results are scanned for instruction-injection patterns before reaching the model context
- **Cost tracking** — real-time token usage and cost (USD/KES), per-session and aggregate

---

## Assessment Coverage

A VeritySec report does not simply say "no vulnerabilities were found." It tells you:

| Assessment area | Result |
|---|---|
| **Tested** | What was successfully examined, with evidence |
| **Blocked** | What could not be tested and why (missing access, missing capability) |
| **Not tested** | What was in scope but not reached |
| **Inconclusive** | What was tested but produced ambiguous results |
| **Requires access** | What needs additional authorization or credentials |

This is considerably more useful than a list of tool outputs.

---

## Interface Preview

<div align="center">

### Chat Demo

<img src="./images/chat-demo.gif" alt="VeritySec Chat — from objective to assessment plan" width="100%">

*Describe what you need assessed. VeritySec interprets your objective, classifies the target, and builds an assessment plan.*

---

<table>
<tr>
<td width="50%" align="center">
<strong>Light Mode</strong><br/>
<img src="./images/dashboard.png" alt="Dashboard — Light" width="100%">
</td>
<td width="50%" align="center">
<strong>Dark Mode</strong><br/>
<img src="./images/dark.png" alt="Dashboard — Dark" width="100%">
</td>
</tr>
</table>

*Real-time dashboard: vulnerabilities, tool activity, token usage, and cost (USD/KES) in the navbar.*

<details>
<summary><strong>More screenshots</strong></summary>

<table>
<tr>
<td width="33%" align="center"><strong>Web Console</strong><br/><img src="./images/web-console.png" width="100%"></td>
<td width="33%" align="center"><strong>Task Management</strong><br/><img src="./images/task-management.png" width="100%"></td>
<td width="33%" align="center"><strong>Vulnerability Management</strong><br/><img src="./images/vulnerability-management.png" width="100%"></td>
</tr>
<tr>
<td width="33%" align="center"><strong>WebShell</strong><br/><img src="./images/webshell-management.png" width="100%"></td>
<td width="33%" align="center"><strong>MCP Integration</strong><br/><img src="./images/mcp-management.png" width="100%"></td>
<td width="33%" align="center"><strong>Knowledge Base</strong><br/><img src="./images/knowledge-base.png" width="100%"></td>
</tr>
<tr>
<td width="33%" align="center"><strong>Skills</strong><br/><img src="./images/skills.png" width="100%"></td>
<td width="33%" align="center"><strong>Multi-Agent</strong><br/><img src="./images/agent-management.png" width="100%"></td>
<td width="33%" align="center"><strong>Roles</strong><br/><img src="./images/role-management.png" width="100%"></td>
</tr>
<tr>
<td width="33%" align="center"><strong>Settings</strong><br/><img src="./images/settings.png" width="100%"></td>
<td width="33%" align="center"><strong>MCP stdio</strong><br/><img src="./images/mcp-stdio2.png" width="100%"></td>
<td width="33%" align="center"><strong>Burp Suite Plugin</strong><br/><img src="./images/plugins.png" width="100%"></td>
</tr>
</table>

</details>
</div>

---

## Quick Start

**Prerequisites:** Go 1.25+ &middot; Python 3.10+ &middot; Docker (recommended)

```bash
git clone git@github.com:Neville777/VeritySec.git
cd VeritySec
chmod +x run.sh && ./run.sh
```

`run.sh` checks Go and Python, creates a virtualenv, installs dependencies, builds the binary, and starts the server with HTTPS (self-signed TLS).

**After launch:**

1. Terminal shows `● ONLINE` with the Web UI URL
2. Open the URL and accept the self-signed certificate warning
3. Store the one-time `admin` password from `ADMIN SETUP REQUIRED`
4. Go to **Settings → AI Channel Configuration** and add your provider:

```yaml
ai:
  default_channel: anthropic-main
  channels:
    anthropic-main:
      provider: anthropic
      api_key: "${ANTHROPIC_API_KEY}"
      base_url: "https://api.anthropic.com/v1"
      model: "claude-sonnet-4-20250514"
```

**Alternative providers:** OpenAI, DeepSeek, OpenRouter, Google, SilkCompute, or any OpenAI-compatible endpoint.

<details>
<summary><strong>Alternative launch methods</strong></summary>

```bash
# Plain HTTP (no TLS)
./run.sh --http

# Direct Go run
go run ./cmd/server --https

# Manual build
go build -o veritysec ./cmd/server
./veritysec --https

# Docker build (if Go not installed locally)
docker run --rm -v "$(pwd)":/app -v go-mod-cache:/go/pkg/mod -w /app \
  golang:1.25 bash -c 'CGO_ENABLED=1 go build -buildvcs=false -o veritysec ./cmd/server'
./veritysec --https
```

</details>

---

## Your first assessment

Describe the target. VeritySec handles the rest:

```
Assess the security of https://staging.example.com — it's a web application
with a REST API. I have admin credentials.
```

The system will:
1. Classify the target (web application + API)
2. Determine the assessment objectives (recon, auth, injection, XSS, business logic, API security, data exposure, configuration)
3. Check available capabilities (which tools are installed and authorized)
4. Generate an assessment plan
5. Execute authorized tests, collecting evidence at each step
6. Evaluate coverage — what was tested, what was blocked, what needs attention
7. Produce a report with evidence-backed findings

For longer engagements, create a persistent investigation:

```bash
curl -sk https://localhost:8765/api/investigations \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "conversation_id": "<your-conversation-id>",
    "case_id": "staging-assessment",
    "title": "Staging App Security Assessment",
    "objective": "Full security assessment of https://staging.example.com",
    "budget_tokens": 200000,
    "checks": [
      {"check_id": "recon", "question": "Attack surface mapped?", "required": true},
      {"check_id": "auth", "question": "Authentication mechanisms tested?", "required": true},
      {"check_id": "authz", "question": "Authorization and access control verified?", "required": true},
      {"check_id": "injection", "question": "Injection vectors tested?", "required": true},
      {"check_id": "api", "question": "API endpoints assessed?", "required": true},
      {"check_id": "data", "question": "Data exposure risks evaluated?", "required": true}
    ]
  }'
```

The investigation persists across sessions. If you stop and come back, the assessment picks up from where it left off.

---

## Docker Tool Sandbox

The recommended way to run tools is inside the pre-built Docker image. This isolates every tool execution from the host, pins tool versions, and means you don't need to install anything on your machine.

```bash
# Standard build (~60 tools, ~2.5 GB)
docker build -t veritysec-tools:latest docker/tools

# With metasploit, msfvenom, and Ghidra (~4 GB)
docker build --build-arg WITH_HEAVY=true -t veritysec-tools:latest docker/tools
```

Rebuilding leaves the previous image and build layers on disk. Reclaim them with
`./scripts/clean-docker-space.sh` (dangling images + build cache older than 24h;
`--all` also clears the full build cache).

Enable sandbox mode in `config.yaml`:

```yaml
tool_execution:
  container_runtime: docker
  docker_image: veritysec-tools:latest
  network: host      # shares host network — VPN targets are reachable
  cap_add: [NET_RAW] # required for nmap/ping
  memory: 1g
  pids_limit: 256
```

`network: host` is what makes HackTheBox, OSCP, and other VPN-connected labs work. The container inherits your host's network interfaces including `tun0`.

---

## Multi-Agent Architecture

```
                    ┌─────────────────────┐
                    │    Orchestrator      │
                    │  (Plan / Supervisor) │
                    └─────────┬───────────┘
              ┌───────────────┼───────────────┐
              ▼               ▼               ▼
        ┌──────────┐   ┌──────────┐   ┌──────────┐
        │  Recon   │   │  Vuln    │   │ Exploit  │
        │  Agent   │   │  Triage  │   │  Agent   │
        └────┬─────┘   └────┬─────┘   └────┬─────┘
             │              │              │
        ┌────▼─────┐   ┌────▼─────┐   ┌────▼─────┐
        │ nmap     │   │ nuclei   │   │ sqlmap   │
        │ subfinder│   │ wpscan   │   │ metasploit│
        │ amass    │   │ trivy    │   │ pwntools │
        └──────────┘   └──────────┘   └──────────┘
```

16 specialized agents cover the full engagement lifecycle. 23 skills provide reusable playbooks. Single agent, Deep orchestration, Plan-Execute, and Supervisor patterns are supported.

---

## Configuration

Copy [`config.example.yaml`](config.example.yaml) and configure at minimum:

```yaml
server:
  host: "127.0.0.1"
  port: 8765
ai:
  default_channel: my-channel
  channels:
    my-channel:
      provider: openai_compatible   # or: anthropic, google, deepseek, custom
      api_key: "${MY_API_KEY}"
      base_url: "https://api.openai.com/v1"
      model: "gpt-4o"
```

Do not commit real credentials. See [Configuration](docs/en-US/configuration.md) and [Security Hardening](docs/en-US/security-hardening.md).

---

## Upgrade

**Preferred:** Use the web UI (**Settings → One-click update**) or the CLI:

```bash
./veritysec -update          # pull, rebuild, swap binary
./veritysec -check-update    # check only
./veritysec -update-rollback # revert to previous version
```

**Manual:**
```bash
chmod +x upgrade.sh && ./upgrade.sh --yes
```

Your `config.yaml`, `tools/`, `roles/`, `skills/`, `agents/`, and `data/` are always preserved.

---

## Project Layout

```
VeritySec/
├── cmd/                  # Server and MCP stdio entrypoints
├── internal/             # Core platform
│   ├── assessment/       # Assessment Intelligence: domains, classifier, planner, coverage
│   ├── adaptive/         # Adaptive controller: deterministic and model-backed evaluator/planner
│   ├── investigation/    # Investigation domain model and tool dispatcher
│   ├── multiagent/       # Eino agent runners, action gate, toolregistry
│   ├── database/         # Persistent state: investigations, plans, evidence, executions
│   ├── mcp/              # MCP server, tool authorization, execution service
│   ├── handler/          # HTTP API handlers
│   ├── security/         # RBAC, process isolation, executor
│   └── ...
├── assessments/          # Domain definitions (web, API, cloud, mobile, IoT)
├── web/                  # SPA frontend + templates
├── docker/tools/         # Dockerfile for the veritysec-tools sandbox image
├── tools/                # 90+ YAML tool recipes
├── roles/                # 15 security testing roles
├── skills/               # 23 agent skill playbooks
├── agents/               # 16 multi-agent definitions
├── knowledge_base/       # 38 security topic directories (RAG)
├── plugins/              # Burp Suite + browser extensions
├── docs/                 # Full documentation (EN)
├── config.example.yaml   # Configuration template
├── run.sh                # One-command launcher
└── upgrade.sh            # Upgrade script
```

---

## Authorized Operations

- **WebShell** — connection management, virtual terminal, file operations, AI-assisted workflows
- **Built-in C2** — listeners, encrypted beacons, sessions, task queues, payload helpers, live events
- **Chatbot integrations** — Telegram, Slack, Discord, WeChat, WeCom, DingTalk, Lark, QQ Bot
- **Plugins** — Burp Suite extension (proxy + analyze), Browser extension (capture DevTools traffic)

> WebShell, C2, and high-risk capabilities are for authorized testing only. See the [security model](docs/en-US/security-model.md).

---

## Documentation

| Audience | Path |
|---|---|
| **Getting started** | [Deployment](docs/en-US/deployment.md) → [Configuration](docs/en-US/configuration.md) → [Troubleshooting](docs/en-US/troubleshooting.md) |
| **Operators** | [Config profiles](docs/en-US/configuration-profiles.md) → [Security hardening](docs/en-US/security-hardening.md) → [Runbooks](docs/en-US/runbooks.md) |
| **Integrators** | [API reference](docs/en-US/api-reference.md) → [API recipes](docs/en-US/api-recipes.md) → [MCP federation](docs/en-US/mcp-federation.md) |
| **Contributors** | [Developer guide](docs/en-US/developer-guide.md) → [Testing](docs/en-US/testing.md) → [Contributing](docs/en-US/contributing-guide.md) |
| **Full index** | [All documentation](docs/en-US/README.md) |

---

## Recognition

<table>
<tr>
<td width="50%">
<a href="https://github.com/knownsec/404StarLink">
<img src="./images/404StarLinkLogo.png" width="50%" alt="404Starlink">
</a><br/>
Member of <strong>404Starlink</strong>
</td>
<td width="50%">
<a href="https://zc.tencent.com/competition/competitionHackathon?code=cha004">
<img src="./images/tch.png" width="50%" alt="TCH">
</a><br/>
<strong>TCH Top-Ranked</strong> Intelligent Pentest Project
</td>
</tr>
</table>

---

## Community

- **Discord**: [Join the server](https://discord.gg/R3jqXn2Gn)
- **Issues**: [Report bugs or request features](https://github.com/Neville777/VeritySec/issues)

---

## License

Apache License 2.0 — see [LICENSE](LICENSE).

---

## Disclaimer

**This tool is for educational and authorized security testing only.**

By using VeritySec, you agree to:
- Use it only on systems where you have **explicit written authorization**
- Comply with all applicable laws, regulations, and ethical standards
- Take full responsibility for any unauthorized use or misuse

The developers are not responsible for any misuse. See [SECURITY.md](SECURITY.md) for vulnerability reporting.

---

<p align="center">
  Built with Go &middot; Powered by Eino &middot; Licensed under Apache 2.0
</p>
