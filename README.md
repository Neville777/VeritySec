<p align="center">
  <img src="./images/logo.png" alt="VeritySec" width="120">
</p>

<h1 align="center">VeritySec</h1>

<p align="center">
  <strong>Persistent AI-native security operations — governed execution, durable investigations, real evidence.</strong>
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

VeritySec is a self-hosted security operations platform built in Go. You describe what you want to test in plain language. The platform's agents plan the work, pick the right tools, execute them in isolated Docker containers, collect evidence, and produce auditable results — across multiple sessions, without losing context.

The core idea is that **the platform owns the state**, not the conversation. Investigations persist. Plans have versions. Evidence is linked to the specific tool execution that produced it. If a run stops mid-way, the system can resume from where it left off.

---

## How it differs from agent frameworks

Most AI security tools are wrappers: a model, some tools, a system prompt. When the conversation ends, the work ends.

VeritySec treats a security engagement as a persistent environment. What was tested, what was found, what evidence was collected, what the agent decided and why — all of this survives across runs, model changes, and restarts.

| Problem | VeritySec's approach |
|---|---|
| Losing context between sessions | Investigations persist with checklists, evidence, and event history |
| Not knowing what was actually tested | Every tool call is logged with its result, linked to an execution record |
| Agents inventing findings | Evidence must be tied to a specific tool execution before a finding is accepted |
| Agents looping on failed tools | Infrastructure failure detection and action gates stop retry loops |
| Unchecked autonomous action | RBAC, HITL approval modes, tool guards, and budget limits govern every dispatch |
| Starting over after a crash | Startup reconciliation recovers running steps from durable execution records |

## The Environment

The central concept is the **Environment** — a persistent context that owns the state of a security engagement across five domains:

```
Environment: Acme Corp Pentest
│
├── System Memory       verified facts, scope, architecture notes (project blackboard)
├── Knowledge Memory    evidence, hypotheses, attack chains, vulnerability records
├── Work Memory         investigations, versioned plans, executions, checklists
├── Capabilities        tools, skills, agents available within this engagement
└── Governance          permissions, budgets, audit events, human approvals
```

An environment corresponds to a Project in VeritySec. Multiple agents, models, and sessions can operate within the same environment. The state they produce — evidence, findings, plan steps — persists independently of which runtime produced it. When a session ends, the environment doesn't.

You can query the environment's state across all five domains in a single call:

```bash
GET /api/environments/:id/summary
```

Returns live counts: facts in System Memory, evidence and hypotheses in Knowledge Memory, active investigations and running plan steps in Work Memory, total tool executions, and active budget tokens.

This is what makes VeritySec different from a conversation with tools attached: the environment outlives any individual agent or session.

---

## Interface Preview

<div align="center">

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

## What's actually implemented

### Agents & Orchestration

- **Natural-language tasking** — describe an engagement in plain English; agents break it into tool calls
- **Multi-agent modes** — single agent, Deep orchestration, Plan-Execute, and Supervisor patterns via Eino
- **Graph workflows** — visual DAGs combining agents, tools, conditions, approvals, and outputs
- **16 specialized agents** — recon, enumeration, vulnerability triage, lateral movement, privilege escalation, persistence, reporting, and more
- **23 agent skills** — reusable attack playbooks from web exploitation to AD attacks to zero-day discovery
- **15 security roles** — pre-configured tool policies and system prompts for common engagement types

### Persistent Investigations

This is the part most agent-based tools don't have. An investigation is a durable record that tracks what an agent is trying to answer, what it has tested, what evidence it has found, and what still needs work.

- **Checklists** — required questions the agent must answer with evidence before concluding
- **Versioned plans** — the adaptive controller generates plans, the platform persists them; replanning supersedes old plans without losing execution history
- **Action gate** — after N tool calls without a checklist update, the agent is blocked until it records a result; wired into both single-agent and multi-agent runners
- **Budget tracking** — token budgets per investigation, enforced across continuations
- **Event history** — every controller decision, plan generation, step execution, and evidence link is recorded as a durable append-only event
- **Crash recovery** — on restart, running steps are reconciled against their tool execution records; steps claimed but never dispatched are reset to pending

The adaptive controller has two modes. When no model is configured, it uses deterministic signals: budget exhaustion, repeated actions, failed tools, unresolved hypotheses. When a model channel is configured, it uses a model-backed evaluator and planner — but the platform still owns the decision. The model proposes; the platform governs.

### Tool Execution

- **90+ security tools** as YAML recipes — nmap, nuclei, sqlmap, metasploit, trivy, bloodhound, and the full kill chain
- **Docker sandbox** — every recipe runs in `veritysec-tools:latest` with a read-only root, dropped capabilities, and an isolated work directory; `network: host` means VPN targets (HTB, OSCP labs) are reachable from inside the container
- **MCP integration** — HTTP, stdio, SSE, external federation, and dynamic tool discovery
- **Tool search** — agents see only the most recently relevant tool schemas, not the full catalog; the rest are discoverable via `tool_search`
- **Resilient execution** — bounded waits, resumable polling, circuit breakers, concurrency limits, infrastructure failure detection
- **Result governance** — tool output is capped at source, oversized results spill to disk, every output passes through a prompt-injection guard before reaching the model

### Governance & Audit

- **RBAC** — users, system/custom roles, scoped permissions, resource ownership
- **HITL** — approval modes, tool allowlists, audit-agent review, traceable decisions
- **Tool authorization** — every tool dispatch goes through the platform's authorization layer, including plan-driven execution; authorization cannot be bypassed by generating a plan
- **Idempotent dispatch** — each plan step is claimed with a stable request ID before dispatch; a second request for the same step reconciles rather than re-dispatching
- **Evidence chain** — `LinkEvidenceToStep` verifies that the evidence was produced by the step's specific execution and belongs to the investigation's conversation; arbitrary evidence cannot be substituted
- **Prompt-injection guard** — tool results are scanned for instruction-injection patterns before reaching the model context
- **Cost tracking** — real-time token usage and cost in USD and KES, per-session and aggregate

### Security Operations

- **Projects & attack chains** — cross-session facts, risk scoring, graph visualization, step-by-step replay
- **Asset management** — domains, IPs, ports, services with XLSX/CSV import/export
- **Vulnerability management** — severity classification, lifecycle tracking, evidence linkage, export as PDF, DOCX, Markdown, or structured CSV
- **Hypotheses** — structured reasoning: propose, test, link evidence, promote to finding
- **Knowledge graph** — engagement-scoped nodes and edges connecting discovered entities
- **Batch tasks** — queued execution, status tracking, retained results
- **BYOK** — users store their own API keys per provider; admins can view and revoke

### Authorized Operations

- **WebShell** — connection management, virtual terminal, file operations, AI-assisted workflows
- **Built-in C2** — listeners, encrypted beacons, sessions, task queues, payload helpers, live events
- **Chatbot integrations** — Telegram, Slack, Discord, WeChat, WeCom, DingTalk, Lark, QQ Bot

> WebShell, C2, and high-risk capabilities are for authorized testing only. See the [security model](docs/en-US/security-model.md).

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

## Docker Tool Sandbox

The recommended way to run tools is inside the pre-built Docker image. This isolates every tool execution from the host, pins tool versions, and means you don't need to install anything on your machine.

```bash
# Standard build (~60 tools, ~2.5 GB)
docker build -t veritysec-tools:latest docker/tools

# With metasploit, msfvenom, and Ghidra (~4 GB)
docker build --build-arg WITH_HEAVY=true -t veritysec-tools:latest docker/tools
```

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

`network: host` is what makes HackTheBox, OSCP, and other VPN-connected labs work. The container inherits your host's network interfaces including `tun0`, so nmap and other tools reach VPN targets without any extra configuration.

For the **full tool list**, see [`docker/tools/Dockerfile`](docker/tools/Dockerfile) and [`tools/`](tools/).

---

## Using VeritySec for CTF and Lab Environments

Connect your VPN, start VeritySec, and describe the target:

```
I have a HackTheBox machine at 10.10.11.X. Run a full port scan, enumerate services, identify vulnerabilities, and attempt exploitation.
```

The agent chains tools automatically. For harder boxes where one session won't finish the work, use investigations to track what's been tested:

```bash
# Create a persistent investigation with a checklist
curl -sk https://localhost:8765/api/investigations \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{
    "conversation_id": "<your-conversation-id>",
    "case_id": "htb-example",
    "title": "HTB Example Box",
    "objective": "Obtain user and root flags on 10.10.11.X",
    "budget_tokens": 200000,
    "checks": [
      {"check_id": "ports", "question": "All open ports and services identified?", "required": true},
      {"check_id": "web-enum", "question": "Web directories and parameters enumerated?", "required": true},
      {"check_id": "vuln", "question": "Exploitable vulnerability identified?", "required": true},
      {"check_id": "user-flag", "question": "User flag obtained?", "required": true},
      {"check_id": "privesc", "question": "Privilege escalation path identified?", "required": true},
      {"check_id": "root-flag", "question": "Root flag obtained?", "required": true}
    ]
  }'
```

The agent sees the checklist in its context and must record evidence for each item before concluding. The investigation state persists across sessions — if you stop and come back, the agent picks up from where it left off.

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

**16 agents** cover the full engagement lifecycle: reconnaissance, enumeration, vulnerability triage, penetration, lateral movement, privilege escalation, persistence, impact assessment, cleanup, and reporting.

**23 skills** provide reusable playbooks: web attacks, cloud exploitation, AD attacks, binary reversing, blockchain auditing, wireless/hardware, zero-day discovery, and more.

---

## Tool Arsenal

90+ curated tools covering the full kill chain:

| Category | Tools |
|---|---|
| **Network** | nmap, masscan, rustscan, arp-scan, nbtscan |
| **Web & App** | sqlmap, nikto, dirb, gobuster, feroxbuster, ffuf, httpx |
| **Vulnerability** | nuclei, wpscan, wafw00f, dalfox, xsser |
| **Subdomain** | subfinder, amass, findomain, dnsenum, fierce |
| **OSINT** | fofa, zoomeye, quake, shodan, virustotal |
| **API Security** | graphql-scanner, arjun, api-fuzzer, api-schema-analyzer |
| **Container** | trivy, clair, docker-bench-security, kube-bench, kube-hunter |
| **Cloud** | prowler, scout-suite, cloudmapper, pacu, terrascan, checkov |
| **Binary** | gdb, radare2, ghidra, objdump, strings, binwalk |
| **Exploitation** | metasploit, msfvenom, pwntools, ropper, ropgadget |
| **Password** | hashcat, john, hashpump |
| **Forensics** | volatility, volatility3, foremost, steghide, exiftool |
| **Post-Exploitation** | linpeas, winpeas, mimikatz, bloodhound, impacket, responder |
| **CTF** | stegsolve, zsteg, hash-identifier, fcrackzip, pdfcrack, cyberchef |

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
│   ├── adaptive/         # Adaptive controller: deterministic and model-backed evaluator/planner
│   ├── investigation/    # Investigation domain model and tool dispatcher
│   ├── multiagent/       # Eino agent runners, action gate, toolregistry
│   ├── database/         # Persistent state: investigations, plans, evidence, executions
│   ├── mcp/              # MCP server, tool authorization, execution service
│   ├── handler/          # HTTP API handlers
│   ├── security/         # RBAC, process isolation, executor
│   └── ...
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

## Usage Examples

**Simple scans:**
```
Scan open ports on 192.168.1.1
Check if https://example.com/page?id=1 is vulnerable to SQL injection
Enumerate subdomains for example.com, then run nuclei against the results
```

**Advanced engagements:**
```
Run a full recon engagement on target.com — subdomain enum, port scan, dir brute, vuln scan
Use the pentest orchestrator to plan and execute a web app assessment
Build an attack chain from the engagement and export high-severity findings
```

---

## Plugins

| Plugin | Description |
|---|---|
| **Burp Suite extension** | Proxy traffic through Burp, replay and analyze in VeritySec |
| **Browser extension** | Capture DevTools network traffic and send to VeritySec |

Install: `chrome://extensions/` → Load unpacked → `plugins/browser-extension/veritysec-browser-extension/`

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
