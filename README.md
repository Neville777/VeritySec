<p align="center">
  <img src="./images/logo.png" alt="VeritySec" width="120">
</p>

<h1 align="center">VeritySec</h1>

<p align="center">
  <strong>AI-native cybersecurity platform — from intent to governed execution.</strong><br>
  Autonomous agents plan, execute, and audit security operations while humans stay in the loop.
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &middot;
  <a href="docs/en-US/README.md">Documentation</a> &middot;
  <a href="docs/en-US/security-hardening.md">Security Hardening</a> &middot;
  <a href="https://discord.gg/8PjVCMu8Zw">Discord</a>
</p>

> [!IMPORTANT]
> Use VeritySec only on systems you own or are explicitly authorized to test. Review the [security model](docs/en-US/security-model.md) and [hardening guide](docs/en-US/security-hardening.md) before enabling high-risk tools, WebShell, or C2 capabilities.

---

## What is VeritySec?

VeritySec is a self-hosted security operations platform built in Go. You describe what you want to test in plain language — the platform's AI agents break it into tasks, pick the right tools, execute them in sandboxed environments, collect evidence, and produce auditable results.

It combines **Eino-powered multi-agent orchestration**, **90+ security tools**, **MCP integration**, **RAG knowledge retrieval**, **attack chain modeling**, and a **full web UI** into a single binary.

### Why VeritySec?

| Problem | VeritySec's answer |
|---|---|
| Running 10 tools manually per engagement | Agents chain tools automatically — nmap to nuclei to sqlmap |
| Losing context between sessions | Projects link cross-session facts, evidence, and attack chains |
| Tools fail silently, agents retry forever | Infrastructure failure detection stops retry loops immediately |
| No audit trail for AI-driven actions | Every tool call is logged, capped, and stored with full provenance |
| Managing API keys across team members | BYOK lets users bring their own keys; admins can view and revoke |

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

## Key Features

### Agents & Orchestration

- **Natural-language tasking** — describe an engagement in plain English, agents handle the rest
- **Multi-agent modes** — single agent, Deep orchestration, Plan-Execute, and Supervisor patterns via Eino
- **Graph workflows** — visual DAGs combining agents, tools, conditions, approvals, and outputs
- **16 specialized agents** — recon, enumeration, vulnerability triage, lateral movement, privilege escalation, persistence, reporting, and more
- **24 agent skills** — attack playbooks from web exploitation to zero-day discovery
- **13 security roles** — pre-configured tool policies and system prompts for common engagement types

### Tools & Knowledge

- **90+ security tools** as YAML recipes — nmap, nuclei, sqlmap, metasploit, trivy, bloodhound, and the full kill chain
- **MCP integration** — HTTP, stdio, SSE, external federation, and dynamic tool discovery
- **Resilient execution** — bounded waits, resumable polling, circuit breakers, concurrency limits, infrastructure failure detection
- **38-topic knowledge base** — RAG-powered retrieval with query rewriting, vector search, reranking, and post-processing
- **Vision analysis** — screenshot, captcha, and UI understanding via dedicated vision model
- **Tool search** — agents see only relevant tools per call, not the full 90+ catalog

### Governance & Audit

- **Human-in-the-loop** — approval modes, tool allowlists, audit-agent review, traceable decisions
- **Platform RBAC** — users, system/custom roles, scoped permissions, ownership, and assignments
- **Call blocking** — regex guards on MCP calls, dry runs, government-domain protection by default
- **Result governance** — tool output capped at source, error results delivered directly to agents, oversized results spilled to disk
- **Evidence pipeline** — every execution produces durable, queryable evidence with full provenance
- **Cost tracking** — real-time token usage and cost in USD and KES, per-session and aggregate

### Security Operations

- **Projects & attack chains** — cross-session facts, risk scoring, graph visualization, step-by-step replay
- **Asset management** — domains, IPs, ports, services with XLSX/CSV import/export, dedup, bulk maintenance
- **Vulnerability management** — severity classification, lifecycle tracking, filtering, statistics
- **Batch tasks** — queued execution, editing, status tracking, retained results
- **BYOK (Bring Your Own Key)** — users store their own API keys per provider; admins manage all keys

### Authorized Operations

- **WebShell** — connection management, virtual terminal, file operations, AI-assisted workflows
- **Built-in C2** — listeners, encrypted beacons, sessions, task queues, payload helpers, live events
- **Chatbot integrations** — Telegram, Slack, Discord, WeChat, WeCom, DingTalk, Lark, QQ Bot

> WebShell, C2, and high-risk capabilities are for authorized testing only. See the [security model](docs/en-US/security-model.md).

---

## Quick Start

**Prerequisites:** Go 1.25+ &middot; Python 3.10+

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

<details>
<summary><strong>Install security tools (optional)</strong></summary>

Missing tools are skipped or substituted at runtime. Install what you need:

**macOS:**
```bash
brew install nmap masscan sqlmap nikto gobuster ffuf hydra hashcat nuclei subfinder
```

**Kali / Debian / Ubuntu:**
```bash
sudo apt update && sudo apt install -y nmap masscan sqlmap nikto gobuster hydra hashcat john binwalk
```

Or use the **veritysec-tools** Docker image (60+ tools pre-installed):
```bash
docker build -t veritysec-tools:latest docker/tools
```

See [`tools/`](tools/) for the full list.

</details>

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

See [`tools/README_EN.md`](tools/README_EN.md) for definitions and customization.

---

## Plugins

| Plugin | Description |
|---|---|
| **Burp Suite extension** | Proxy traffic through Burp, replay and analyze in VeritySec |
| **Browser extension** | Capture DevTools network traffic and send to VeritySec |

Install: `chrome://extensions/` → Load unpacked → `plugins/browser-extension/veritysec-browser-extension/`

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

**24 skills** provide reusable playbooks: web attacks, cloud exploitation, AD attacks, binary reversing, blockchain auditing, wireless/hardware, zero-day discovery, and more.

---

## Configuration

Copy [`config.example.yaml`](config.example.yaml) and configure at minimum:

```yaml
server:
  host: "127.0.0.1"
  port: 8080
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
├── internal/             # Core: agent, MCP, handlers, C2, security, database
├── web/                  # SPA frontend + templates
├── tools/                # 90+ YAML tool recipes
├── roles/                # 13 security testing roles
├── skills/               # 24 agent skill playbooks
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

- **Discord**: [Join the server](https://discord.gg/8PjVCMu8Zw)
- **Issues**: [Report bugs or request features](https://github.com/Neville777/VeritySec/issues)

<details>
<summary><strong>WeCom group</strong></summary>
<img src="./images/wecom-group-veritysec-qr.png" alt="WeCom QR" width="280">
</details>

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
