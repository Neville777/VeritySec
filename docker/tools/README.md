# Tool sandbox image

Base image for running VeritySec tools in Docker (`tool_execution.container_runtime: docker`).

## Build

    docker build -t veritysec-tools:latest docker/tools

Add the heavy extras (Ghidra/`analyzeHeadless` and metasploit/`msfvenom`, roughly +1.5 GB):

    docker build --build-arg WITH_HEAVY=true -t veritysec-tools:latest docker/tools

The build needs network access and takes 10-20 minutes the first time; later builds reuse the
`gobuild` and `fetch` stages. Every optional tool group is wrapped in `|| echo "WARN: ... skipped"`,
so one unavailable upstream package cannot fail the whole image. Check what landed with:

    docker run --rm --entrypoint /bin/sh veritysec-tools:latest -c \
      'for c in nmap sqlmap ffuf nuclei arjun wpscan feroxbuster trivy r2 msfvenom; do \
         command -v $c >/dev/null && echo "ok   $c" || echo "MISS $c"; done'

## What is inside

- apt: nmap, masscan, arp-scan, nbtscan, dnsutils, whois, nc, sqlmap, gobuster, ffuf,
  dirsearch, wafw00f, hydra, hashcat, john, smbmap, binwalk, foremost, exiftool, steghide,
  gdb, binutils (`strings`/`objdump`), xxd, checksec, curl, wget, jq, git, file
- Go: katana, subfinder, dalfox, gau, waybackurls, nuclei, amass, fscan, terrascan, jaeles,
  kube-bench
- pip venv (`/opt/tools/bin`): arjun, bloodhound-python, enum4linux-ng, netexec, ropper,
  ROPgadget, volatility3, scout, checkov, prowler, pacu, cloudmapper, graphqlmap, jwt_tool,
  kube-hunter
- gems: wpscan, zsteg, one_gadget; npm: `spectral`
- prebuilt releases: feroxbuster, rustscan, x8, pwninit, linpeas.sh
- source builds: nikto, radare2 (`r2`, followed by `ldconfig` so the shared libs resolve),
  HashPump (`hashpump`, built against `-lcrypto`), dotdotpwn
- `--build-arg WITH_HEAVY=true`: Ghidra (`analyzeHeadless`), metasploit-framework (`msfvenom`)

Not covered by a default build, and why:

- `msfvenom`, `analyzeHeadless`: only with `--build-arg WITH_HEAVY=true`.
- `lightx`, `clair`, `zap-cli` (`tools/zap.yaml`): `enabled: false` in the recipes; no simple
  package (the PyPI name `zap-cli` is gone).
- `falco`: needs a kernel module or eBPF probe from the host, so it cannot ship as a plain binary.

`xsser` runs as a script from its repo checkout and stays best-effort.

## Installing tools at runtime

With `container_runtime: docker`, `install_tool` (and the settings page) run **inside this image**,
not on the host. Installs land in `data/sandbox-tools`, which every run mounts read-write at
`/opt/tools/local` and puts first on `PATH`, so an installed or upgraded tool shadows the baked-in
one and survives between runs. `pipx` and the Go toolchain are in the image for that; apt-only tools
still need an image rebuild.

Layout: `/opt/tools/local/{bin,pipx,gems,gopath}`. Delete that directory to fall back to the baked
tools. Installs run as the app's UID so the files stay owned by the user.

## Flags used by the sandbox

- read-only root filesystem (`--read-only`), `--tmpfs /tmp`
- `--security-opt no-new-privileges`
- `--cap-drop ALL`, then `--cap-add NET_RAW` (configurable via `cap_add`)
- `--memory` (default 1g) and `--pids-limit` (default 256)
- `--network host` by default (`none` and `bridge` also allowed)
- a single work-directory mount at `/work`
- `data/sandbox-tools` mounted read-write at `/opt/tools/local` (see above)
- runs as non-root user `tools` (UID 10001)

## Runtime behaviour to know

- Only tool recipes run in this image. The free-form `execute` shell tool is refused while
  `container_runtime: docker` (it would run on the host, outside the sandbox). Use
  `container_runtime: none` if you need the agent's shell. In docker mode the system prompt
  tells the model this, so it calls the tool recipes instead of burning turns on `exec`/`execute`.
- Tools that write outside `/work` and `/tmp` fail because the root filesystem is read-only.
- The image is not rebuilt by `run.sh`; rebuild it after changing this Dockerfile.

## Isolated bridge network (optional)

1. Run once: `sudo docker/tools/network-setup.sh` (creates Docker network `veritysec-tools`,
   172.30.0.0/24, and DOCKER-USER DROP rules for the host's own addresses, 10.0.0.0/8,
   172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 and 172.17.0.0/16).
   Undo with `sudo docker/tools/network-setup.sh --remove`.
2. In config.yaml set `tool_execution.network: bridge` (network name is
   `tool_execution.bridge_network`, default `veritysec-tools`).

Limits: in bridge mode targets on the host (127.0.0.1, the host's own IPs) and on private/internal
ranges are unreachable by design; use `network: host` for localhost work.

## Known limits

- The image bakes nuclei templates at build time (/opt/nuclei-templates); rebuild to refresh.
- Host networking shares the host network stack with the container.
- Membership in the `docker` group is root-equivalent on the host.
