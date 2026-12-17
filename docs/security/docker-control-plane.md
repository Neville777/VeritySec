# Docker control plane: the docker.sock problem

Status: broker v1 implemented behind `sandbox.broker.enabled` (default off) for the tool-execution path only; see section 8. Sections 1-7 are the original design note.

## 1. Why the socket mount is host-root-equivalent

`veritysec` bind-mounts `/var/run/docker.sock` and the image ships `docker-cli`; the
`app` user is in group `docker` (gid 144, matching the host group that owns the
socket, mode 660). Anything that can call the Docker API can run
`docker run -v /:/host --privileged ... chroot /host`, i.e. read/write every host
file as root, add SSH keys, read other containers' secrets, etc.

In this deployment the process holding the socket is a web app that executes
LLM-driven agent actions against targets, parses untrusted tool output, and accepts
uploads. Any RCE, SSRF-to-command, prompt injection that reaches a shell tool, or
malicious skill/agent file is therefore host root. `internal/sandbox/args.go`
(read-only rootfs, cap-drop ALL, no-new-privileges, pids/memory, mount denylist)
protects the sandbox *when the app builds the command*; it does not protect against
an attacker who controls the app process, because that attacker can simply call
`docker` with different arguments.

## 2. Why a generic socket proxy is not enough

Proxies such as tecnativa/docker-socket-proxy allow or deny by HTTP method and URL
path (`CONTAINERS=1`, `POST=1`, ...). The dangerous decision lives in the **request
body** of `POST /containers/create` (`HostConfig.Binds`, `Privileged`, `CapAdd`,
`PidMode`, `NetworkMode`, `Devices`, `SecurityOpt`...). A path-level proxy that lets
the app create containers lets it create a privileged one with `/` bind-mounted. It
reduces the surface (no `/swarm`, `/exec` on other containers, `/images/build` etc.)
but is not a security boundary for this use. Body-inspecting proxies (e.g. an
authorization plugin or OPA-based authz) exist, but they validate Docker's wire
format, which is large and changes; an allowlist of *intents* is easier to get right.

## 3. What a real fix looks like

A small separate **sandbox broker** (own container or host service, the only holder of
the socket; the app holds no socket and no docker group):

- Exposes a narrow API over a unix socket or mTLS/loopback with a token: 
  `RunSandbox(image, network, cap_add, memory, pids, workdir, shared_dir, tools_dir, env, argv)`,
  `StopSandbox(id)`, `InspectRunning(name)`, `InstallToolRuntime(...)`. No generic passthrough.
- Reuses `internal/sandbox.BuildRunArgs` (move into the broker module) as the policy and
  builds the docker argv itself; the caller never supplies raw flags. Same validators:
  image syntax, network enum, memory/pids bounds, argv[0] rules.
- Mount allowlist enforced by the broker with *its own* view of the host paths: workdir,
  shared dir and tools dir must resolve (EvalSymlinks) under configured roots
  (e.g. `<repo>/data/sandbox-runs`, `<repo>/data/sandbox-tools`). Everything else refused.
  This also removes the container-path vs host-path ambiguity (see section 6).
- Refuse `--privileged`, `--pid=host`, `--network=host`, `--device`, `--cap-add` outside a
  per-capability allowlist (e.g. NET_RAW for nmap/ping, NET_ADMIN only if an explicit
  capability profile is configured). `--network=host` only for named profiles the operator
  enabled, since it exposes host services.
- Image allowlist (digest-pinned where possible) so the broker cannot be used to run an
  arbitrary image.
- Audit log of every call (caller identity, request, resulting argv, container id, exit)
  to an append-only file the app cannot write.
- Run the broker as a non-root user with socket group access or, better, against rootless
  docker/podman (below), so even a broker bug is not host root.

## 4. Migration steps

1. Extract `internal/sandbox` into a shared module; add a `Broker` interface
   (`Run/Stop/Inspect/Install`) with two implementations: `LocalDocker` (today's behavior)
   and `RemoteBroker` (HTTP/unix client).
2. Replace the direct `exec.Command("docker", ...)` call sites below with the interface
   (config switch `tool_execution.broker: local|remote`).
3. Implement the broker binary (`cmd/sandbox-broker`) with the policy and audit log;
   test with the existing `args_test.go` cases plus negative tests (bind `/`, `--privileged`,
   symlink escape, image not in allowlist).
4. Run the broker as a second container holding the socket; remove the socket mount,
   `docker-cli`, and the `docker` group from the app image/container; publish only the
   broker's unix socket (shared volume) to the app.
5. Remove the fallback `LocalDocker` in production builds.

## 5. Where docker is called today (read-only grep)

Direct `exec.Command*("docker", ...)` in non-test code:

- `internal/security/executor.go` (builds `docker run` for tool execution; also rewrites `docker run` args at ~L238)
- `internal/security/managed_containers.go` (run, stop, rm -f, inspect of managed containers)
- `internal/artex/sandboxmanager.go` (near-duplicate of managed_containers: run/exec/stop/rm/inspect)
- `internal/toolinstall/runtime.go` (installing tools into the tools dir via a container)
- `internal/security/egress_probe.go` (docker-curl egress probe)
- `internal/config/config.go` (~L2488: `docker image inspect` availability check)
- `internal/sandbox/args.go` builds argv only (callers: executor, managed_containers, artex, toolinstall)

About 6 packages / ~15 call sites. `managed_containers.go` and `artex/sandboxmanager.go` are
near copies, so deduplicate first. Counts are from grep and not exhaustive (e.g. docker invoked
through a shell string would not show).

## 6. Interim mitigations

- (done in repo) `scripts/run-container.sh` publishes the port on `127.0.0.1` by default.
  Put an authenticating reverse proxy in front if remote access is needed.
- (done in repo) uid/gid mapping via `APP_UID`/`APP_GID` and `scripts/harden-permissions.sh`
  so host data is not world-writable; this limits what *other host users* can do, not what the app can.
- Drop the `docker` group from the image once a broker exists; until then it is mandatory.
- Rootless docker (or podman) for the daemon the app talks to: socket
  `$XDG_RUNTIME_DIR/docker.sock`; a container escape then yields only the unprivileged user.
  Caveats: no `--network host` to real host namespace semantics, NET_RAW/ping needs
  sysctl `net.ipv4.ping_group_range`, bind-mount uid mapping differs (subuid).
- Keep `config.yaml` at 0600 and out of the build context (`.dockerignore`).
- Set `tool_execution.container_runtime: docker` only with `network: none`/bridge where possible.

## 7. Path translation (fixed in direct mode)

`validateWorkDir` runs `os.Stat` inside the app container, while the same path string is
passed to the *host* daemon as a bind-mount source. If the app sees `/app/data/...` but the
host path is `<repo>/data/...`, the sandbox would mount a different (possibly auto-created,
root-owned) directory. This is now translated explicitly: `scripts/run-container.sh` sets
`VERITYSEC_HOST_PATH_MAP="/app/data=<repo>/data /app/tmp=<repo>/tmp"`, the executor parses it
into `sandbox.Options.PathMaps`, and `sandbox.BuildRunArgs` applies the longest matching map to
the mounted source paths (`/work`, shared, read-only, tools and `--env-file`) while the
container-side targets stay the app's view. Validation still runs against the app-side path.

## 8. Broker v1 (implemented)

### What exists

* `cmd/docker-broker` (same Go module, shipped in the app image as `/usr/local/bin/docker-broker`):
  * `serve`: the broker. Listens on a unix socket (default `/run/veritysec-broker/broker.sock`, mode 0660, configurable
    group) and optionally loopback-only TCP. Bearer token from a file (`-token-file`, `id:token` or bare token per
    line, min 16 chars, constant-time compare). Needs docker.sock.
  * `client-run`: helper the app execs; speaks to the broker and relays frames to its own stdout/stderr and exit code.
  * `healthcheck`.
* API (JSON over HTTP, NDJSON stream): `POST /v1/run` (frames `start`, `out{s,d}`, `exit{code,err}`),
  `DELETE /v1/run/{id}` (cancel; client disconnect also cancels and force-removes the container), `GET /v1/healthz`
  (validates a presented token), `GET /v1/image?ref=` (allowlisted refs only).
* Policy (`internal/sandbox/policy.go`): the caller never sends docker flags; unknown JSON fields are rejected.
  The broker converts the request to `sandbox.Options` and calls `sandbox.BuildRunArgs`, the same function the direct
  path uses, so there is one definition of the hardened `docker run` (parity is tested). Fixed: `--rm --read-only
  --cap-drop ALL --security-opt no-new-privileges --memory --pids-limit`, `--label veritysec.broker=1`, a broker-chosen
  `--name`. Rejected: image not on the allowlist (exact ref/digest; default `veritysec-tools:latest`), privileged,
  devices, security-opt, pid/ipc/uts modes, network host (unless `-allow-host-network`), bridge networks not on the
  list, cap_add outside `-allow-cap` (default none), mounts whose symlink-resolved path is outside `-allow-root` or
  under `/`, `/proc`, `/sys`, `/dev`, `/run`, `/var/run`, `/etc`, ... (also parents of an allowed root, `:`/`,` injection,
  `..`), mount targets other than `/work`, same-path shared rw/ro dir and the tools dir (ro/rw enforced), env keys/values
  with newline/NUL, env_file outside the roots, memory/pids/timeout above the caps, `--user` other than the broker's
  configured `uid:gid`, concurrent runs above the limit, plus every existing `BuildRunArgs` validator.
  `-path-map APP=HOST` translates the app container's `/app/data` to the host path (see "Path caveat").
* Audit log (`-audit-log`, JSON lines): allow/deny/cancel/exit with token id, image, mounts, argv sha256, caps,
  limits, exit code and duration. Env values are never logged (only the count).
* App side: `sandbox.Runner` interface with `DirectRunner` (today's `docker run`, default) and
  `brokerclient.Runner`. Config:

  ```yaml
  sandbox:
    broker:
      enabled: false              # default: direct docker path, unchanged
      socket: /run/veritysec-broker/broker.sock   # or tcp://127.0.0.1:PORT
      token_file: /run/secrets/veritysec-broker-token
      fallback_to_direct: false   # true = use docker.sock when the broker is unreachable (explicit opt-in)
      helper: docker-broker
  ```

  With `enabled: true` every run first pings the broker (token included). If that fails the tool run errors with
  "failing closed"; there is no silent fallback. A failure after the preflight surfaces as the helper's exit code 125
  (broker unavailable) / 126 (denied, reason on stderr).

### Deployment (opt-in)

```
docker build -t veritysec:broker-test .          # or tag it veritysec when ready
IMAGE=veritysec ALLOW_HOST_NETWORK=1 scripts/run-broker.sh      # creates .broker/{token,run,audit}
# stop and remove the old app container yourself, then:
BROKER=1 scripts/run-container.sh
```

`BROKER=1` omits the docker.sock mount and the docker group, mounts `.broker/run` (read-only mount; connecting to the socket
still works) and the token read-only, and mounts a derived `config.broker.yaml` (copy of config.yaml plus
the `sandbox.broker` block). Rollback: remove the app container and run `scripts/run-container.sh` without `BROKER`
(the old mounts and config are untouched); the broker container can be removed with `docker rm -f veritysec-broker`.
`ALLOW_HOST_NETWORK=1` is needed when `tool_execution.network` is `host` (the config default); the broker refuses
host networking otherwise.

### Path caveat (fixed in direct mode; broker has its own map)

Direct mode translates app paths to host paths with `VERITYSEC_HOST_PATH_MAP` (see section 7), so a tool writing to
`/work` lands in the repo's `data/sandbox-runs/<id>` and `install_tool` writes into the repo's `data/sandbox-tools`.
Through the broker the same translation is done by `-path-map /app/data=<repo>/data` (set by `run-broker.sh` by
default). Without either map, the host daemon would create a separate root-owned `/app/data`.

### What the broker does and does not protect

Protects: a compromised app can no longer start privileged/host-mounting/arbitrary-image containers, read host files
outside the allowed roots, add capabilities, or reach the daemon API (no docker.sock in the app container once all
call sites are migrated). It can still run allowlisted tool commands (that is its job) with the allowed mounts, so it can
read/write the workspace and data roots it could already access.

Does not protect / residual risks:

* The broker holds docker.sock: any bug in it is host root. Keep it tiny, run it as a non-root user with no caps, no network,
  read-only rootfs (as `run-broker.sh` does) and review `internal/sandbox/policy.go` + `brokerserver` carefully.
* Call sites 4-7 in `docker-callsites.md` still need the socket, so the app container is not yet socket-free in practice.
* Same uid: the app and broker share uid/gid, and the app holds the token, so any app compromise can issue allowed runs;
  the audit log directory is a separate mount only the broker writes, but it is the same uid on the host.
* Symlink TOCTOU: the broker resolves symlinks before mounting, but same-path shared dirs are passed as given; an attacker with
  write access inside an allowed root could swap a symlink between check and `docker run`. Mitigation would be a
  broker-created mount (open fd / bind via `--mount` with resolved path).
* Host network (when allowed) exposes host services to tool containers; `net=host` is the config default.
* The allowed roots are broad (all of `data/`, including the DB); narrow them to `sandbox-runs`, `sandbox-tools` and the
  workspace once the workspace location is fixed.
* Image allowlist is by tag unless a digest is configured; pin with `TOOLS_IMAGES=name@sha256:...`.
* Rootless docker for the broker's daemon remains the better end state.
