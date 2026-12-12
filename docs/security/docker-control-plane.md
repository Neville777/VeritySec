# Docker control plane: the docker.sock problem

Status: design note. Nothing here is implemented except the interim mitigations marked (done).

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

## 7. Open question to verify

`validateWorkDir` runs `os.Stat` inside the app container, while the same path string is
passed to the *host* daemon as a bind-mount source. If the app sees `/app/data/...` but the
host path is `<repo>/data/...`, the sandbox mounts a different (possibly auto-created, root-owned)
directory. Verify with `docker inspect` on a live sandbox run; the broker design removes this class of bug.
