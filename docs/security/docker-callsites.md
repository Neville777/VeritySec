# Docker call sites and sandbox-broker scope

Inventory of every place the app invokes docker (grep of non-test Go code at the time of writing; `docker`
invoked through a shell string would not show). "v1" = covered by the sandbox broker
(`sandbox.broker.enabled: true`, see `docker-control-plane.md`). Everything marked TODO still needs
`docker.sock` in the app container, so `BROKER=1` does not yet make the app fully socket-free. At startup, with the
broker enabled, the app logs the list in `sandbox.SocketCallSites`.

| # | Call site | What it needs | v1 |
|---|-----------|---------------|----|
| 1 | `internal/security/executor.go` `newToolCommand` -> `sandbox.Runner.Command` (`docker run --rm ... <image> <argv>` built by `sandbox.BuildRunArgs`) | run a hardened tool container, stream stdout/stderr (tee, PTY wrap), exit code, ctx cancel/timeout, per-run WorkDir at `/work`, same-path read-write SharedDir, read-only published dir, tools dir, env file | **yes** (broker `POST /v1/run`) |
| 2 | `internal/security/executor.go` `dockerPTYRetryCmd` (re-run with `docker run -t`) | same as 1 with a TTY | **yes** (`tty` field; helper `client-run --tty`) |
| 3 | `internal/config/config.go` `warnUninstalledTools` (`docker image inspect`, `docker` on PATH) | image-present startup check | **yes** (broker `GET /v1/image`, allowlisted refs only) |
| 4 | `internal/security/managed_containers.go` (`docker run`, `exec`, `stop`, `rm -f`, `inspect`) | long-lived named containers the agent manages, exec into them | TODO: needs a start/exec/stop/inspect-by-label API in the broker; not in v1 |
| 5 | `internal/artex/sandboxmanager.go` (near copy of 4) | same | TODO: deduplicate with 4 first, then broker |
| 6 | `internal/toolinstall/runtime.go` (`docker run` via `BuildRunArgs` for installs, and a 60 s inventory run) | run `sh -c <install script>` with the writable tools dir, collect output | TODO: reuse `sandbox.Runner` (same policy shape: `Argv[0]=sh`); needs a larger timeout/memory cap profile |
| 7 | `internal/security/egress_probe.go` `dockerEgressProbe` (`docker run --rm --network X <image> curl ...`, no hardening flags) | observational egress check; failure is recorded as "unverified", not fatal | TODO: route through the broker with a throw-away `/work` dir |
| 8 | `internal/c2`, `internal/handler`, `internal/app`, `cmd` | no docker invocation found (only config/UI mentions of the word "docker") | n/a |
| 9 | Any docker CLI use inside tools/skills run by the agent in the app container (shell tool is refused when `container_runtime: docker`) | n/a | n/a (needs no socket once the mount is gone) |

Notes

* Call sites 4-7 are the reason the app image keeps `docker-cli`. With `BROKER=1` they fail with a clear
  "cannot connect to the Docker daemon" error (fail closed) instead of silently using something else.
* `sandbox.broker.fallback_to_direct: true` re-enables the direct path only when the broker is unreachable (needs the socket); default false.
* The app starts the broker helper (`docker-broker client-run`) as the `*exec.Cmd` the executor already
  streams, so tee/PTY/cancel/timeout/exit-code handling and artifact ingestion of the WorkDir are unchanged.
