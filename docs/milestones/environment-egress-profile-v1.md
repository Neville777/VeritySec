# Milestone: Environment Egress Profile v1

Status: implemented on `feature/investigations`; superseded by
`environment-egress-enforcement-v1` (container propagation, pinned revisions,
boundary verification). The limitations below describe this milestone only.
Previous milestone: `environment-campaign-bootstrap-v1`.

## What an egress profile is

An egress profile is the environment's outbound network path. It answers "where
did this execution leave from?" for the whole environment instead of for the
operator's laptop:

- `proxy_url` — `socks5://`, `socks5h://`, `http://` or `https://` proxy.
- `dns_resolver` — resolver IP the path should use.
- `bind_address` — source address the path should bind.
- `callback_host` — the host beacons/implant callbacks should advertise.
- `proxychains_conf` — optional proxychains config for raw-socket tools.
- `notes` and `version`.

It is a CRUD object attached to the environment, not a global setting.

## API

- `GET /api/environments/:id/egress` — `project:read` + environment access.
- `PUT /api/environments/:id/egress` — `project:write` + environment manage;
  body accepts `name`, `proxy_url`, `dns_resolver`, `bind_address`,
  `callback_host`, `proxychains_conf`, `notes`, `if_version`.
- `DELETE /api/environments/:id/egress` — remove it.

Validation: proxy scheme must be socks5/socks5h/http/https with a host; DNS and
bind must be IPs; callback host must not contain a scheme or path; at least one
network field is required. Updates are versioned (`409` on stale `if_version`).
Both PUT and DELETE append `egress.configured` / `egress.removed` to the
environment audit chain (`egress.updated` was renamed in the next milestone).

## Execution integration

When a tool resolves to an environment with a profile, the authorizer fills the
execution context and the executor applies it to the tool process:

- `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (and lowercase variants) are set to
  `proxy_url`; an existing `NO_PROXY` is preserved, otherwise loopback is
  excluded.
- `VERITYSEC_EGRESS_DNS`, `VERITYSEC_EGRESS_BIND`,
  `VERITYSEC_EGRESS_PROFILE`, `VERITYSEC_EGRESS_ENVIRONMENT` are exported.
- `PROXYCHAINS_CONF_FILE` is set when `proxychains_conf` is configured.
- The authorizer appends `egress.resolved` (tool, execution ID, profile name,
  version, which fields are set) when it binds a call to a profile.

The agent can read the profile with the `environment_egress` tool; proxy
passwords are redacted there.

## Honest limitations

- HTTP-aware tools (curl, wget, Go clients, many web tools) honor the proxy
  variables. `nmap` and `masscan` do not; they need
  `proxychains4 -f <proxychains_conf>`, which is a command the agent must run
  and the environment must authorize.
- `dns_resolver` and `bind_address` are exported as `VERITYSEC_*` variables and
  guidance; tools that do not accept a resolver or source-interface flag will
  ignore them.
- With the Docker tool sandbox, variables are applied to the `docker run`
  process; forwarding them into the container needs `-e` arguments and is not
  implemented yet.
- No automatic source-IP probe: the agent should run
  `curl -s https://ifconfig.me` through the path and record the result as
  evidence. Reading that result is the only proof the egress works.
- Credentials in `proxy_url` are stored as-is in the database and returned to
  environment managers; the audit detail and agent tool only expose booleans
  and a redacted URL.

## Verification

- `TestEnvironmentEgressValidationAndVersioning` — rejects bad scheme, DNS,
  bind, callback and empty profiles; versioned update; delete.
- `TestEnvironmentEgressThroughRealRouter` — login/RBAC, empty profile, invalid
  proxy `400`, save/read, stale version `409`, non-member `403`, audit event,
  delete.
- `TestApplyEgressEnvInjectsProxyAndKeepsNoProxy` — proxy variables replaced,
  custom `NO_PROXY` preserved, profile exported.
- `TestEgressProfileReachesDispatchContextAndToolView` — authorizer fills the
  execution holder, audit records `egress.applied`, the agent tool shows the
  proxy with `***` instead of the password and explains proxychains.
- `TestEgressProfilesAreEnvironmentScoped` — an unrelated conversation does not
  inherit another user's environment profile.
