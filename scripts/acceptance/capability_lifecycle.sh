#!/usr/bin/env bash
# Capability lifecycle acceptance: discover → install → validate → promote →
# approve → activate, then quarantine/restore, revoke, replace, and audit-chain
# verification. This exercises the environment-owned capability control plane;
# it does not run a model or a network tool.
#
# Requires a live server.
#   BASE_URL        default http://127.0.0.1:8765
#   ADMIN_USER/ADMIN_PASS
#   TOOL            capability/tool name to drive, default nmap
#   SECOND_TOOL     capability used for the replace test, default ffuf
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8765}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-VerityReplay2026!}"
TOOL="${TOOL:-nmap}"
SECOND_TOOL="${SECOND_TOOL:-ffuf}"

fail() { echo "FAIL: $*" >&2; exit 1; }
json_field() { python3 -c 'import sys,json;d=json.load(sys.stdin);print(d.get(sys.argv[1],""))' "$1"; }

TOKEN=$(curl -s -X POST "$BASE_URL/api/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$ADMIN_USER\",\"password\":\"$ADMIN_PASS\"}" | json_field token)
[ -n "$TOKEN" ] || fail "login failed"
AUTH=(-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json')

HTTP_CODE=""
HTTP_BODY=""
request() { # method path [body]
  local out
  if [ "$#" -ge 3 ]; then
    out=$(curl -sS -X "$1" "$BASE_URL$2" "${AUTH[@]}" -d "$3" -w $'\n%{http_code}')
  else
    out=$(curl -sS -X "$1" "$BASE_URL$2" "${AUTH[@]}" -w $'\n%{http_code}')
  fi
  HTTP_CODE="${out##*$'\n'}"
  HTTP_BODY="${out%$'\n'*}"
}

expect_capability() { # tool state label
  CH_BODY="$HTTP_BODY" python3 - "$1" "$2" "$HTTP_CODE" <<'PY' || fail "$3: expected $1 in state $2, got HTTP $HTTP_CODE $HTTP_BODY"
import os, sys, json
tool, want, code = sys.argv[1], sys.argv[2], sys.argv[3]
d = json.loads(os.environ.get("CH_BODY", "{}"))
c = d.get("capability") or {}
ok = code == "200" and c.get("tool_name") == tool and c.get("state") == want
raise SystemExit(0 if ok else 1)
PY
}

expect_conflict() { # label
  [ "$HTTP_CODE" = "409" ] || fail "$1: expected HTTP 409, got $HTTP_CODE $HTTP_BODY"
}

capability_revision() {
  python3 -c 'import sys,json;print((json.load(sys.stdin).get("capability") or {}).get("version",0))' <<<"$HTTP_BODY"
}

step() { # label method path [body]
  local label="$1"; shift
  request "$@"
  [ "$HTTP_CODE" = "200" ] || fail "$label: HTTP $HTTP_CODE $HTTP_BODY"
  echo "ok: $label"
}

ENV=$(curl -s -X POST "$BASE_URL/api/environments" "${AUTH[@]}" \
  -d "{\"name\":\"acceptance: capability lifecycle $(date +%s)\",\"description\":\"capability lifecycle acceptance\"}" | json_field id)
[ -n "$ENV" ] || fail "could not create acceptance environment"
echo "environment=$ENV tool=$TOOL"

step "discover $TOOL" POST "/api/environments/$ENV/capabilities" \
  "{\"tool_name\":\"$TOOL\",\"source\":\"builtin\",\"implementation\":\"builtin:$TOOL\",\"implementation_version\":\"acceptance\",\"manifest_hash\":\"sha256:acceptance-$TOOL-1\"}"
expect_capability "$TOOL" discovered "discover"
base_revision=$(capability_revision)
[ "$base_revision" -ge 1 ] || fail "discovery did not record a revision"

step "install $TOOL" POST "/api/environments/$ENV/capabilities/$TOOL/install" '{}'
expect_capability "$TOOL" installed "install"

step "begin validation $TOOL" POST "/api/environments/$ENV/capabilities/$TOOL/validate" '{}'
expect_capability "$TOOL" validating "begin validation"

step "record validation pass $TOOL" POST "/api/environments/$ENV/capabilities/$TOOL/validate" \
  "{\"passed\":true,\"detail\":\"acceptance: signature and version checked\"}"
expect_capability "$TOOL" unverified "validation"
[ "$(capability_revision)" -gt "$base_revision" ] || fail "validation did not bump the capability revision"
echo "note: validated capability is unverified and still not executable"

step "promote $TOOL" POST "/api/environments/$ENV/capabilities/$TOOL/promote" '{}'
expect_capability "$TOOL" verified "promote"

step "approve $TOOL" POST "/api/environments/$ENV/capabilities/$TOOL/approve" \
  "{\"note\":\"acceptance: approved for test scope\"}"
expect_capability "$TOOL" approved "approve"

step "activate $TOOL" POST "/api/environments/$ENV/capabilities/$TOOL/activate" '{}'
expect_capability "$TOOL" active "activate"

request GET "/api/environments/$ENV/capabilities/$TOOL/history"
[ "$HTTP_CODE" = "200" ] || fail "history: HTTP $HTTP_CODE $HTTP_BODY"
CH_BODY="$HTTP_BODY" python3 - <<'PY' || fail "history is missing lifecycle states or revisions"
import os, json
rows = json.loads(os.environ.get("CH_BODY", "{}")).get("history") or []
states = {r.get("state") for r in rows}
want = {"discovered", "installed", "validating", "unverified", "verified", "approved", "active"}
missing = want - states
revs = [r.get("revision", 0) for r in rows]
raise SystemExit(0 if not missing and len(rows) == 7 and revs == sorted(revs, reverse=True) else 1)
print("ok: history has 7 immutable revisions in descending order")
PY

step "quarantine $TOOL" POST "/api/environments/$ENV/capabilities/$TOOL/quarantine" \
  "{\"reason\":\"acceptance: quarantine check\"}"
expect_capability "$TOOL" quarantined "quarantine"

step "restore $TOOL" POST "/api/environments/$ENV/capabilities/$TOOL/restore" '{}'
expect_capability "$TOOL" active "restore"

step "revoke $TOOL" POST "/api/environments/$ENV/capabilities/$TOOL/revoke" \
  "{\"reason\":\"acceptance: revoke check\"}"
expect_capability "$TOOL" revoked "revoke"

request POST "/api/environments/$ENV/capabilities/$TOOL/revoke" '{"reason":"again"}'
expect_conflict "double revoke"

step "re-discover $TOOL after revocation" POST "/api/environments/$ENV/capabilities" \
  "{\"tool_name\":\"$TOOL\",\"source\":\"builtin\",\"implementation\":\"builtin:$TOOL\",\"implementation_version\":\"acceptance-2\",\"manifest_hash\":\"sha256:acceptance-$TOOL-2\"}"
expect_capability "$TOOL" discovered "re-discover"

# Invalid order: activation before approval.
step "discover $SECOND_TOOL" POST "/api/environments/$ENV/capabilities" \
  "{\"tool_name\":\"$SECOND_TOOL\",\"source\":\"builtin\",\"implementation\":\"builtin:$SECOND_TOOL\",\"implementation_version\":\"acceptance\",\"manifest_hash\":\"sha256:acceptance-$SECOND_TOOL-1\"}"
step "install $SECOND_TOOL" POST "/api/environments/$ENV/capabilities/$SECOND_TOOL/install" '{}'
request POST "/api/environments/$ENV/capabilities/$SECOND_TOOL/activate" '{}'
expect_conflict "activate before approval"

# Drive the second capability to active, then replace it.
step "begin validation $SECOND_TOOL" POST "/api/environments/$ENV/capabilities/$SECOND_TOOL/validate" '{}'
step "pass validation $SECOND_TOOL" POST "/api/environments/$ENV/capabilities/$SECOND_TOOL/validate" '{"passed":true,"detail":"ok"}'
step "promote $SECOND_TOOL" POST "/api/environments/$ENV/capabilities/$SECOND_TOOL/promote" '{}'
step "approve $SECOND_TOOL" POST "/api/environments/$ENV/capabilities/$SECOND_TOOL/approve" '{}'
step "activate $SECOND_TOOL" POST "/api/environments/$ENV/capabilities/$SECOND_TOOL/activate" '{}'
step "replace $SECOND_TOOL" POST "/api/environments/$ENV/capabilities/$SECOND_TOOL/replace" \
  "{\"implementation_version\":\"acceptance-2\",\"manifest_hash\":\"sha256:acceptance-$SECOND_TOOL-2\",\"reason\":\"acceptance: replace check\"}"
expect_capability "$SECOND_TOOL" discovered "replace"
[ "$(capability_revision)" -gt 7 ] || fail "replacement did not start above the previous revision"

request GET "/api/environments/$ENV/capabilities/$SECOND_TOOL/history"
[ "$HTTP_CODE" = "200" ] || fail "replacement history: HTTP $HTTP_CODE $HTTP_BODY"
CH_BODY="$HTTP_BODY" python3 <<'PY' || fail "replacement history must retain the revoked revision"
import os, json
rows = json.loads(os.environ.get("CH_BODY", "{}")).get("history") or []
states = {r.get("state") for r in rows}
raise SystemExit(0 if "active" in states and "revoked" in states and rows and rows[0].get("state") == "discovered" else 1)
print("ok: replacement history retains active + revoked + discovered")
PY

request GET "/api/environments/$ENV/audit/verify"
[ "$HTTP_CODE" = "200" ] || fail "audit verify: HTTP $HTTP_CODE $HTTP_BODY"
CH_BODY="$HTTP_BODY" python3 <<'PY' || fail "audit chain did not verify"
import os, json
d = json.loads(os.environ.get("CH_BODY", "{}"))
raise SystemExit(0 if d.get("ok") is True else 1)
print("ok: environment audit chain verifies")
PY

request GET "/api/environments/$ENV/capabilities?state=active"
[ "$HTTP_CODE" = "200" ] || fail "capability list: HTTP $HTTP_CODE $HTTP_BODY"
echo "PASS: capability lifecycle enforced end to end (environment $ENV)"
