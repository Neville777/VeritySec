#!/usr/bin/env bash
# Work Memory acceptance: durable environment-owned objectives and work items,
# single-conversation leases, dependency readiness, cross-conversation visibility
# of the completed result, bounded retrieval and audit-chain verification.
# It does not call a model or a network tool.
#
# Requires a live server.
#   BASE_URL   default http://127.0.0.1:8765
#   ADMIN_USER/ADMIN_PASS
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8765}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-VerityReplay2026!}"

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
step() { # label method path [body]
  local label="$1"; shift
  request "$@"
  [ "$HTTP_CODE" = "200" ] || [ "$HTTP_CODE" = "201" ] || fail "$label: HTTP $HTTP_CODE $HTTP_BODY"
  echo "ok: $label"
}
expect_conflict() {
  [ "$HTTP_CODE" = "409" ] || fail "$1: expected HTTP 409, got $HTTP_CODE $HTTP_BODY"
  echo "ok: $1"
}
json_get() { python3 -c 'import sys,json;d=json.load(sys.stdin);print(json.dumps(d))'; }

ENV=$(curl -s -X POST "$BASE_URL/api/environments" "${AUTH[@]}" \
  -d "{\"name\":\"acceptance: work memory $(date +%s)\"}" | json_field id)
[ -n "$ENV" ] || fail "could not create environment"

CHAT_A=$(curl -s -X POST "$BASE_URL/api/conversations" "${AUTH[@]}" -d '{"title":"work memory A"}' | json_field id)
CHAT_B=$(curl -s -X POST "$BASE_URL/api/conversations" "${AUTH[@]}" -d '{"title":"work memory B"}' | json_field id)
step "attach chat A" POST "/api/environments/$ENV/conversations" "{\"conversation_id\":\"$CHAT_A\"}"
step "attach chat B" POST "/api/environments/$ENV/conversations" "{\"conversation_id\":\"$CHAT_B\"}"

OBJ=$(curl -s -X POST "$BASE_URL/api/environments/$ENV/objectives" "${AUTH[@]}" \
  -d '{"title":"work memory acceptance"}' | json_field id)
[ -n "$OBJ" ] || fail "could not create objective"
step "create parent work item" POST "/api/environments/$ENV/work-items" \
  "{\"objective_id\":\"$OBJ\",\"title\":\"recon\",\"kind\":\"investigation\",\"conversation_id\":\"$CHAT_A\"}"
PARENT=$(python3 -c 'import sys,json;print(json.load(sys.stdin)["work_item"]["id"])' <<<"$HTTP_BODY")
step "create dependent work item" POST "/api/environments/$ENV/work-items" \
  "{\"objective_id\":\"$OBJ\",\"title\":\"verify\",\"kind\":\"verification\",\"dependencies\":[\"$PARENT\"]}"
CHILD=$(python3 -c 'import sys,json;print(json.load(sys.stdin)["work_item"]["id"])' <<<"$HTTP_BODY")

request POST "/api/environments/$ENV/work-items/$CHILD/claim" "{\"conversation_id\":\"$CHAT_A\"}"
expect_conflict "dependent item is not ready"
step "chat A claims recon" POST "/api/environments/$ENV/work-items/$PARENT/claim" "{\"conversation_id\":\"$CHAT_A\"}"
request POST "/api/environments/$ENV/work-items/$PARENT/claim" "{\"conversation_id\":\"$CHAT_B\"}"
expect_conflict "chat B cannot claim a leased item"
step "chat A completes recon" POST "/api/environments/$ENV/work-items/$PARENT/complete" \
  "{\"conversation_id\":\"$CHAT_A\",\"result\":\"12 subdomains, 4 services\",\"evidence_ids\":[\"evidence-acceptance\"]}"

request GET "/api/environments/$ENV/work-items?ready=1"
[ "$HTTP_CODE" = "200" ] || fail "ready list: HTTP $HTTP_CODE $HTTP_BODY"
WM_BODY="$HTTP_BODY" python3 - "$CHILD" <<'PY' || fail "dependent item did not become ready"
import json, os, sys
rows = json.loads(os.environ["WM_BODY"]).get("work_items") or []
raise SystemExit(0 if len(rows) == 1 and rows[0]["id"] == sys.argv[1] else 1)
PY
echo "ok: dependent item became ready after completion"

request GET "/api/environments/$ENV/work-items/$PARENT?conversation_id=$CHAT_B"
[ "$HTTP_CODE" = "200" ] || fail "chat B read of completed work: HTTP $HTTP_CODE $HTTP_BODY"
WM_BODY="$HTTP_BODY" python3 <<'PY' || fail "chat B cannot see the durable result"
import json, os, sys
d = json.loads(os.environ["WM_BODY"])
w = d.get("work_item") or {}
raise SystemExit(0 if w.get("status") == "done" and w.get("result_summary") and d.get("events") else 1)
PY
echo "ok: chat B sees the result and work timeline without replaying chat A"

request GET "/api/environments/$ENV/retrieve?kinds=work&token_budget=400&purpose=acceptance"
[ "$HTTP_CODE" = "200" ] || fail "retrieval: HTTP $HTTP_CODE $HTTP_BODY"
WM_BODY="$HTTP_BODY" python3 <<'PY' || fail "retrieval pack invariants violated"
import json, os, sys
d = json.loads(os.environ["WM_BODY"])
items = d.get("items") or []
assert d.get("token_budget") == 400
assert d.get("estimated_tokens", 0) <= 400
assert items and all(i.get("provenance") for i in items)
PY
echo "ok: retrieval respected the budget and carried provenance"

step "audit chain verifies" GET "/api/environments/$ENV/audit/verify"
echo "work memory acceptance passed (environment $ENV)"
