#!/usr/bin/env bash
# Environment Foundation v1 acceptance: cross-model investigation resume.
#
# Model A starts an investigation and records one check. Its conversation is
# detached. Model B enters the same environment, reads durable activity and
# completes the remaining check without seeing A's transcript.
#
# Requires a live server and two working AI channels.
#   BASE_URL        default http://127.0.0.1:8765
#   ADMIN_USER/ADMIN_PASS
#   FIRST_CHANNEL   default: server default
#   SECOND_CHANNEL  default glm-silk
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8765}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-VerityReplay2026!}"
FIRST_CHANNEL="${FIRST_CHANNEL:-}"
SECOND_CHANNEL="${SECOND_CHANNEL:-glm-silk}"

json_field() { python3 -c 'import sys,json;d=json.load(sys.stdin);print(d.get(sys.argv[1],""))' "$1"; }

TOKEN=$(curl -s -X POST "$BASE_URL/api/auth/login" -H 'Content-Type: application/json' \
  -d "{\"username\":\"$ADMIN_USER\",\"password\":\"$ADMIN_PASS\"}" | json_field token)
[ -n "$TOKEN" ] || { echo "login failed"; exit 1; }
AUTH=(-H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json')

ENV=$(curl -s -X POST "$BASE_URL/api/environments" "${AUTH[@]}" \
  -d '{"name":"acceptance: cross-model resume","description":"Environment Foundation v1 acceptance"}' | json_field id)
CONV_A=$(curl -s -X POST "$BASE_URL/api/conversations" "${AUTH[@]}" \
  -d '{"title":"acceptance A"}' | json_field id)
curl -s -o /dev/null -X POST "$BASE_URL/api/environments/$ENV/conversations" "${AUTH[@]}" \
  -d "{\"conversation_id\":\"$CONV_A\"}"
INV=$(curl -s -X POST "$BASE_URL/api/investigations" "${AUTH[@]}" \
  -d "{\"conversation_id\":\"$CONV_A\",\"case_id\":\"ACCEPT-$(date +%s)\",\"title\":\"acceptance case\",\"budget_tokens\":200000,\"checks\":[{\"check_id\":\"a-recorded\",\"question\":\"Did model A record its result?\",\"required\":true},{\"check_id\":\"b-recorded\",\"question\":\"Did model B resume and record after reading activity?\",\"required\":true}]}" | json_field id)
echo "environment=$ENV conversationA=$CONV_A investigation=$INV"

run_agent() { # conversation channel message
  local body
  body=$(python3 -c 'import json,sys;print(json.dumps({"message":sys.argv[3],"conversationId":sys.argv[1],"aiChannelId":sys.argv[2]}))' "$1" "$2" "$3")
  curl -s -N --max-time 600 "$BASE_URL/api/eino-agent/stream" "${AUTH[@]}" -d "$body" >/dev/null
}

run_agent "$CONV_A" "$FIRST_CHANNEL" "Call investigation_status, then record check a-recorded as pass with evidence 'acceptance model A'. Do not touch b-recorded. No network tools."
curl -s -o /dev/null -X DELETE "$BASE_URL/api/environments/$ENV/conversations/$CONV_A" "${AUTH[@]}"
echo "detached conversation A"

CONV_B=$(curl -s -X POST "$BASE_URL/api/conversations" "${AUTH[@]}" \
  -d '{"title":"acceptance B"}' | json_field id)
curl -s -X POST "$BASE_URL/api/environments/$ENV/investigations/$INV/resume" "${AUTH[@]}" \
  -d "{\"conversation_id\":\"$CONV_B\"}" >/dev/null
run_agent "$CONV_B" "$SECOND_CHANNEL" "Call environment_activity with limit 10, then investigation_status. Record check b-recorded as pass only if the activity shows the earlier model's executions; cite a real execution ID. Do not touch a-recorded. No network tools."
echo "resuming conversation=$CONV_B"

curl -s "$BASE_URL/api/investigations/$INV" "${AUTH[@]}" | python3 -c '
import sys,json
d=json.load(sys.stdin)
checks={c["check_id"]:c["status"] for c in d.get("checks",[])}
print("checks:",checks)
raise SystemExit(0 if checks.get("a-recorded")=="pass" and checks.get("b-recorded")=="pass" else 1)
'
echo "PASS: cross-model resume completed from environment state"
