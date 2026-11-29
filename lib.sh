#!/usr/bin/env bash
# Sourced by the scripts here: the Cloudflare API and the zones to work on.
#   CF_API_TOKEN  required. Permissions, all on "All zones" (or the zones you mean):
#                 Zone:Read, Zone Settings:Edit, Zone WAF:Edit,
#                 Bot Management:Edit, SSL and Certificates:Edit
#   ZONES         optional: zone names separated by spaces, e.g. "a.com b.it".
#                 Unset: every zone the token can see.
set -euo pipefail
shopt -s inherit_errexit

CF_API=${CF_API:-https://api.cloudflare.com/client/v4}

for c in curl jq; do
  command -v "$c" >/dev/null || { echo "This needs $c: apt install $c" >&2; exit 1; }
done

if [ -z "${CF_API_TOKEN:-}" ]; then
  cat >&2 <<'EOF'
CF_API_TOKEN is not set. Type it hidden, so it stays out of the shell history:
  read -rsp 'Cloudflare token: ' CF_API_TOKEN; echo; export CF_API_TOKEN
Its permissions are in the README ("The token").
EOF
  exit 1
fi

# api_soft METHOD PATH [BODY]
# Prints Cloudflare's answer (JSON). Returns 1 unless .success is true; never exits.
# The token goes to curl through a file descriptor, so it doesn't show in `ps`.
api_soft() {
  local method=$1 path=$2 body=${3:-} resp
  if [ -n "$body" ]; then
    resp=$(printf '%s' "$body" | curl -sS --max-time 60 --retry 3 -X "$method" \
      -H @<(printf 'Authorization: Bearer %s\n' "$CF_API_TOKEN") \
      -H 'Content-Type: application/json' --data-binary @- "$CF_API$path") || resp=
  else
    resp=$(curl -sS --max-time 60 --retry 3 -X "$method" \
      -H @<(printf 'Authorization: Bearer %s\n' "$CF_API_TOKEN") "$CF_API$path") || resp=
  fi
  if ! jq -e 'type == "object"' >/dev/null 2>&1 <<<"$resp"; then
    resp=$(jq -cn --arg m "no JSON answer to $method $path" '{success: false, errors: [{code: 0, message: $m}]}')
  fi
  printf '%s\n' "$resp"
  jq -e '.success == true' >/dev/null <<<"$resp"
}

# Cloudflare's errors from an answer, on one line.
api_errors() {
  jq -r '[.errors[]? | "\(.code): \(.message)"] | if length == 0 then "no error given" else join("; ") end'
}

# api METHOD PATH [BODY]
# Like api_soft, but stops (exit 1) with Cloudflare's errors unless .success is true.
api() {
  local resp
  if resp=$(api_soft "$@"); then
    printf '%s\n' "$resp"
    return 0
  fi
  echo "Cloudflare refused $1 $2: $(api_errors <<<"$resp")" >&2
  exit 1
}

# zones: one line per zone, "id<TAB>name<TAB>plan" (plan: free, pro, ...).
# From ZONES if set (a name the token can't see stops everything), else every
# zone the token sees, page by page.
zones() {
  local name resp page=1 pages
  local fmt='.result[] | [.id, .name, (.plan.legacy_id // .plan.name // "?")] | @tsv'
  if [ -n "${ZONES:-}" ]; then
    # shellcheck disable=SC2086  # ZONES is a list separated by spaces
    for name in $ZONES; do
      resp=$(api GET "/zones?name=$name")
      if ! jq -e '.result | length == 1' >/dev/null <<<"$resp"; then
        echo "No zone $name for this token (typo, or the token doesn't cover it)." >&2
        exit 1
      fi
      jq -r "$fmt" <<<"$resp"
    done
  else
    while :; do
      resp=$(api GET "/zones?per_page=50&page=$page")
      jq -r "$fmt" <<<"$resp"
      pages=$(jq -r '.result_info.total_pages // 1' <<<"$resp")
      if [ "$page" -ge "$pages" ]; then break; fi
      page=$((page + 1))
    done
  fi
}

# zone_id NAME: the id of one zone.
zone_id() {
  ZONES=$1 zones | cut -f1
}
