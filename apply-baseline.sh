#!/usr/bin/env bash
# The same security baseline on every Cloudflare zone (Free plan), open to
# search engines, ad and social crawlers and AI crawlers. Shows what would
# change; changes it only with --apply. Running it again changes nothing.
#   ./apply-baseline.sh                       every zone, dry run
#   ./apply-baseline.sh --apply               every zone, for real
#   ZONES="a.com b.it" ./apply-baseline.sh    only those
cd "$(dirname "$0")"
# shellcheck source=lib.sh
source ./lib.sh

apply=0
case "${1:-}" in
  --apply) apply=1 ;;
  "") ;;
  *) echo "Usage: $0 [--apply]" >&2; exit 2 ;;
esac

MAX_CUSTOM_RULES=5   # Free plan

WANT_SETTINGS='{"ssl": "strict", "min_tls_version": "1.2", "always_use_https": "on", "automatic_https_rewrites": "on"}'
WANT_BOTS='{"fight_mode": false, "ai_bots_protection": "disabled", "is_robots_txt_managed": false}'

# Custom rules before the zone's overrides: verified bots skip what could slow them.
RULES_HEAD=$(jq -cn '[
  {
    description: "baseline: verified bots skip rate limiting, browser integrity check, security level",
    expression: "(cf.client.bot)",
    action: "skip",
    action_parameters: {ruleset: "current", phases: ["http_ratelimit"], products: ["bic", "securityLevel"]},
    logging: {enabled: true},
    enabled: true
  }
]')

# Custom rules after the overrides. No `matches` (regex): not on Free.
RULES_TAIL=$(jq -cn '
  def any_of($field; $op; $values): "(" + ([$values[] | "\($field) \($op) \"\(.)\""] | join(" or ")) + ")";
  [
    {
      description: "baseline: fake search bots (crawler user agent, not a verified bot)",
      expression: ("(not cf.client.bot and " + any_of("lower(http.user_agent)"; "contains"; ["googlebot", "bingbot", "applebot"]) + ")"),
      action: "block",
      enabled: true
    },
    {
      description: "baseline: sensitive paths",
      expression: (any_of("http.request.uri.path"; "contains"; ["/.env", "/.git", "/.svn", "/.aws", "/.ht", "/vendor/phpunit/"])
                   + " or " + any_of("http.request.uri.path"; "eq"; ["/wp-config.php", "/phpinfo.php"])),
      action: "block",
      enabled: true
    },
    {
      description: "baseline: WordPress sign-in",
      expression: "(http.request.uri.path eq \"/wp-login.php\")",
      action: "managed_challenge",
      enabled: true
    }
  ]')

# Rate limiting: Free allows one rule, 10 s period and 10 s timeout, counted per IP and data centre.
RULES_RATELIMIT=$(jq -cn '[
  {
    description: "baseline: sign-in pages, 5 requests per 10 s per IP",
    expression: "(http.request.uri.path eq \"/wp-login.php\" or http.request.uri.path eq \"/authelia/api/firstfactor\")",
    action: "block",
    ratelimit: {characteristics: ["cf.colo.id", "ip.src"], period: 10, requests_per_period: 5, mitigation_timeout: 10},
    enabled: true
  }
]')

# The custom rules of one zone: head, overrides/<zone>.json, tail. Fails if they don't fit Free.
custom_rules() {
  local zname=$1 file="overrides/$1.json" over='[]' rules n
  if [ -f "$file" ]; then
    if ! over=$(jq -ce 'if type == "array" and all(.[]; type == "object" and (.expression | type) == "string" and (.action | type) == "string") then . else error("not a list of rules") end' "$file" 2>/dev/null); then
      echo "  ERROR $file must be a JSON list of rules, each with \"expression\" and \"action\" (see overrides/EXAMPLE.json). Zone skipped." >&2
      return 1
    fi
    if jq -e 'any(.[]; .expression | test("\\bmatches\\b|\\s~\\s"))' >/dev/null <<<"$over"; then
      echo "  ERROR $file uses \`matches\` (regex), which the Free plan doesn't have. Zone skipped." >&2
      return 1
    fi
  fi
  rules=$(jq -c --argjson h "$RULES_HEAD" --argjson t "$RULES_TAIL" '$h + . + $t' <<<"$over")
  n=$(jq length <<<"$rules")
  if [ "$n" -gt "$MAX_CUSTOM_RULES" ]; then
    echo "  ERROR $file has $(jq length <<<"$over") rules: with the baseline's $(( n - $(jq length <<<"$over") )) that makes $n, the Free plan allows $MAX_CUSTOM_RULES. Zone skipped." >&2
    return 1
  fi
  printf '%s\n' "$rules"
}

# The settings one zone gets: WANT_SETTINGS, changed by overrides/<zone>.settings.json
# if it exists. A setting set to null there is left as it is on that zone.
zone_settings() {
  local zname=$1 file="overrides/$1.settings.json"
  if [ ! -f "$file" ]; then printf '%s\n' "$WANT_SETTINGS"; return 0; fi
  if ! jq -e --argjson want "$WANT_SETTINGS" '
      type == "object"
      and all(to_entries[]; (.key | IN($want | keys[])) and (.value == null or (.value | type) == "string"))' \
      "$file" >/dev/null 2>&1; then
    echo "  ERROR $file must be a JSON object with some of: $(jq -r 'keys | join(", ")' <<<"$WANT_SETTINGS"), each a string or null. Zone skipped." >&2
    return 1
  fi
  jq -c --argjson want "$WANT_SETTINGS" '$want + .' "$file"
}

do_settings() {
  local zid=$1 zname=$2 want cur rows items
  want=$(zone_settings "$zname")
  if [ -f "overrides/$zname.settings.json" ]; then echo "  settings overrides: overrides/$zname.settings.json"; fi
  cur=$(api GET "/zones/$zid/settings")
  rows=$(jq -c --argjson want "$want" '
    (.result | map({key: .id, value: .value}) | from_entries) as $have
    | [$want | to_entries[] | {id: .key, want: .value, have: ($have[.key] // "?")}]' <<<"$cur")
  jq -r '.[] | "  \(.id): " + (if .want == null then "\(.have) kept (override)" elif .have == .want then "\(.have) ok" else "\(.have) -> \(.want)" end)' <<<"$rows"
  items=$(jq -c '[.[] | select(.want != null and .have != .want) | {id, value: .want}]' <<<"$rows")
  if [ "$items" != "[]" ] && [ "$apply" = 1 ]; then
    api PATCH "/zones/$zid/settings" "$(jq -cn --argjson i "$items" '{items: $i}')" >/dev/null
    echo "  settings changed"
  fi
}

do_bots() {
  local zid=$1 cur resp
  if cur=$(api_soft GET "/zones/$zid/bot_management"); then
    jq -r --argjson want "$WANT_BOTS" '
      .result as $have | $want | to_entries[]
      | "  \(.key): " + (if $have[.key] == .value then "\(.value) ok" else "\($have[.key] // "?") -> \(.value)" end)' <<<"$cur"
    if jq -e --argjson want "$WANT_BOTS" '.result as $have | all($want | to_entries[]; $have[.key] == .value)' >/dev/null <<<"$cur"; then
      return 0
    fi
  else
    echo "  bot management: can't read it ($(api_errors <<<"$cur")), will set it"
  fi
  [ "$apply" = 1 ] || return 0
  if resp=$(api_soft PUT "/zones/$zid/bot_management" "$WANT_BOTS"); then
    echo "  bot management changed"
  else
    echo "  bot management: Cloudflare refused the full change ($(api_errors <<<"$resp")); setting fight_mode only"
    api PUT "/zones/$zid/bot_management" '{"fight_mode": false}' >/dev/null
    echo "  bot fight mode off; set the rest by hand (see CHECK BY HAND)"
  fi
}

# put_entrypoint ZONE_ID ZONE_NAME PHASE RULES: makes the phase's rules exactly RULES.
# Saves what was there to backups/ before replacing it.
put_entrypoint() {
  local zid=$1 zname=$2 phase=$3 want=$4 rsid cur='' have='[]' backup
  rsid=$(api GET "/zones/$zid/rulesets" | jq -r --arg p "$phase" '[.result[] | select(.kind == "zone" and .phase == $p) | .id][0] // empty')
  if [ -n "$rsid" ]; then
    cur=$(api GET "/zones/$zid/rulesets/$rsid")
    have=$(jq -c '.result.rules // []' <<<"$cur")
  fi
  if jq -en --argjson have "$have" --argjson want "$want" '
      def shape($d): if ($d | type) == "object" and type == "object"
        then . as $c | reduce ($d | keys_unsorted[]) as $k ({}; .[$k] = ($c[$k] | shape($d[$k])))
        else . end;
      ($have | length) == ($want | length)
      and all(range(0; $want | length) as $i | ($have[$i] | shape($want[$i])) == $want[$i]; .)' >/dev/null; then
    echo "  $phase: $(jq length <<<"$want") rules ok"
    return 0
  fi
  echo "  $phase: $(jq length <<<"$have") rules -> $(jq length <<<"$want"):"
  jq -r '.[] | "    now  \(.description // .expression) [\(.action)]"' <<<"$have"
  jq -r '.[] | "    new  \(.description // .expression) [\(.action)]"' <<<"$want"
  [ "$apply" = 1 ] || return 0
  if [ "$have" != "[]" ]; then
    mkdir -p backups
    backup="backups/$zname.$phase.$(date -u +%Y%m%dT%H%M%SZ).json"
    jq '.result' <<<"$cur" >"$backup"
    echo "  old rules saved in $backup"
  fi
  api PUT "/zones/$zid/rulesets/phases/$phase/entrypoint" "$(jq -cn --argjson r "$want" '{rules: $r}')" >/dev/null
  echo "  $phase replaced"
}

do_zone() {
  local zid=$1 zname=$2 plan=$3 rules
  echo
  echo "== $zname ($plan)"
  if [ "$plan" != free ]; then
    echo "  note: plan $plan, not Free. The baseline is written for Free's limits; it still works"
  fi
  rules=$(custom_rules "$zname")
  if [ -f "overrides/$zname.json" ]; then echo "  overrides: overrides/$zname.json"; fi
  do_settings "$zid" "$zname"
  do_bots "$zid"
  put_entrypoint "$zid" "$zname" http_request_firewall_custom "$rules"
  put_entrypoint "$zid" "$zname" http_ratelimit "$RULES_RATELIMIT"
}

if [ "$apply" = 1 ]; then
  echo "APPLYING the baseline."
else
  echo "DRY RUN: nothing is changed. Run again with --apply to change what shows \"->\"."
fi

list=$(zones)
if [ -z "$list" ]; then echo "The token sees no zones." >&2; exit 1; fi

failed=()
while IFS=$'\t' read -r -u 3 zid zname plan; do
  set +e
  ( set -e; do_zone "$zid" "$zname" "$plan" )
  rc=$?
  set -e
  if [ "$rc" -ne 0 ]; then failed+=("$zname"); fi
done 3<<<"$list"

cat <<'EOF'

CHECK BY HAND, in the dashboard, zone by zone (the API can't do these on Free):
  - AI Crawl Control: Search, Agent and Training crawlers all on Allow.
    Blocking Training also blocks Googlebot and Bingbot, which crawl for both.
  - DNS > Settings: DNSSEC on (then add the DS record at the registrar, if
    Cloudflare isn't the registrar).
  - Security > Events, a day after applying: nothing legitimate blocked
    (filter on "Verified bot", and on the baseline rules).
EOF

echo
if [ "${#failed[@]}" -gt 0 ]; then
  echo "FAILED (see the errors above): ${failed[*]}"
  exit 1
fi
if [ "$apply" = 1 ]; then echo "Done: every zone has the baseline."; else echo "Dry run done. Nothing changed."; fi
