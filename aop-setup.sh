#!/usr/bin/env bash
# Authenticated Origin Pulls, zone by zone, with OUR certificate: Cloudflare
# shows it to the origin on every request, and Caddy then refuses anyone
# else. Cloudflare's global AOP certificate is the same for every Cloudflare
# account, so trusting it would let anyone's zone through.
#
# Makes aop/ (a CA and a client certificate it signs) if it isn't there,
# uploads the certificate to each zone, waits for it to be active, turns AOP
# on. Running it again changes nothing.
#   ./aop-setup.sh
#   ZONES="a.com b.it" ./aop-setup.sh
#
# Order: Cloudflare first (this script), then Caddy. The other way round,
# Caddy refuses Cloudflare and the sites go down.
cd "$(dirname "$0")"
# shellcheck source=lib.sh
source ./lib.sh
command -v openssl >/dev/null || { echo "This needs openssl: apt install openssl" >&2; exit 1; }

umask 077
mkdir -p aop

# The CA: 10 years. Only its certificate (ca.pem) goes to Caddy.
if [ ! -s aop/ca.pem ]; then
  openssl req -x509 -newkey rsa:4096 -sha256 -days 3650 -nodes \
    -keyout aop/ca.key -out aop/ca.pem \
    -subj "/CN=prd-web-eu1-01 Authenticated Origin Pulls CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  chmod 644 aop/ca.pem
  echo "aop/ca.pem, aop/ca.key: new CA, valid 10 years"
else
  echo "aop/ca.pem: already there, kept"
fi

# The client certificate Cloudflare shows: 3 years, client authentication only.
if [ ! -s aop/client.pem ]; then
  if [ ! -s aop/ca.key ]; then
    echo "aop/client.pem is missing and so is aop/ca.key, which signs it. Put aop/ca.key back (from your copy off the server) and run again." >&2
    exit 1
  fi
  openssl req -newkey rsa:2048 -sha256 -nodes -keyout aop/client.key -out aop/client.csr \
    -subj "/CN=prd-web-eu1-01 Cloudflare origin pull" 2>/dev/null
  printf '%s\n' "basicConstraints=critical,CA:FALSE" \
    "keyUsage=critical,digitalSignature,keyEncipherment" \
    "extendedKeyUsage=clientAuth" >aop/client.ext
  # Serial: the time, so it is unique and easy to compare with Cloudflare's.
  openssl x509 -req -sha256 -days 1095 -in aop/client.csr -CA aop/ca.pem -CAkey aop/ca.key \
    -set_serial "$(date +%s)" -extfile aop/client.ext -out aop/client.pem 2>/dev/null
  rm -f aop/client.csr aop/client.ext
  echo "aop/client.pem, aop/client.key: new client certificate, valid 3 years"
else
  echo "aop/client.pem: already there, kept"
fi

if ! openssl verify -CAfile aop/ca.pem aop/client.pem >/dev/null 2>&1; then
  echo "aop/client.pem is not signed by aop/ca.pem (or has expired). Move aop/client.* away and run again." >&2
  exit 1
fi

serial_hex=$(openssl x509 -in aop/client.pem -noout -serial | cut -d= -f2 | tr 'A-F' 'a-f' | sed 's/^0*//')
serial_dec=
if [ "${#serial_hex}" -le 15 ]; then serial_dec=$((16#$serial_hex)); fi
client_end=$(openssl x509 -in aop/client.pem -noout -enddate | cut -d= -f2)
ca_end=$(openssl x509 -in aop/ca.pem -noout -enddate | cut -d= -f2)

do_zone() {
  local zid=$1 zname=$2 certs cid status resp body i
  echo
  echo "== $zname"
  certs=$(api GET "/zones/$zid/origin_tls_client_auth")
  # Already uploaded: same serial (Cloudflare may give it in hex or decimal) or same PEM.
  cid=$(jq -r --arg hex "$serial_hex" --arg dec "$serial_dec" --rawfile pem aop/client.pem '
    def hex: ascii_downcase | gsub("[^0-9a-f]"; "") | sub("^0+"; "");
    def flat: gsub("\\s"; "");
    [.result[]?
     | select((.status // "") | test("delet") | not)
     | select(((.serial_number // "") | tostring) as $s
              | ($s | hex) == $hex or ($dec != "" and $s == $dec)
              or ((.certificate // "") | flat) == ($pem | flat))
     | .id][0] // empty' <<<"$certs")
  if [ -n "$cid" ]; then
    echo "  certificate: already uploaded ($cid)"
  else
    if [ ! -s aop/client.key ]; then
      echo "  ERROR aop/client.key is needed to upload the certificate here. Put it back from your copy off the server." >&2
      return 1
    fi
    body=$(jq -cn --rawfile c aop/client.pem --rawfile k aop/client.key '{certificate: $c, private_key: $k}')
    cid=$(api POST "/zones/$zid/origin_tls_client_auth" "$body" | jq -r '.result.id')
    echo "  certificate: uploaded ($cid)"
  fi

  # Wait for it to reach Cloudflare's edge: usually a minute or two.
  for i in $(seq 60); do
    status=$(api GET "/zones/$zid/origin_tls_client_auth/$cid" | jq -r '.result.status')
    if [ "$status" = active ]; then break; fi
    if [ "$i" = 1 ]; then echo "  waiting for status active (now: $status)..."; fi
    if [ "$i" = 60 ]; then
      echo "  ERROR still $status after 10 minutes. Run again later: AOP stays off here until then." >&2
      return 1
    fi
    sleep 10
  done
  echo "  certificate: active"

  if [ "$(api GET "/zones/$zid/origin_tls_client_auth/settings" | jq -r '.result.enabled')" = true ]; then
    echo "  authenticated origin pulls: already on"
  else
    resp=$(api PUT "/zones/$zid/origin_tls_client_auth/settings" '{"enabled": true}')
    jq -e '.result.enabled == true' >/dev/null <<<"$resp"
    echo "  authenticated origin pulls: on"
  fi
}

list=$(zones)
if [ -z "$list" ]; then echo "The token sees no zones." >&2; exit 1; fi

failed=()
done_zones=()
while IFS=$'\t' read -r -u 3 zid zname _plan; do
  set +e
  ( set -e; do_zone "$zid" "$zname" )
  rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then done_zones+=("$zname"); else failed+=("$zname"); fi
done 3<<<"$list"

echo
if [ "${#failed[@]}" -gt 0 ]; then
  echo "FAILED (see the errors above), AOP is NOT on there yet: ${failed[*]}"
fi
echo "Cloudflare now sends our certificate to the origin for: ${done_zones[*]:-none}"

cat <<NEXT

Next, only for the zones just listed, and only now (Cloudflare first, then Caddy):
  1. Copy the CA next to Caddy, BEFORE any label points at it (a missing file
     stops Caddy loading its whole configuration):
       cp aop/ca.pem <caddy folder>/certs/aop-ca.pem     e.g. /srv/caddy/certs/
  2. Site by site, add to its container's Caddy labels, then
     \`docker compose up -d\` in that site's folder, open the site, then the next:
       caddy.tls.client_auth.mode: require_and_verify
       caddy.tls.client_auth.trust_pool: file /certs/aop-ca.pem
     After that, the site answers only through Cloudflare's proxy (orange
     cloud). A DNS-only (grey) name, or a curl straight to the server, is refused.
  3. Keys off the server: copy the whole aop/ folder somewhere safe (a password
     manager, an encrypted disk), then here: rm aop/ca.key aop/client.key
     Caddy only needs aop-ca.pem. The keys come back only to renew.
  4. Reminders in your calendar:
       client certificate expires $client_end   renew a month before
       CA expires                 $ca_end
     How to renew: README, "Authenticated Origin Pulls".
NEXT

if [ "${#failed[@]}" -gt 0 ]; then exit 1; fi
