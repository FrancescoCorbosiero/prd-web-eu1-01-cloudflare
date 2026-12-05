# Cloudflare on prd-web-eu1-01

The same security settings on every Cloudflare zone of the sites on this
server, all on the Free plan. One script sets them through Cloudflare's API,
the same way on every zone, and running it again changes nothing.

The sites stay fully open to legitimate crawlers and bots: Google (Search and
Ads), Bing, Apple, Meta, and the AI crawlers (LLM search and training). That's
the point of SEO, and of being quoted by AI answers (GEO). What the baseline
stops is the noise around them: fake crawlers, scans for secret files, guessing
passwords on the sign-in pages.

Cloned once, e.g. to `/srv/cloudflare`. It can as well run from a laptop:
it only talks to Cloudflare.

## What it sets

| | Value | Why |
| --- | --- | --- |
| SSL | Full (strict) | Cloudflare checks the origin's certificate. Caddy has valid ones |
| Minimum TLS | 1.2 | every crawler and browser in use speaks it |
| Always Use HTTPS, Automatic HTTPS Rewrites | on | |
| Bot Fight Mode | **off** | on Free it can't be skipped by any rule, so it would also challenge some good bots |
| Block AI bots | off | AI crawlers are welcome |
| Managed robots.txt | off | each site's own `robots.txt` decides |

Custom rules (Security > WAF > Custom rules), in this order. The first match
with a final action wins:

| # | Rule | Action |
| --- | --- | --- |
| 1 | Verified bot (`cf.client.bot`: Google, Bing, Meta, AI crawlers...) | skip the rules below, rate limiting, Browser Integrity Check and Security Level; logged |
| | the zone's own rules from `overrides/<zone>.json`, if any | |
| 2 | Says Googlebot, Bingbot or Applebot, but isn't a verified bot | block |
| 3 | Paths with `/.env`, `/.git`, `/.svn`, `/.aws`, `/.ht`, `/vendor/phpunit/`, or exactly `/wp-config.php`, `/phpinfo.php` | block |
| 4 | `/wp-login.php` | managed challenge (most people see nothing, or a tick box) |

Rate limiting (Security > WAF > Rate limiting rules): more than 5 requests in
10 seconds from one IP on `/wp-login.php` or `/authelia/api/firstfactor`
block it for 10 seconds. These are the Free plan's numbers. Authelia's own
lock (five wrong passwords) still applies behind it.

The Free plan allows 5 custom rules, 1 rate limiting rule, and no `matches`
(regular expressions). The baseline uses 4 custom rules, which leaves room for
**one** rule of your own per zone.

**The script replaces** the zone's custom rules and rate limiting rules with
these. Rules added by hand in the dashboard go away; it saves them first in
`backups/`. A rule a zone needs goes in its overrides file instead.

## What is where

| | |
| --- | --- |
| `apply-baseline.sh` | the settings and rules above, on every zone. Dry run unless `--apply` |
| `aop-setup.sh` | [Authenticated Origin Pulls](#authenticated-origin-pulls), with our own certificate |
| `lib.sh` | the API calls and the list of zones, used by both |
| `overrides/<zone>.json` | one zone's own rule, e.g. `overrides/example.com.json`. In git |
| `overrides/EXAMPLE.json` | a model to copy: a webhook that must never be challenged |
| `overrides/<zone>.settings.json` | one zone's own settings, e.g. `{"ssl": null}` to keep its SSL mode. In git |
| `backups/` | the rules there were before each `--apply`. **Not in git** |
| `aop/` | the AOP CA and client certificate, with their keys. **Not in git** |

## The token

In the dashboard: My Profile > API Tokens > Create Token > Custom token. These
permissions, with Zone Resources on "All zones" (or the zones you mean):

| | | |
| --- | --- | --- |
| Zone | Zone | Read |
| Zone | Zone Settings | Edit |
| Zone | Zone WAF | Edit |
| Zone | Bot Management | Edit |
| Zone | SSL and Certificates | Edit |

Give it an expiry date, and an IP filter on this server if it runs only here.
Type it hidden, so it's neither in a file nor in the shell history:

```bash
read -rsp 'Cloudflare token: ' CF_API_TOKEN; echo; export CF_API_TOKEN
```

## Run

Needs `curl` and `jq` (`apt install curl jq`); `aop-setup.sh` also `openssl`.

```bash
git clone https://github.com/FrancescoCorbosiero/prd-web-eu1-01-cloudflare /srv/cloudflare
cd /srv/cloudflare
./apply-baseline.sh              # dry run: shows "now -> new" for each zone
./apply-baseline.sh --apply      # changes what showed "->"
```

Only some zones (names separated by spaces):

```bash
ZONES="example.com example.it" ./apply-baseline.sh --apply
```

A zone that can't take the baseline (an overrides file that doesn't fit Free)
is skipped with the reason, and the others go ahead. The script ends with
`FAILED` and the zones' names, and exits 1.

If Cloudflare refuses to change Block AI bots or Managed robots.txt through
the API, the script turns off at least Bot Fight Mode and says so: set the
others by hand.

### Then, by hand

The script ends with these, since the API can't do them on Free:

- **AI Crawl Control:** Search, Agent and Training crawlers all on **Allow**.
  Blocking Training also blocks Googlebot and Bingbot, which crawl for both.
- **DNS > Settings: DNSSEC** on. If the domain isn't registered at Cloudflare,
  add the DS record it shows at the registrar.
- **Security > Events**, a day later: nothing legitimate blocked. Filter on
  "Verified bot", and on each baseline rule.

## A zone's own rule

Copy the model, named after the zone, and edit it:

```bash
cp overrides/EXAMPLE.json overrides/example.com.json
```

It's a JSON list of rules in Cloudflare's format (`description`,
`expression`, `action`, ...), placed right after the verified bots rule. The
model skips everything for `POST` to `/webhooks/...`: payment and shipping
providers call from servers, can't pass a challenge, and may send many
requests at once. Point it at the site's real webhook path (e.g. Stripe on
WooCommerce: `/?wc-api=wc_stripe`, so `http.request.uri.query contains
"wc-api=wc_stripe"`).

Another common one: a monitoring service that sees the sign-in page as down.

`/xmlrpc.php` is **not** blocked by the baseline: WooPayments and Jetpack
talk to WordPress.com through the Jetpack connection, and blocking it could
break payments. CrowdSec still bans whoever brute-forces it. Block it on a
zone (an override rule) only after Caddy's access log shows that nothing
legitimate calls it there.

## A zone's own settings

`overrides/<zone>.settings.json` changes the settings above for one zone. A
setting set to `null` is left as it is on that zone. For example, a zone
whose origin has no publicly valid certificate (Caddy's `tls internal`)
keeps its current SSL mode, since Full (strict) would take it down:

```json
{"ssl": null}
```

The dry run shows it as `kept (override)`.

One rule per zone fits Free. Then:

```bash
jq . overrides/example.com.json          # a typo shows here
ZONES=example.com ./apply-baseline.sh    # dry run
ZONES=example.com ./apply-baseline.sh --apply
```

## Authenticated Origin Pulls

With AOP, Cloudflare shows a client certificate to the server on every
request, and Caddy refuses whoever doesn't have it. Someone who finds the
server's IP can't reach the sites around Cloudflare, its rules and its cache.

Cloudflare also has one global AOP certificate, but it's **the same for every
Cloudflare account**: trusting it lets in anyone's zone pointed at this IP.
So `aop-setup.sh` makes our own: a CA (RSA 4096, 10 years) and a client
certificate it signs (client authentication only, 3 years), in `aop/`. Caddy
trusts only that CA.

**Order: Cloudflare first, then Caddy.** The other way round, Caddy refuses
Cloudflare and the sites go down until the step is undone.

```bash
./aop-setup.sh                       # every zone; ZONES="..." works here too
```

For each zone it uploads the certificate (unless it's already there), waits
until it's active on Cloudflare's network, usually a minute or two, then turns
AOP on. It changes nothing on the sites yet: Caddy ignores a certificate it
doesn't ask for. Then, as it prints:

1. **The CA next to Caddy**, before any label points at it: a missing file
   stops Caddy loading its whole configuration.

   ```bash
   cp aop/ca.pem /srv/caddy/certs/aop-ca.pem      # Caddy's certs/ folder, mounted on /certs
   ```

2. **Site by site**, only on zones the script turned on, add these to the
   container's Caddy labels, `docker compose up -d` in the site's folder,
   open the site, then the next:

   ```yaml
   caddy.tls.client_auth.mode: require_and_verify
   caddy.tls.client_auth.trust_pool: file /certs/aop-ca.pem
   ```

   From then on the site answers only through Cloudflare's proxy (orange
   cloud): a DNS-only (grey) name, or a `curl` straight to the server, gets a
   TLS error. A check from the server itself must go through Cloudflare too.

3. **Keys off the server.** Copy all of `aop/` somewhere safe (a password
   manager, an encrypted disk), then `rm aop/ca.key aop/client.key`. Caddy
   needs only `aop-ca.pem`; the keys come back only to renew.

4. **A reminder** a month before the client certificate expires (the script
   prints the date, also `openssl x509 -enddate -noout -in aop/client.pem`).

### Renew

Before the client certificate expires (the CA lasts 10 years, Caddy needs no
change):

```bash
# aop/ca.key back from the safe copy first
mv aop/client.pem aop/client.pem.old; mv aop/client.key aop/client.key.old
./aop-setup.sh             # signs a new one, uploads it to every zone
```

Cloudflare uses the newest active certificate of a zone. Once every zone shows
it active and the sites answer, delete the old one in the dashboard (SSL/TLS >
Origin Server > Authenticated Origin Pulls) and the `.old` files here. Keys
off the server again.

If the certificate expires anyway, every site with the labels goes down: take
the two labels off, renew, put them back.

### Turn it off for a site

Take its two labels off and `docker compose up -d`. Only then, if wanted, turn
AOP off for the zone (same dashboard page). Caddy first, Cloudflare second:
the order of setting it up, reversed.

## Day to day

| To | Do |
| --- | --- |
| A new zone | add it on Cloudflare, then `ZONES=new.com ./apply-baseline.sh --apply` and `ZONES=new.com ./aop-setup.sh` |
| Check nothing drifted | `./apply-baseline.sh`: every line says `ok` |
| Change the baseline | edit `apply-baseline.sh`, commit, dry run, `--apply` |
| See what's blocked | Security > Events, filter by rule |
| Put back the old rules | see below |

To put back rules from a backup (in parentheses: a subshell, so `lib.sh`
doesn't change the shell you type in):

```bash
(
  source ./lib.sh
  f=backups/example.com.http_request_firewall_custom.20261129T160000Z.json
  api PUT "/zones/$(zone_id example.com)/rulesets/phases/http_request_firewall_custom/entrypoint" \
    "$(jq -c '{rules: [.rules[] | del(.id, .version, .last_updated, .ref)]}' "$f")" >/dev/null && echo restored
)
```

The next `--apply` puts the baseline back.

## Troubleshooting

- **`Cloudflare refused ... 10000: Authentication error`:** the token lacks a
  permission from [the token](#the-token), or doesn't cover that zone, or has
  expired.
- **`No zone ... for this token`:** a typo in `ZONES`, or the token's Zone
  Resources leave it out.
- **The rules PUT is refused with a field or operator not allowed:** an
  overrides rule uses something the Free plan doesn't have (regex,
  some fields, a rate limiting option).
- **526 after `--apply`:** SSL strict, and the origin's certificate isn't valid
  for that name. Check the site's certificate in Caddy (`docker logs caddy`).
- **A crawler is blocked:** Security > Events shows which rule. A real
  Googlebot is a verified bot and passes rule 1; one blocked by rule 2 is a
  fake. If it's an AI crawler, check AI Crawl Control is on Allow.
- **A site gives a TLS error or 400 after the AOP labels:** the zone's AOP
  isn't on (run `./aop-setup.sh` for it), the name is DNS-only (grey cloud),
  or `aop-ca.pem` isn't in Caddy's `certs/`. Take the labels off first, then
  look.
- **`aop-setup.sh` waits and gives up:** the certificate is still deploying.
  Run it again later: it picks up where it was, and AOP stays off for that zone
  meanwhile.
