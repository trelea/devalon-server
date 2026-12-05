# @devalon.dev/server

Hono API on Cloudflare Workers, backed by Kysely + Turso (libSQL). It receives
the event envelopes produced by `@devalon.dev/credits/signals` and forwards them
to Meta Conversions API.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/health` | Checks database connectivity |
| `POST` | `/meta-pixel-access-tokens` | Registers a pixel (requires `X-Admin-Token`) |
| `PATCH` | `/meta-pixel-access-tokens/:pixel_id` | Partially updates a pixel, including secret rotation (admin only) |
| `POST` | `/:pixel_id/signals` | Public CAPI forwarding endpoint used by the SDK's keepalive `fetch` |

Register a token:

```bash
curl -X POST https://signal.devalon.dev/meta-pixel-access-tokens \
  -H 'Content-Type: application/json' \
  -H 'X-Admin-Token: <secret>' \
  -d '{"pixel_id":"YOUR_PIXEL_ID","access_token":"EA..."}'
```

The access token is never returned by the API and never exposed to the browser.
`PATCH /meta-pixel-access-tokens/:pixel_id` updates only the fields you send:

```bash
curl -X PATCH https://signal.devalon.dev/meta-pixel-access-tokens/YOUR_PIXEL_ID \
  -H 'Content-Type: application/json' \
  -H 'X-Admin-Token: <secret>' \
  -d '{"origin":"https://ventprime.md","enforce_browser_checks":true,"rotate_signing_secret":true}'
```

Accepted fields: `access_token`, `origin` (`""` clears it),
`enforce_browser_checks`, `allow_dev_origins`, `rotate_signing_secret`, and
`signing_secret` (supply your own value instead of rotating). Omitted fields
stay unchanged; a body with
no recognized fields returns `400`. Both secret options return the value **once**
in the response — give it to the site's backend. If both are supplied,
`signing_secret` wins.

## Signals endpoint protection

The public `/:pixel_id/signals` endpoint has four optional layers. All values
live on the single pixel row, so the route makes one database query.

1. **Browser headers** — with `enforce_browser_checks: true`, requests must carry
   `Origin`, `Sec-Fetch-Dest: empty`, a cross-/same-site `Sec-Fetch-Site`, and
   `Sec-Fetch-Mode` of `cors` (keepalive `fetch`) or `no-cors` (`sendBeacon`).
   Plain REST clients don't send these.
2. **Origin** — when `origin` is set on the pixel, the request `Origin` must match
   it. One origin per pixel; an empty value leaves the endpoint open. With
   `allow_dev_origins: true`, loopback and private IPv4 origins are also accepted
   (see below).
3. **JWT** — when `signing_secret` is set, the site's backend mints short-lived
   tokens with `createDevalonSignalJwt()` and passes them as `meta.jwt`. The SDK
   sends them as `Authorization: Bearer <token>`; a token in the envelope is
   accepted only as a temporary fallback for older SDK versions and logs
   `signals.deprecated` with `reason: jwt_in_body`. The Worker verifies the HMAC
   signature and the `exp`, `pixel_id` and `origin` claims. A stolen token
   expires within five minutes; a curl client without the backend secret cannot
   mint a new one.
4. **Rate limit** — 60 events per minute per `pixel_id` + IP, checked before the
   database lookup. The map is in-memory and isolate-local (not global); a
   distributed limit would need a Durable Object or KV. Returns `429`.

### Bot filtering

Before any of the four layers, `POST /:pixel_id/signals` drops obvious bots with
`204 No Content`: the four pure bot ASNs (`32934` Meta, `398324`/`398705`/`398722`
Censys — `request.cf.asn`, no `botManagement` needed on the Free plan), a missing
`User-Agent`, or known crawler / scraper / scanner names in it
(`facebookexternalhit`, `Googlebot`, `Bytespider`, `curl`, `python-requests`,
`Nikto`, and others). Each drop logs `bot.dropped` with a dynamic `reason` (such
as `asn:398324`) and the matched `asn` — never an IP or other PII — so the
request never reaches the rate limiter, the geo lookup or Meta CAPI.

A wider set of cloud, hosting and VPN ASNs (Contabo, Hetzner, AWS, Google Cloud,
Datacamp/CDN77, M247, and others) is **not dropped**: those ranges also carry
real backend integrations and visitors behind VPNs. For them the Worker only
skips `resolve_external_geo()` — the event still goes to Meta CAPI with whatever
`request.cf` and the caller supplied — and logs `geo.skipped` with
`reason: "datacenter"` plus the `asn`.

When a pixel has `enforce_browser_checks: true`, two extra consistency checks run
after the token row is read: a missing `Accept-Language` and a `Chrome/xx` UA
without `Sec-Fetch-Mode` are treated as spoofed and dropped with `204` as well.
They stay off by default so backend/JWT integrations without browser headers
keep working.

On the Free plan the five included Cloudflare WAF custom rules can block the
same traffic at the edge, before the Worker starts and consumes its request
quota. Keep those rules in the Cloudflare dashboard, not in this repo.

Layers 1, 2 and 4 are filters: their values can be copied from a page. The JWT
is the actual boundary — it is minted with a secret the browser never has, and
it expires within five minutes. All layers are skipped when unconfigured, so
existing integrations keep working.

### Development origins

`allow_dev_origins` is an admin-only, per-pixel switch for testing from a local
machine. When enabled, the origin check additionally accepts loopback hosts
(`localhost`, `*.localhost`, `127.0.0.1`, `::1`) and private IPv4 addresses
(`10/8`, `172.16/12`, `192.168/16`) on any port. JWT origin binding also accepts
a token minted for the local origin, or for the registered production origin,
when the request comes from one of those addresses. Public origins never match
and the switch is off by default.

```bash
# Enable for testing
curl -X PATCH https://signal.devalon.dev/meta-pixel-access-tokens/YOUR_PIXEL_ID \
  -H 'Content-Type: application/json' \
  -H 'X-Admin-Token: <secret>' \
  -d '{"allow_dev_origins":true}'

# Disable when done
curl -X PATCH https://signal.devalon.dev/meta-pixel-access-tokens/YOUR_PIXEL_ID \
  -H 'Content-Type: application/json' \
  -H 'X-Admin-Token: <secret>' \
  -d '{"allow_dev_origins":false}'
```

Accepted events carry `dev_origin: true` in `signals.in`. Leave the switch off
in production: while it is on, anyone on those local/private addresses can post
events with a valid short-lived token.

## User data and privacy

The signals envelope may carry `user_data` with these customer fields, which
the Worker normalizes and SHA-256 hashes before calling the Graph API:

| Envelope field | Meta `user_data` key | Normalization |
| --- | --- | --- |
| `email` | `em` | Trim, lowercase |
| `phone` | `ph` | Digits only, leading zeros dropped (country code required) |
| `firstName` / `name` / `fn` | `fn` | Lowercase, punctuation stripped, never split |
| `lastName` / `ln` | `ln` | Lowercase, punctuation stripped |
| `externalId` | `external_id` | Trim; case-sensitive |
| `ge` | `ge` | `f` or `m`; caller-supplied only |
| `db` | `db` | `YYYYMMDD`; caller-supplied only |
| `ct` / `st` / `zp` / `country` | same keys | Lowercase, no spaces or punctuation; auto-filled from `request.cf` |

`ct`, `st`, `zp` and `country` are filled from Cloudflare's `request.cf`
(`city`, `regionCode`, `postalCode`, `country`), then from a fallback lookup only
when needed. Caller-supplied values always win, including already-hashed ones,
so precise CRM data can override the IP estimate. All four fields are extracted,
cached and forwarded whenever a source provides them.

If the caller already supplies `ct` and `country`, no lookup runs at all.
Otherwise the Worker checks `caches.default` (the Workers Cache API, keyed by a
SHA-256 hash of the IP) for a result resolved earlier; on a miss it asks
ipwho.is and then ipapi.co for the remaining gaps (first source wins). The
provider loop stops as soon as `city` and `country` are present — postal and
region codes often do not exist for mobile or European IPs, so they are not
worth a second provider call. Configure the providers with
`GEO_LOOKUP_URL_PRIMARY` and `GEO_LOOKUP_URL_SECONDARY`; set either to an empty
string to disable it, and set `GEO_LOOKUP_KEY` if your provider requires one.
Defaults are `https://ipwho.is/{ip}?fields=city,region_code,postal,country_code`
and `https://ipapi.co/{ip}/json/`. Lookups run after the 202 response and time
out after 1.5 s. Only populated results are cached, with a 24-hour TTL
(`s-maxage=86400`); empty `{}` results are never cached, so the next event can
retry. The cache is local to each Cloudflare data center and best-effort:
entries may be evicted early, and traffic landing in another data center simply
repeats the fallback lookup. Failures are skipped silently and never block CAPI
delivery.
The visitor IP is sent to those providers only when a fallback runs. City and
postal code may be wrong under VPNs or mobile networks. `ge` and `db` have no
such source and stay empty unless the caller supplies them.

`leadId` is the exception: Meta requires it verbatim, so it is emitted as
`lead_id` without hashing. Values already hashed by the SDK's
`hash_meta_user_data()` (64 hex characters, uppercase accepted) are passed
through unchanged and lowercased. `fbp`, `fbc`, `client_user_agent` and
`client_ip_address` are also sent raw, as Meta requires. Client and server
normalization use identical rules. All hashes are computed in one parallel
batch. When an event arrives without `fbc`, the collector rebuilds it from an
`fbclid` in `event_source_url` or `referrer` (the event timestamp becomes the
creation time) and forwards `referrer_url` at event level. The `signals.in`
line records `fbc_source` as `payload`, `event_source_url`, `referrer` or
`none`. The optional `opt_out` and `data_processing_options` fields are
forwarded at event level. The `custom_data` whitelist includes Meta's standard
keys plus `status`, `lead_event_source` and `custom_properties` (objects are
serialized to JSON strings). Tokens and raw event params are never logged, but
the `geo.*` lines intentionally include the visitor IP and the resolved geo
fields.

## Local development

```bash
yarn install
yarn migration:run   # apply schema changes to Turso
yarn dev             # wrangler dev
```

Create a gitignored `.dev.vars` file with `TURSO_DATABASE_URL`,
`TURSO_AUTH_TOKEN` and `ADMIN_TOKEN` before running `yarn dev`. Set
`META_GRAPH_API_BASE_URL` to a local mock while testing to avoid sending real
events to Meta. `wrangler.jsonc` holds non-secret vars; secrets come from
`.dev.vars` locally and from Worker secrets in production.

## Deploy

Deployment is automated by `.github/workflows/deploy.yml` on every push to
`main`. The job runs typecheck, applies migrations, then deploys with
`cloudflare/wrangler-action@v4`.

Required GitHub repository secrets:

- `CLOUDFLARE_API_TOKEN`
- `CLOUDFLARE_ACCOUNT_ID`
- `TURSO_DATABASE_URL`
- `TURSO_AUTH_TOKEN`
- `ADMIN_TOKEN`

Manual deploy (requires Cloudflare credentials):

```bash
yarn typecheck
yarn build        # dry-run bundle into dist/
yarn deploy
```

## Logs

The Worker emits one JSON line per event: `signals.in` (including `has_fbc`,
`has_fbp` and `fbc_source`), `capi.ok`, `capi.fail`, `token.created`,
`token.missing`, `token.rejected`, `signals.rejected` and `signals.deprecated`
(legacy JWT in the envelope), `bot.dropped` for filtered crawlers (`reason`,
plus `asn` for ASN-based drops), plus `geo.resolved` for each
geo lookup (source, providers queried and the resolved `city`/`regionCode`/
`postalCode`/`country`) and `geo.skipped` when the caller, Cloudflare or a
datacenter ASN made the lookup unnecessary. Tokens and raw event params are
never logged; the `geo.*` lines carry the visitor IP and geo fields in clear
text by design.
Watch them live with:

```bash
npx wrangler tail devalon-server
```

or in the dashboard under **Workers & Pages → devalon-server → Logs**. The
Graph API call runs in `waitUntil`, so its success/failure line appears after
the `202 Accepted` response.

## Custom domain

The Worker is published on `workers.dev` by default. To match the SDK's default
endpoint, create `signal.devalon.dev` in Cloudflare DNS and attach it to this
Worker via **Workers & Pages → devalon-server → Settings → Domains & Routes**.
No SDK change is needed.

## Migrations

Migration files live in `src/migrations/` and are applied with
`yarn migration:run`. Do not delete already-applied migration files: Kysely
records them in `kysely_migration` and rejects missing files.
