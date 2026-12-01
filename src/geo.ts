import type { SignalUserData } from "./capi.js";

/**
 * IP-geolocation fields Cloudflare attaches to the incoming request. All are
 * available on every Workers plan via `request.cf` — no external lookup is
 * needed when these are present.
 */
export interface IncomingRequestGeo {
  city?: string | undefined;
  regionCode?: string | undefined;
  postalCode?: string | undefined;
  country?: string | undefined;
}

/** Optional provider configuration. Both providers are on by default. */
export interface GeoLookupEnv {
  GEO_LOOKUP_URL_PRIMARY?: string | undefined;
  GEO_LOOKUP_URL_SECONDARY?: string | undefined;
  GEO_LOOKUP_KEY?: string | undefined;
}

/**
 * The part of the Workers Cache API used here. Structural so a fake can be
 * injected in Node tests, where the `caches` global does not exist.
 */
export interface EdgeCache {
  match(key: string): Promise<Response | undefined>;
  put(key: string, value: Response): Promise<void>;
}

interface CfGeoProperties {
  city?: string | null;
  regionCode?: string | null;
  postalCode?: string | null;
  country?: string | null;
}

type GeoSource = "cache" | "providers" | "none";

const DEFAULT_PRIMARY =
  "https://ipwho.is/{ip}?fields=city,region_code,postal,country_code";
const DEFAULT_SECONDARY = "https://ipapi.co/{ip}/json/";
const LOOKUP_TIMEOUT_MS = 1_500;
const MAX_RESPONSE_BYTES = 16 * 1024;
const CACHE_TTL_S = 24 * 60 * 60;
const CACHE_ORIGIN = "https://geo-cache.internal";

/** `caches.default` is a runtime global; Node has no such global. */
function default_edge_cache(): EdgeCache | undefined {
  return (globalThis as { caches?: { default?: EdgeCache } }).caches?.default;
}

/** One JSON line per resolution, in the same shape as the route logger. */
function log_geo(
  ip: string,
  source: GeoSource,
  providers: string[],
  geo: IncomingRequestGeo,
): void {
  console.info(
    JSON.stringify({
      level: "info",
      event: "geo.resolved",
      time: new Date().toISOString(),
      ip,
      source,
      ...(providers.length > 0 ? { providers } : {}),
      geo,
    }),
  );
}

function non_empty(value: string | null | undefined): string | undefined {
  return typeof value === "string" && value.trim() ? value : undefined;
}

/** Reads geo fields from a request. Returns only values Cloudflare supplied. */
export function read_geo(request: Request): IncomingRequestGeo {
  const cf = (request as unknown as { cf?: CfGeoProperties | null }).cf;
  if (!cf) return {};

  const geo: IncomingRequestGeo = {};
  const city = non_empty(cf.city);
  const regionCode = non_empty(cf.regionCode);
  const postalCode = non_empty(cf.postalCode);
  const country = non_empty(cf.country);

  if (city) geo.city = city;
  if (regionCode) geo.regionCode = regionCode;
  if (postalCode) geo.postalCode = postalCode;
  if (country) geo.country = country;

  return geo;
}

/**
 * Fills missing geo fields from the request. Caller-supplied values always win,
 * including already-hashed 64-character values, which must never be replaced.
 */
export function merge_geo_user_data(
  caller: SignalUserData | undefined,
  geo: IncomingRequestGeo,
): SignalUserData | undefined {
  const merged: SignalUserData = { ...(caller ?? {}) };

  if (!merged.ct && geo.city) merged.ct = geo.city;
  if (!merged.st && geo.regionCode) merged.st = geo.regionCode;
  if (!merged.zp && geo.postalCode) merged.zp = geo.postalCode;
  if (!merged.country && geo.country) merged.country = geo.country;

  return Object.keys(merged).length > 0 ? merged : undefined;
}

/** City + country are enough: postal/region may not exist for every IP. */
export function has_sufficient_geo(geo: IncomingRequestGeo): boolean {
  return Boolean(geo.city && geo.country);
}

function text_field(data: Record<string, unknown>, key: string): string | undefined {
  const value = data[key];
  return typeof value === "string" && value.trim() ? value : undefined;
}

/** Both providers use the same four field names. */
function parse_provider_response(raw: unknown): IncomingRequestGeo {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return {};
  const data = raw as Record<string, unknown>;
  if (data.success === false || data.error === true) return {};

  const geo: IncomingRequestGeo = {};
  const city = text_field(data, "city");
  const regionCode = text_field(data, "region_code");
  const postalCode = text_field(data, "postal");
  const country = text_field(data, "country_code") ?? text_field(data, "country");

  if (city) geo.city = city;
  if (regionCode) geo.regionCode = regionCode;
  if (postalCode) geo.postalCode = postalCode;
  if (country) geo.country = country;

  return geo;
}

/** Validates the internal shape we write to the cache; empty is a miss. */
function parse_cached_geo(raw: unknown): IncomingRequestGeo | undefined {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return undefined;

  const data = raw as Record<string, unknown>;
  const geo: IncomingRequestGeo = {};
  const city = text_field(data, "city");
  const regionCode = text_field(data, "regionCode");
  const postalCode = text_field(data, "postalCode");
  const country = text_field(data, "country");

  if (city) geo.city = city;
  if (regionCode) geo.regionCode = regionCode;
  if (postalCode) geo.postalCode = postalCode;
  if (country) geo.country = country;

  return Object.keys(geo).length > 0 ? geo : undefined;
}

async function fetch_provider(
  template: string,
  ip: string,
  key: string | undefined,
): Promise<IncomingRequestGeo> {
  try {
    const url = new URL(template.replace("{ip}", encodeURIComponent(ip)));
    if (url.protocol !== "https:") return {};
    if (key) url.searchParams.set("key", key);

    const response = await fetch(url, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(LOOKUP_TIMEOUT_MS),
    });
    if (!response.ok) return {};

    const body = await response.text();
    if (body.length > MAX_RESPONSE_BYTES) return {};

    return parse_provider_response(JSON.parse(body));
  } catch {
    // Timeouts, rate limits and malformed responses all degrade to no geo.
    return {};
  }
}

function provider_name(template: string): string {
  try {
    return new URL(template).host;
  } catch {
    return template;
  }
}

/** Hash the IP so no raw address appears in a cache key, including IPv6. */
async function cache_key(ip: string): Promise<string> {
  const bytes = new TextEncoder().encode(ip);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const hex = Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");

  return `${CACHE_ORIGIN}/geo/${hex}`;
}

async function read_cached_geo(
  ip: string,
  edge: EdgeCache,
): Promise<IncomingRequestGeo | undefined> {
  try {
    const cached = await edge.match(await cache_key(ip));
    if (!cached) return undefined;

    const body = await cached.text();
    if (body.length > MAX_RESPONSE_BYTES) return undefined;

    return parse_cached_geo(JSON.parse(body));
  } catch {
    // Corrupt entries and cache errors are treated as misses.
    return undefined;
  }
}

async function write_cached_geo(
  ip: string,
  geo: IncomingRequestGeo,
  edge: EdgeCache,
): Promise<void> {
  const response = new Response(JSON.stringify(geo), {
    status: 200,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": `public, max-age=${CACHE_TTL_S}, s-maxage=${CACHE_TTL_S}`,
    },
  });

  try {
    await edge.put(await cache_key(ip), response);
  } catch {
    // A cache failure must never affect CAPI delivery.
  }
}

/**
 * Fallback chain for fields Cloudflare did not supply: ipwho.is first, then
 * ipapi.co for any remaining gaps. First source wins. The loop stops as soon as
 * city and country are present, since postal/region are often unavailable.
 * Only populated results are cached in `caches.default` for 24 hours; empty
 * results are never cached, so the next event can retry the providers.
 */
export async function resolve_external_geo(
  ip: string,
  env: GeoLookupEnv,
  edge: EdgeCache | undefined = default_edge_cache(),
): Promise<IncomingRequestGeo> {
  if (!ip) return {};

  if (edge) {
    const cached = await read_cached_geo(ip, edge);
    if (cached !== undefined) {
      log_geo(ip, "cache", [], cached);
      return cached;
    }
  }

  const templates = [
    env.GEO_LOOKUP_URL_PRIMARY ?? DEFAULT_PRIMARY,
    env.GEO_LOOKUP_URL_SECONDARY ?? DEFAULT_SECONDARY,
  ].filter((template) => typeof template === "string" && template.trim().length > 0);

  const merged: IncomingRequestGeo = {};
  const providers: string[] = [];
  for (const template of templates) {
    providers.push(provider_name(template));
    const found = await fetch_provider(template, ip, env.GEO_LOOKUP_KEY);
    if (!merged.city && found.city) merged.city = found.city;
    if (!merged.regionCode && found.regionCode) merged.regionCode = found.regionCode;
    if (!merged.postalCode && found.postalCode) merged.postalCode = found.postalCode;
    if (!merged.country && found.country) merged.country = found.country;
    if (has_sufficient_geo(merged)) break;
  }

  const populated = Object.keys(merged).length > 0;
  log_geo(ip, populated ? "providers" : "none", providers, merged);

  if (edge && populated) await write_cached_geo(ip, merged, edge);
  return merged;
}
