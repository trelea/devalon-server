/** Abuse filters for the public signals endpoint. */

interface CfRequestProperties {
  asn?: number | string | null;
}

/**
 * Networks with no legitimate traffic on the signals endpoint: Meta crawlers
 * and Censys scanners. Safe to drop unconditionally.
 */
export const PURE_BOT_ASNS = new Set<number>([
  32934, // Meta / Facebook (facebookexternalhit, meta-externalagent)
  398324, // Censys
  398705, // Censys
  398722, // Censys
]);

/**
 * Hosting, cloud and VPN networks. These also carry real backend integrations
 * and visitors behind VPNs, so they are never dropped — only excluded from
 * external geo lookups, where an IP-based estimate is unlikely to exist.
 */
export const DATACENTER_ASNS = new Set<number>([
  36352, // ColoCrossing
  51167, // Contabo
  45102, // Alibaba Cloud
  132203, // Tencent Cloud
  136907, // Huawei Cloud
  16509, // Amazon AWS
  14618, // Amazon AWS (US-East legacy)
  15169, // Google LLC
  396982, // Google Cloud
  8075, // Microsoft / Azure
  14061, // DigitalOcean
  24940, // Hetzner
  16276, // OVH
  63949, // Akamai Connected Cloud (Linode)
  20473, // Vultr
  9009, // M247
  60068, // Datacamp / CDN77 (also NordVPN and CyberGhost exits)
]);

/** Crawlers, scrapers, scanners and CLI clients that identify themselves. */
const BOT_UA_RE =
  /bot|crawl|spider|slurp|facebookexternalhit|meta-externalagent|whatsapp|telegrambot|twitterbot|linkedinbot|discordbot|slackbot|headlesschrome|lighthouse|pagespeed|pingdom|uptimerobot|curl|wget|python-requests|go-http-client|bytespider|petalbot|claude-web|ia_archiver|diffbot|screaming frog|dataforseo|gtmetrix|censysinspect|expanse|zgrab|masscan|nuclei/i;

/** Reads the client ASN from Cloudflare. Available on the Free plan. */
export function get_asn(request: Request): number | undefined {
  const cf = (request as unknown as { cf?: CfRequestProperties | null }).cf;
  const asn = Number(cf?.asn);
  return Number.isFinite(asn) && asn > 0 ? asn : undefined;
}

/**
 * Cheap bot detection that runs before rate limiting or any external lookup.
 * `cf.botManagement` is not used because it is unavailable on the Free plan.
 */
export function detect_bot(request: Request): string | undefined {
  const asn = get_asn(request);
  if (asn !== undefined && PURE_BOT_ASNS.has(asn)) return `asn:${asn}`;

  const ua = request.headers.get("user-agent")?.trim();
  if (!ua) return "missing_ua";
  if (BOT_UA_RE.test(ua)) return "ua_bot";

  return undefined;
}

/** Returns the ASN when the request comes from a hosting/VPN network. */
export function datacenter_asn(request: Request): number | undefined {
  const asn = get_asn(request);
  return asn !== undefined && DATACENTER_ASNS.has(asn) ? asn : undefined;
}

/**
 * Consistency checks for a claimed browser identity. Only call this when the
 * pixel has `enforce_browser_checks` enabled: server/JWT integrations may
 * legitimately omit browser-only headers.
 */
export function detect_header_mismatch(request: Request): string | undefined {
  const lang = request.headers.get("accept-language")?.trim();
  if (!lang) return "missing_accept_language";

  const ua = request.headers.get("user-agent") ?? "";
  if (/Chrome\/\d{2,}/i.test(ua) && !request.headers.get("sec-fetch-mode")) {
    return "spoofed_chrome_ua";
  }

  return undefined;
}

/** Normalizes an admin-registered origin to `scheme://host[:port]`. */
export function normalize_origin(value: string): string | undefined {
  try {
    const url = new URL(value.trim());
    if (url.protocol !== "http:" && url.protocol !== "https:") return undefined;
    if (url.pathname !== "/" || url.search || url.hash || url.username || url.password) {
      return undefined;
    }
    return `${url.protocol}//${url.host.toLowerCase()}`;
  } catch {
    return undefined;
  }
}

/**
 * Browser-controlled fetch metadata; plain HTTP clients do not send these.
 * `no-cors` comes from sendBeacon, `cors` from the SDK's keepalive fetch.
 * A client can forge them, so this filters casual abuse, not authentication.
 */
export function has_browser_headers(req: Request): boolean {
  const origin = req.headers.get("origin");
  const mode = req.headers.get("sec-fetch-mode");
  const dest = req.headers.get("sec-fetch-dest");
  const site = req.headers.get("sec-fetch-site");

  return (
    Boolean(origin) &&
    (mode === "no-cors" || mode === "cors") &&
    dest === "empty" &&
    (site === "cross-site" || site === "same-site")
  );
}

const PRIVATE_IPV4 = [
  /^127\./,
  /^10\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^192\.168\./,
];

/**
 * Recognizes local/private origins used for development: loopback hosts and
 * RFC1918 IPv4 addresses on any port. Admin-enabled per pixel; public origins
 * never match, so this can only widen access when explicitly switched on.
 */
export function is_dev_origin(origin: string | undefined): boolean {
  if (!origin) return false;

  let url: URL;
  try {
    url = new URL(origin);
  } catch {
    return false;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return false;

  const host = url.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host === "[::1]") return true;
  return PRIVATE_IPV4.some((pattern) => pattern.test(host));
}

interface RateBucket {
  count: number;
  reset_at: number;
}

const buckets = new Map<string, RateBucket>();
const MAX_BUCKETS = 5_000;
const DEFAULT_LIMIT = 60;
const DEFAULT_WINDOW_MS = 60_000;

/** Isolate-local rate limit. Returns false when the request should be rejected. */
export function allow_request(
  key: string,
  limit = DEFAULT_LIMIT,
  window_ms = DEFAULT_WINDOW_MS,
): boolean {
  const now = Date.now();
  const current = buckets.get(key);

  if (!current || current.reset_at <= now) {
    if (buckets.size >= MAX_BUCKETS) {
      const oldest = buckets.keys().next().value;
      if (oldest !== undefined) buckets.delete(oldest);
    }
    buckets.set(key, { count: 1, reset_at: now + window_ms });
    return true;
  }

  if (current.count >= limit) return false;
  current.count += 1;
  return true;
}

/** Test helper — clears all in-memory rate-limit buckets. */
export function reset_rate_limits(): void {
  buckets.clear();
}
