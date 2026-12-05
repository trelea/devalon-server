/**
 * Conversion of the browser envelope produced by `@devalon.dev/credits/signals`
 * into a Meta Conversions API request, and delivery to the Graph API.
 *
 * The access token never leaves this module: it is read from the database by
 * the route and used only as a query parameter on the outbound request.
 */

export interface SignalUserData {
  email?: string;
  phone?: string;
  externalId?: string;
  /** Meta requires lead_id verbatim; never hashed. */
  leadId?: string;
  /** Alias for firstName, for single-name form fields. */
  name?: string;
  /** Native Meta alias for firstName. */
  fn?: string;
  firstName?: string;
  /** Native Meta alias for lastName. */
  ln?: string;
  lastName?: string;
  ge?: string;
  db?: string;
  ct?: string;
  st?: string;
  zp?: string;
  country?: string;
}

export interface SignalPayload {
  event_name: string;
  event_id: string;
  params: Record<string, unknown>;
  emitted_at?: string;
  capi_test_event_code?: string;
  pixel_id?: string;
  event_time: number;
  action_source?: string;
  fbp?: string;
  fbc?: string;
  event_source_url?: string;
  referrer?: string;
  user_agent?: string;
  language?: string;
  timezone?: string;
  screen?: Record<string, unknown>;
  viewport?: Record<string, unknown>;
  page_title?: string;
  sent_at?: string;
  /** Raw PII from the app; normalized and hashed here before Meta. */
  user_data?: SignalUserData;
  opt_out?: boolean;
  data_processing_options?: string[];
}

export interface MetaCapiEvent {
  event_name: string;
  event_time: number;
  event_id: string;
  action_source: "website";
  event_source_url?: string;
  referrer_url?: string;
  user_data: Record<string, unknown>;
  custom_data?: Record<string, unknown>;
  order_id?: string;
  opt_out?: boolean;
  data_processing_options?: string[];
}

export interface MetaCapiResult {
  events_received: number;
  messages: string[];
  fbtrace_id?: string;
}

export class CapiError extends Error {
  readonly details: unknown;
  readonly status?: number;

  constructor(message: string, details?: unknown, status?: number) {
    super(message);
    this.name = "CapiError";
    this.details = details;
    this.status = status;
  }
}

/** Only Meta's documented custom_data keys are forwarded from event params. */
const CUSTOM_DATA_KEYS = [
  "value",
  "currency",
  "content_ids",
  "contents",
  "content_type",
  "content_name",
  "content_category",
  "num_items",
  "predicted_ltv",
  "search_string",
  "delivery_category",
  "status",
  "lead_event_source",
  "custom_properties",
] as const;

const TEST_CODE_PATTERN = /^[A-Za-z0-9_-]+$/;
const SHA256_HEX = /^[0-9a-f]{64}$/i;
const PUNCTUATION_OR_SYMBOL = /\p{P}|\p{S}/gu;
const NON_ALPHANUMERIC_OR_SPACE = /[\p{P}\p{S}\s]/gu;
const NON_LETTER = /[^\p{L}]/gu;

async function sha256(value: string): Promise<string> {
  const bytes = new TextEncoder().encode(value);
  const digest = await crypto.subtle.digest("SHA-256", bytes);

  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function hash_field(
  value: string | undefined,
  normalize: (value: string) => string,
): Promise<string | undefined> {
  if (!value) return undefined;

  // Trim before the hex check so a stray newline cannot cause double hashing.
  const clean = normalize(value).trim();
  if (!clean) return undefined;

  // Already hashed by the client (`hash_meta_user_data()`): do not hash twice.
  // Uppercase hex is accepted too, canonicalized to lowercase.
  if (SHA256_HEX.test(clean)) return clean.toLowerCase();
  return await sha256(clean);
}

function normalize_email(value: string): string {
  return value.trim().toLowerCase();
}

/** Digits only, including country code; leading zeros dropped. */
function normalize_phone(value: string): string {
  return value.replace(/\D/g, "").replace(/^0+/, "");
}

/** Lowercase, no punctuation, single spaces; UTF-8 letters such as `é` are preserved. */
function normalize_name(value: string): string {
  return value
    .replace(PUNCTUATION_OR_SYMBOL, "")
    .replace(/\s+/g, " ")
    .trim()
    .toLowerCase();
}

/** Splits a full name into first + rest, mirroring `canonical_user_data()`. */
function split_full_name(value: string | undefined): {
  first?: string;
  last?: string;
} {
  if (!value || !value.trim()) return {};
  const tokens = value.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return {};
  if (tokens.length === 1) return { first: tokens[0] };
  return { first: tokens[0], last: tokens.slice(1).join(" ") };
}

function normalize_gender(value: string): string {
  const clean = value.trim().toLowerCase();
  return clean === "f" || clean === "m" ? clean : "";
}

/** Meta expects YYYYMMDD; non-digits are stripped and invalid lengths skipped. */
function normalize_date_of_birth(value: string): string {
  const clean = value.replace(/\D/g, "");
  return /^\d{8}$/.test(clean) ? clean : "";
}

/** City/state/zip: lowercase, no punctuation, symbols or spaces. */
function normalize_compact(value: string): string {
  return value.replace(NON_ALPHANUMERIC_OR_SPACE, "").toLowerCase();
}

/** Lowercase two-letter ISO 3166-1 alpha-2 code. */
function normalize_country(value: string): string {
  return value.replace(NON_LETTER, "").toLowerCase();
}

const FBCLID_PATTERN = /^[A-Za-z0-9_.-]{1,256}$/;

export type FbcSource = "payload" | "event_source_url" | "referrer" | "none";

export interface FbcDerivation {
  fbc?: string;
  source: FbcSource;
}

/** Reads a Meta click id from an absolute URL. Case is preserved. */
function fbclid_from_url(value: string | undefined): string | undefined {
  if (!value) return undefined;

  try {
    const fbclid = new URL(value).searchParams.get("fbclid");
    return fbclid && FBCLID_PATTERN.test(fbclid) ? fbclid : undefined;
  } catch {
    return undefined;
  }
}

/** Meta expects milliseconds; event_time is in seconds. */
function fbc_creation_time(event_time: number): number {
  return Number.isFinite(event_time) && event_time > 0
    ? Math.floor(event_time * 1000)
    : Date.now();
}

/**
 * Returns the caller's `fbc` when present. Otherwise rebuilds it from the
 * landing URL or referrer, which rescues events when the cookie was blocked or
 * JavaScript had not run yet. Never normalizes the click id itself.
 */
export function derive_fbc(
  payload: Pick<
    SignalPayload,
    "fbc" | "event_source_url" | "referrer" | "event_time"
  >,
): FbcDerivation {
  if (payload.fbc) return { fbc: payload.fbc, source: "payload" };

  const from_source = fbclid_from_url(payload.event_source_url);
  if (from_source) {
    return {
      fbc: `fb.1.${fbc_creation_time(payload.event_time)}.${from_source}`,
      source: "event_source_url",
    };
  }

  const from_referrer = fbclid_from_url(payload.referrer);
  if (from_referrer) {
    return {
      fbc: `fb.1.${fbc_creation_time(payload.event_time)}.${from_referrer}`,
      source: "referrer",
    };
  }

  return { source: "none" };
}

/**
 * Builds one Meta server event. PII is normalized and hashed here, at the
 * boundary to Meta; fbp/fbc/IP/UA, lead_id and external_id are deliberately
 * left raw as Meta accepts them that way. All hashes are computed in one
 * parallel batch.
 */
export async function build_capi_event(
  payload: SignalPayload,
  client_ip?: string | undefined,
): Promise<{ event: MetaCapiEvent; test_event_code?: string }> {
  const params = payload.params ?? {};
  const raw_user_data = payload.user_data ?? {};

  // Meta accepts external_id unhashed and hashes it itself. The client sends
  // the exact same raw value through Pixel Advanced Matching, so keep it raw.
  const external_id =
    (typeof raw_user_data.externalId === "string" &&
    raw_user_data.externalId.trim()) ||
    (typeof params.external_id === "string" && params.external_id.trim()) ||
    undefined;

  // `name` is a convenience field: split it only to fill gaps left by explicit
  // first/last names, mirroring `canonical_user_data()` on the client.
  const explicit_first =
    (typeof raw_user_data.fn === "string" && raw_user_data.fn.trim()) ||
    (typeof raw_user_data.firstName === "string" &&
      raw_user_data.firstName.trim()) ||
    undefined;
  const explicit_last =
    (typeof raw_user_data.ln === "string" && raw_user_data.ln.trim()) ||
    (typeof raw_user_data.lastName === "string" &&
      raw_user_data.lastName.trim()) ||
    undefined;
  const split =
    (!explicit_first || !explicit_last) &&
    typeof raw_user_data.name === "string" &&
    raw_user_data.name.trim()
      ? split_full_name(raw_user_data.name)
      : {};
  const first_name_source = explicit_first ?? split.first;
  const last_name_source = explicit_last ?? split.last;

  const [
    email,
    phone,
    first_name,
    last_name,
    gender,
    birthdate,
    city,
    state,
    zip,
    country_code,
  ] = await Promise.all([
    hash_field(raw_user_data.email, normalize_email),
    hash_field(raw_user_data.phone, normalize_phone),
    hash_field(first_name_source, normalize_name),
    hash_field(last_name_source, normalize_name),
    hash_field(raw_user_data.ge, normalize_gender),
    hash_field(raw_user_data.db, normalize_date_of_birth),
    hash_field(raw_user_data.ct, normalize_compact),
    hash_field(raw_user_data.st, normalize_compact),
    hash_field(raw_user_data.zp, normalize_compact),
    hash_field(raw_user_data.country, normalize_country),
  ]);

  const user_data: Record<string, unknown> = {
    ...(email ? { em: [email] } : {}),
    ...(phone ? { ph: [phone] } : {}),
    ...(external_id ? { external_id } : {}),
    ...(first_name ? { fn: [first_name] } : {}),
    ...(last_name ? { ln: [last_name] } : {}),
    ...(gender ? { ge: [gender] } : {}),
    ...(birthdate ? { db: [birthdate] } : {}),
    ...(city ? { ct: [city] } : {}),
    ...(state ? { st: [state] } : {}),
    ...(zip ? { zp: [zip] } : {}),
    ...(country_code ? { country: [country_code] } : {}),
    // Meta requires lead_id verbatim — never hashed.
    ...(raw_user_data.leadId ? { lead_id: raw_user_data.leadId } : {}),
  };
  if (payload.user_agent) user_data.client_user_agent = payload.user_agent;
  if (payload.fbp) user_data.fbp = payload.fbp;
  const fbc = derive_fbc(payload);
  if (fbc.fbc) user_data.fbc = fbc.fbc;
  if (client_ip) user_data.client_ip_address = client_ip;

  const custom_data: Record<string, unknown> = {};
  for (const key of CUSTOM_DATA_KEYS) {
    const value = params[key];
    if (value === undefined || value === null) continue;

    // Meta expects custom_properties as a JSON string, not a nested object.
    custom_data[key] =
      key === "custom_properties" && typeof value === "object"
        ? JSON.stringify(value)
        : value;
  }

  const event_source_url = payload.event_source_url || payload.referrer || "";
  const referrer_url = payload.referrer || "";
  const processing_options = Array.isArray(payload.data_processing_options)
    ? payload.data_processing_options.filter(
        (item): item is string => typeof item === "string",
      )
    : [];

  const event: MetaCapiEvent = {
    event_name: payload.event_name,
    event_time: payload.event_time,
    event_id: payload.event_id,
    action_source: "website",
    ...(event_source_url ? { event_source_url } : {}),
    ...(referrer_url ? { referrer_url } : {}),
    user_data,
    ...(Object.keys(custom_data).length > 0 ? { custom_data } : {}),
    ...(typeof params.order_id === "string" && params.order_id
      ? { order_id: params.order_id }
      : {}),
    ...(typeof payload.opt_out === "boolean" ? { opt_out: payload.opt_out } : {}),
    ...(processing_options.length > 0
      ? { data_processing_options: processing_options }
      : {}),
  };

  const test_event_code = payload.capi_test_event_code;
  const safe_test_code =
    typeof test_event_code === "string" &&
    TEST_CODE_PATTERN.test(test_event_code)
      ? test_event_code
      : undefined;

  return {
    event,
    ...(safe_test_code ? { test_event_code: safe_test_code } : {}),
  };
}

export interface CapiConfig {
  base_url?: string;
  version?: string;
}

/** Sends one event to `POST /{version}/{pixel_id}/events`. */
export async function send_to_meta(
  pixel_id: string,
  access_token: string,
  event: MetaCapiEvent,
  test_event_code?: string | undefined,
  config: CapiConfig = {},
): Promise<MetaCapiResult> {
  const base_url = config.base_url ?? "https://graph.facebook.com";
  const version = config.version ?? "v27.0";

  const url = new URL(`/${version}/${encodeURIComponent(pixel_id)}/events`, base_url);
  url.searchParams.set("access_token", access_token);

  const body = JSON.stringify({
    data: [event],
    ...(test_event_code ? { test_event_code } : {}),
  });

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5_000);

  let response: Response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body,
      signal: controller.signal,
    });
  } catch (error) {
    throw new CapiError("Meta CAPI request failed", error);
  } finally {
    clearTimeout(timer);
  }

  const raw: unknown = await response.json().catch(() => null);

  if (!response.ok) {
    const graph_error = (raw as { error?: { message?: unknown } } | null)?.error;
    const message =
      typeof graph_error?.message === "string" && graph_error.message
        ? graph_error.message
        : `Meta CAPI returned HTTP ${response.status}`;
    throw new CapiError(message, raw, response.status);
  }

  if (!raw || typeof raw !== "object") {
    throw new CapiError("Meta CAPI returned an invalid response", raw);
  }

  const result = raw as Record<string, unknown>;

  return {
    events_received:
      typeof result.events_received === "number" ? result.events_received : 0,
    messages: Array.isArray(result.messages)
      ? result.messages.filter((item): item is string => typeof item === "string")
      : [],
    ...(typeof result.fbtrace_id === "string"
      ? { fbtrace_id: result.fbtrace_id }
      : {}),
  };
}
