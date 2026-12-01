import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { afterEach, describe, it } from "node:test";

import { build_capi_event } from "../capi.js";
import {
  has_sufficient_geo,
  merge_geo_user_data,
  read_geo,
  resolve_external_geo,
  type EdgeCache,
} from "../geo.js";

const sha = (value: string): string =>
  createHash("sha256").update(value).digest("hex");

class EdgeCacheMock implements EdgeCache {
  readonly entries = new Map<string, Response>();
  readonly puts: Array<{ key: string; response: Response }> = [];

  async match(key: string): Promise<Response | undefined> {
    // The real Cache API hands out a fresh body on every match.
    return this.entries.get(key)?.clone();
  }

  async put(key: string, value: Response): Promise<void> {
    this.entries.set(key, value.clone());
    this.puts.push({ key, response: value.clone() });
  }
}

function fake_request(cf: unknown): Request {
  return { cf } as unknown as Request;
}

const FULL_PROVIDER_GEO = {
  success: true,
  city: "Austin",
  region_code: "TX",
  postal: "78701",
  country_code: "US",
};

const FULL_GEO = {
  city: "Austin",
  regionCode: "TX",
  postalCode: "78701",
  country: "US",
};

describe("read_geo", () => {
  it("reads the four geo fields from request.cf", () => {
    assert.deepEqual(
      read_geo(
        fake_request({
          colo: "DFW",
          city: "Austin",
          regionCode: "TX",
          postalCode: "78701",
          country: "US",
        }),
      ),
      FULL_GEO,
    );
  });

  it("skips null, empty and missing cf data", () => {
    assert.deepEqual(
      read_geo(fake_request({ city: null, country: "", regionCode: "  " })),
      {},
    );
    assert.deepEqual(read_geo(fake_request(null)), {});
    assert.deepEqual(read_geo(fake_request(undefined)), {});
  });
});

describe("merge_geo_user_data", () => {
  it("fills only missing fields and keeps caller values", () => {
    const merged = merge_geo_user_data(
      { email: "user@example.com", country: "MD" },
      FULL_GEO,
    );

    assert.deepEqual(merged, {
      email: "user@example.com",
      country: "MD",
      ct: "Austin",
      st: "TX",
      zp: "78701",
    });
  });

  it("never overwrites an already-hashed caller value", () => {
    const hash = "a".repeat(64);
    const merged = merge_geo_user_data({ ct: hash }, { city: "Austin" });
    assert.equal(merged?.ct, hash);
  });

  it("returns undefined when there is nothing to add", () => {
    assert.equal(merge_geo_user_data(undefined, {}), undefined);
  });

  it("feeds inferred geo through the standard CAPI normalization and hashing", async () => {
    const merged = merge_geo_user_data(undefined, {
      city: "New York",
      regionCode: "NY",
      postalCode: "10001-1234",
      country: "US",
    });

    const { event } = await build_capi_event({
      event_name: "Lead",
      event_id: "geo-1",
      params: {},
      event_time: 1795538469,
      user_data: merged,
    });

    assert.deepEqual(event.user_data.ct, [sha("newyork")]);
    assert.deepEqual(event.user_data.st, [sha("ny")]);
    assert.deepEqual(event.user_data.zp, [sha("100011234")]);
    assert.deepEqual(event.user_data.country, [sha("us")]);
  });
});

describe("has_sufficient_geo", () => {
  it("is true with city and country, even without postal or region", () => {
    assert.equal(has_sufficient_geo({ city: "Austin", country: "US" }), true);
  });

  it("is false when either city or country is missing", () => {
    assert.equal(has_sufficient_geo({ city: "Austin" }), false);
    assert.equal(has_sufficient_geo({ country: "US" }), false);
    assert.equal(has_sufficient_geo({}), false);
  });
});

describe("resolve_external_geo", () => {
  const original_fetch = globalThis.fetch;
  const original_info = console.info;

  afterEach(() => {
    globalThis.fetch = original_fetch;
    console.info = original_info;
  });

  function install_fetch(results: unknown[]): {
    calls: string[];
    cache: EdgeCacheMock;
  } {
    const calls: string[] = [];
    let index = 0;
    globalThis.fetch = (async (input: unknown) => {
      calls.push(String(input));
      const result = results[Math.min(index++, results.length - 1)];
      if (result instanceof Error) throw result;
      return new Response(JSON.stringify(result), { status: 200 });
    }) as typeof fetch;
    // Keep the test output clean; the logging test installs its own sink.
    console.info = (() => {}) as typeof console.info;
    return { calls, cache: new EdgeCacheMock() };
  }

  it("uses the primary provider and stops when city and country are present", async () => {
    const { calls, cache } = install_fetch([FULL_PROVIDER_GEO]);

    const geo = await resolve_external_geo("11.1.1.1", {}, cache);

    assert.deepEqual(geo, FULL_GEO);
    assert.equal(calls.length, 1);
    assert.match(calls[0], /^https:\/\/ipwho\.is\/11\.1\.1\.1/);
  });

  it("falls back to the secondary provider for missing fields", async () => {
    const { calls, cache } = install_fetch([
      { success: true, city: "Austin" },
      {
        city: "ShouldNotWin",
        region_code: "TX",
        postal: "78701",
        country_code: "US",
      },
    ]);

    const geo = await resolve_external_geo("12.1.1.1", {}, cache);

    assert.equal(geo.city, "Austin");
    assert.equal(geo.regionCode, "TX");
    assert.equal(geo.postalCode, "78701");
    assert.equal(geo.country, "US");
    assert.equal(calls.length, 2);
    assert.match(calls[1], /ipapi\.co\/12\.1\.1\.1/);
  });

  it("does not call the second provider just for postal or region", async () => {
    const { calls, cache } = install_fetch([
      { success: true, city: "Austin", country_code: "US" },
      { region_code: "TX", postal: "78701" },
    ]);

    const geo = await resolve_external_geo("13.1.1.1", {}, cache);

    assert.deepEqual(geo, { city: "Austin", country: "US" });
    assert.equal(calls.length, 1);
  });

  it("stores populated geo under a hashed key with a 24h TTL", async () => {
    const ip = "14.1.1.1";
    const { calls, cache } = install_fetch([FULL_PROVIDER_GEO]);

    await resolve_external_geo(ip, {}, cache);

    assert.equal(calls.length, 1);
    assert.equal(cache.puts.length, 1);
    const { key, response } = cache.puts[0];
    assert.equal(key, `https://geo-cache.internal/geo/${sha(ip)}`);
    assert.equal(key.includes(ip), false);
    assert.match(
      response.headers.get("Cache-Control") ?? "",
      /s-maxage=86400/,
    );
  });

  it("does not cache empty results, so the next event retries", async () => {
    const { calls, cache } = install_fetch([new Error("timeout")]);

    const first = await resolve_external_geo("15.1.1.1", {}, cache);
    const after_first = calls.length;
    const second = await resolve_external_geo("15.1.1.1", {}, cache);

    assert.deepEqual(first, {});
    assert.deepEqual(second, {});
    assert.equal(cache.puts.length, 0);
    assert.ok(calls.length > after_first);
  });

  it("does not cache a successful but empty provider response", async () => {
    const { cache } = install_fetch([{ success: true }]);

    const geo = await resolve_external_geo("16.1.1.1", {}, cache);

    assert.deepEqual(geo, {});
    assert.equal(cache.puts.length, 0);
  });

  it("serves repeated cache hits with a fresh body each time", async () => {
    const ip = "17.1.1.1";
    const { calls, cache } = install_fetch([new Error("unexpected fetch")]);
    cache.entries.set(
      `https://geo-cache.internal/geo/${sha(ip)}`,
      new Response(JSON.stringify(FULL_GEO), {
        headers: { "Cache-Control": "public, max-age=86400, s-maxage=86400" },
      }),
    );

    const first = await resolve_external_geo(ip, {}, cache);
    const second = await resolve_external_geo(ip, {}, cache);

    assert.deepEqual(first, FULL_GEO);
    assert.deepEqual(second, FULL_GEO);
    assert.equal(calls.length, 0);
  });

  it("works without an edge cache and leaves it unused", async () => {
    const { calls, cache } = install_fetch([FULL_PROVIDER_GEO]);

    await resolve_external_geo("18.1.1.1", {});
    await resolve_external_geo("18.1.1.1", {});

    assert.equal(calls.length, 2);
    assert.equal(cache.puts.length, 0);
  });

  it("skips providers disabled with an empty URL", async () => {
    const { calls, cache } = install_fetch([FULL_PROVIDER_GEO]);

    const geo = await resolve_external_geo(
      "19.1.1.1",
      {
        GEO_LOOKUP_URL_PRIMARY: "",
        GEO_LOOKUP_URL_SECONDARY: "",
      },
      cache,
    );

    assert.deepEqual(geo, {});
    assert.equal(calls.length, 0);
    assert.equal(cache.puts.length, 0);
  });

  it("appends the optional provider key", async () => {
    const { calls, cache } = install_fetch([FULL_PROVIDER_GEO]);

    await resolve_external_geo("20.1.1.1", { GEO_LOOKUP_KEY: "secret" }, cache);

    assert.match(calls[0], /key=secret/);
  });

  it("logs the raw IP, source and all resolved geo fields", async () => {
    const ip = "2a03:2880:31ff:25::";
    const { cache } = install_fetch([FULL_PROVIDER_GEO]);
    const lines: string[] = [];
    console.info = ((line: string) => {
      lines.push(line);
    }) as typeof console.info;

    await resolve_external_geo(ip, {}, cache);

    assert.equal(lines.length, 1);
    const fetched = JSON.parse(lines[0]);
    assert.equal(fetched.event, "geo.resolved");
    assert.equal(fetched.ip, ip);
    assert.equal(fetched.source, "providers");
    assert.deepEqual(fetched.providers, ["ipwho.is"]);
    assert.deepEqual(fetched.geo, FULL_GEO);

    lines.length = 0;
    await resolve_external_geo(ip, {}, cache);
    const cached = JSON.parse(lines[0]);
    assert.equal(cached.source, "cache");
    assert.deepEqual(cached.geo, FULL_GEO);
  });
});
