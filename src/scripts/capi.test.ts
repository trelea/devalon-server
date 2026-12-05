import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";

import {
  build_capi_event,
  derive_fbc,
  type SignalPayload,
} from "../capi.js";

const sha = (value: string): string =>
  createHash("sha256").update(value).digest("hex");

function payload(
  user_data: Record<string, string>,
  extra: Partial<SignalPayload> = {},
): SignalPayload {
  return {
    event_name: "Lead",
    event_id: "id-1",
    params: {},
    event_time: 1795538469,
    user_data,
    ...extra,
  };
}

describe("build_capi_event user_data", () => {
  it("normalizes and hashes names and phone, but sends lead_id verbatim", async () => {
    const { event } = await build_capi_event(
      payload({
        email: " User@Example.COM ",
        phone: "+373 69 123-456",
        firstName: "Mary",
        lastName: "Valéry",
        leadId: "lead-9",
      }),
    );

    assert.deepEqual(event.user_data.em, [sha("user@example.com")]);
    assert.deepEqual(event.user_data.ph, [sha("37369123456")]);
    assert.deepEqual(event.user_data.fn, [sha("mary")]);
    assert.deepEqual(event.user_data.ln, [sha("valéry")]);
    assert.equal(event.user_data.lead_id, "lead-9");
  });

  it("normalizes ge/db/ct/st/zp/country and skips invalid values", async () => {
    const { event } = await build_capi_event(
      payload({
        ge: "F",
        db: "2/16/1997",
        ct: "New York",
        st: "CA",
        zp: "94025-1234",
        country: "US",
      }),
    );

    assert.deepEqual(event.user_data.ge, [sha("f")]);
    assert.equal(event.user_data.db, undefined);
    assert.deepEqual(event.user_data.ct, [sha("newyork")]);
    assert.deepEqual(event.user_data.st, [sha("ca")]);
    assert.deepEqual(event.user_data.zp, [sha("940251234")]);
    assert.deepEqual(event.user_data.country, [sha("us")]);

    const valid = await build_capi_event(payload({ db: "19970216" }));
    assert.deepEqual(valid.event.user_data.db, [sha("19970216")]);
  });

  it("passes pre-hashed values through without hashing twice", async () => {
    const hash = sha("mary");
    const { event } = await build_capi_event(
      payload({ firstName: `${hash}\n` }),
    );
    assert.deepEqual(event.user_data.fn, [hash]);
  });

  it("keeps fbp, fbc, user agent and IP raw", async () => {
    const { event } = await build_capi_event(
      payload(
        {},
        {
          fbp: "fb.1.abc",
          fbc: "fb.1.xyz",
          user_agent: "test-ua",
        },
      ),
      "1.2.3.4",
    );

    assert.equal(event.user_data.fbp, "fb.1.abc");
    assert.equal(event.user_data.fbc, "fb.1.xyz");
    assert.equal(event.user_data.client_user_agent, "test-ua");
    assert.equal(event.user_data.client_ip_address, "1.2.3.4");
  });

  it("accepts uppercase pre-hashed values and canonicalizes to lowercase", async () => {
    const hash = sha("mary").toUpperCase();
    const { event } = await build_capi_event(payload({ firstName: hash }));
    assert.deepEqual(event.user_data.fn, [sha("mary")]);
  });

  it("passes externalId through verbatim, case-sensitive", async () => {
    const { event } = await build_capi_event(payload({ externalId: "ABC123" }));
    assert.equal(event.user_data.external_id, "ABC123");
    assert.notEqual(event.user_data.external_id, sha("ABC123"));
  });

  it("accepts a single name field as firstName", async () => {
    const { event } = await build_capi_event(payload({ name: "Marius" }));
    assert.deepEqual(event.user_data.fn, [sha("marius")]);
    assert.equal(event.user_data.ln, undefined);
  });

  it("splits a multi-word name into fn and ln", async () => {
    const { event } = await build_capi_event(payload({ name: "Marius Trelea" }));
    assert.deepEqual(event.user_data.fn, [sha("marius")]);
    assert.deepEqual(event.user_data.ln, [sha("trelea")]);
  });

  it("lets explicit fn/ln win over a full name", async () => {
    const { event } = await build_capi_event(
      payload({ name: "Generic Name", firstName: "Specific", lastName: "Person" }),
    );
    assert.deepEqual(event.user_data.fn, [sha("specific")]);
    assert.deepEqual(event.user_data.ln, [sha("person")]);
  });
});

describe("build_capi_event fbc fallback", () => {
  it("derives fbc from event_source_url when the payload has none", async () => {
    const { event } = await build_capi_event(
      payload(
        {},
        {
          event_time: 1795538469,
          event_source_url: "https://example.com/landing?fbclid=AbC_123",
        },
      ),
    );

    assert.equal(event.user_data.fbc, "fb.1.1795538469000.AbC_123");
  });

  it("falls back to referrer when event_source_url has no fbclid", async () => {
    const { event } = await build_capi_event(
      payload(
        {},
        {
          event_time: 1795538469,
          event_source_url: "https://example.com/cart",
          referrer: "https://example.com/landing?fbclid=Ref_456",
        },
      ),
    );

    assert.equal(event.user_data.fbc, "fb.1.1795538469000.Ref_456");
  });

  it("keeps the caller's fbc verbatim and prefers it over URLs", async () => {
    const { event } = await build_capi_event(
      payload(
        {},
        {
          fbc: "fb.1.111.Builder_Click.ABCDEFGH",
          event_source_url: "https://example.com/?fbclid=FromUrl",
        },
      ),
    );

    assert.equal(event.user_data.fbc, "fb.1.111.Builder_Click.ABCDEFGH");
  });

  it("ignores an invalid fbclid and reports the source", async () => {
    const derivation = derive_fbc({
      event_time: 1795538469,
      event_source_url: "https://example.com/?fbclid=bad%20value",
      referrer: "",
    });
    assert.deepEqual(derivation, { source: "none" });

    const { event } = await build_capi_event(
      payload({}, { event_source_url: "https://example.com/?fbclid=bad%20value" }),
    );
    assert.equal(event.user_data.fbc, undefined);
  });

  it("forwards referrer_url without changing case", async () => {
    const { event } = await build_capi_event(
      payload({}, { referrer: "https://facebook.com/Ad?fbclid=AbC" }),
    );

    assert.equal(event.referrer_url, "https://facebook.com/Ad?fbclid=AbC");
  });
});
