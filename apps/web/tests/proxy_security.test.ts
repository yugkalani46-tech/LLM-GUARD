import assert from "node:assert/strict";
import test from "node:test";
import {
  buildForwardedHeaders,
  readBoundedBody,
  sanitizeForwardedFor,
} from "../src/lib/proxySecurity.ts";

test("sanitizeForwardedFor drops spoofed headers when TRUSTED_PROXY_HOPS is 0", () => {
  assert.equal(sanitizeForwardedFor("1.2.3.4, 203.0.113.10", 0), null);
});

test("sanitizeForwardedFor keeps only rightmost valid trusted proxy hops", () => {
  assert.equal(sanitizeForwardedFor("1.1.1.1, 203.0.113.10", 1), "203.0.113.10");
  assert.equal(sanitizeForwardedFor("1.1.1.1, 198.51.100.4, 203.0.113.10", 2), "198.51.100.4, 203.0.113.10");
  assert.equal(sanitizeForwardedFor("not-an-ip, 203.0.113.10, garbage", 1), "203.0.113.10");
});

test("buildForwardedHeaders strips spoofing and hop-by-hop headers", () => {
  const incoming = new Headers({
    "content-type": "application/json",
    "x-api-key": "lg_live_test",
    "x-forwarded-for": "9.9.9.9",
    "x-real-ip": "9.9.9.9",
    "cf-connecting-ip": "9.9.9.9",
    "true-client-ip": "9.9.9.9",
    "x-forwarded-host": "evil.example",
    forwarded: "for=9.9.9.9",
  });
  const direct = buildForwardedHeaders(incoming, 0);
  assert.equal(direct.get("x-forwarded-for"), null);
  assert.equal(direct.get("x-real-ip"), null);
  assert.equal(direct.get("cf-connecting-ip"), null);
  assert.equal(direct.get("true-client-ip"), null);
  assert.equal(direct.get("x-forwarded-host"), null);
  assert.equal(direct.get("forwarded"), null);
  assert.equal(direct.get("x-api-key"), "lg_live_test");

  const proxied = buildForwardedHeaders(
    new Headers({ "x-forwarded-for": "1.1.1.1, 203.0.113.55" }),
    1
  );
  assert.equal(proxied.get("x-forwarded-for"), "203.0.113.55");
});

test("readBoundedBody rejects oversized Content-Length without reading stream", async () => {
  let getReaderCalled = false;
  const fakeStream = {
    getReader() {
      getReaderCalled = true;
      throw new Error("Should not call getReader when Content-Length exceeds limit");
    },
  } as unknown as ReadableStream<Uint8Array>;
  const res = await readBoundedBody("POST", new Headers({ "content-length": "2048" }), fakeStream, 1024);
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.status, 413);
    assert.equal(res.code, "payload_too_large");
  }
  assert.equal(getReaderCalled, false);
});

test("readBoundedBody streams chunked request and cancels immediately past limit", async () => {
  let chunksPulled = 0;
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      chunksPulled++;
      if (chunksPulled > 10) {
        controller.close();
        return;
      }
      controller.enqueue(new Uint8Array(600)); // 600 bytes/chunk; limit = 1000
    },
    cancel() {
      cancelled = true;
    },
  });
  const res = await readBoundedBody("POST", new Headers(), stream, 1000);
  assert.equal(res.ok, false);
  if (!res.ok) {
    assert.equal(res.status, 413);
  }
  assert.equal(cancelled, true);
  assert.ok(chunksPulled <= 3, `Expected stream to cancel early, pulled ${chunksPulled} chunks`);
});

test("readBoundedBody forwards valid payloads within limit and ignores GET", async () => {
  const payload = new TextEncoder().encode('{"prompt":"hello"}');
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(payload);
      controller.close();
    },
  });
  const ok = await readBoundedBody("POST", new Headers(), stream, 1024);
  assert.equal(ok.ok, true);
  if (ok.ok) {
    assert.equal(new TextDecoder().decode(ok.body), '{"prompt":"hello"}');
  }
  const getRes = await readBoundedBody("GET", new Headers(), null, 1024);
  assert.equal(getRes.ok, true);
});
