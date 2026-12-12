import { createHmac } from "node:crypto";
import * as Crypto from "@distilled.cloud/core/crypto";
import * as Effect from "effect/Effect";
import * as Redacted from "effect/Redacted";
import { describe, expect, test } from "vitest";
import { verifySignature, type VerifySignatureOptions } from "../src/webhooks.ts";

const SECRET = "8f0c3d1b6a7e4f2c9d5b0a1e3c7f6d2a";
const PAYLOAD =
  '{"destination":"U0123456789abcdef0123456789abcdef","events":[{"type":"message","message":{"type":"text","text":"Hello"}}]}';

const sign = (payload: string | Uint8Array, secret = SECRET) =>
  createHmac("sha256", secret).update(payload).digest("base64");

const SIGNATURE = sign(PAYLOAD);

const verify = (options: VerifySignatureOptions) => Effect.runPromise(verifySignature(options));

const failure = (options: VerifySignatureOptions) =>
  Effect.runPromise(Effect.flip(verifySignature(options)));

describe("verifySignature", () => {
  test("accepts a string payload signed with the channel secret", async () => {
    await verify({ payload: PAYLOAD, signature: SIGNATURE, secret: SECRET });
  });

  test("accepts Uint8Array and ArrayBuffer payloads and a Redacted secret", async () => {
    const bytes = new TextEncoder().encode(PAYLOAD);
    await verify({ payload: bytes, signature: SIGNATURE, secret: Redacted.make(SECRET) });
    await verify({ payload: bytes.slice().buffer, signature: SIGNATURE, secret: SECRET });
  });

  test("signs the UTF-8 bytes of a multibyte payload", async () => {
    const payload = '{"events":[{"type":"message","message":{"text":"こんにちは 👋"}}]}';
    await verify({ payload, signature: sign(payload), secret: SECRET });
  });

  test("works under WebCrypto too", async () => {
    await Effect.runPromise(
      verifySignature({ payload: PAYLOAD, signature: SIGNATURE, secret: SECRET }).pipe(
        Effect.provide(Crypto.webCrypto),
      ),
    );
  });

  test("rejects a tampered payload", async () => {
    const error = await failure({
      payload: PAYLOAD.replace("Hello", "Hullo"),
      signature: SIGNATURE,
      secret: SECRET,
    });
    expect(error._tag).toBe("LineWebhookSignatureError");
    expect(error.message).toContain("doesn't match");
  });

  test("rejects another channel's secret", async () => {
    const error = await failure({ payload: PAYLOAD, signature: SIGNATURE, secret: "other-secret" });
    expect(error._tag).toBe("LineWebhookSignatureError");
    expect(error.message).toContain("doesn't match");
  });

  test("rejects an empty secret", async () => {
    const error = await failure({ payload: PAYLOAD, signature: SIGNATURE, secret: "" });
    expect(error.message).toContain("secret is empty");
    const redacted = await failure({
      payload: PAYLOAD,
      signature: SIGNATURE,
      secret: Redacted.make(""),
    });
    expect(redacted.message).toContain("secret is empty");
  });

  test("rejects a missing or empty signature", async () => {
    for (const signature of [undefined, null, ""]) {
      const error = await failure({ payload: PAYLOAD, signature, secret: SECRET });
      expect(error._tag).toBe("LineWebhookSignatureError");
      expect(error.message).toContain("x-line-signature header is missing");
    }
  });

  test("rejects a signature that is not base64 without throwing", async () => {
    const error = await failure({ payload: PAYLOAD, signature: "not base64!", secret: SECRET });
    expect(error.message).toContain("doesn't match");
  });
});
