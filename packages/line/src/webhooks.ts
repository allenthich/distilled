import { toBase64 } from "@distilled.cloud/core/base64";
import { Crypto, timingSafeEqual } from "@distilled.cloud/core/crypto";
import { reveal } from "@distilled.cloud/core/redacted";
/**
 * LINE webhook verification -- hand-written.
 *
 * LINE signs each delivery with an HMAC-SHA256 of the raw body, keyed by the
 * channel secret, and sends the digest base64-encoded in `x-line-signature`.
 *
 * @see https://developers.line.biz/en/docs/messaging-api/verify-webhook-signature/
 *
 * @example
 * ```ts
 * import * as Line from "@distilled.cloud/line";
 *
 * yield* Line.Webhooks.verifySignature({
 *   payload: yield* request.text,
 *   signature: request.headers.get("x-line-signature"),
 *   secret: channelSecret,
 * });
 * ```
 */
import {
  payloadBytes,
  type WebhookPayload,
  type WebhookSecret,
} from "@distilled.cloud/core/webhooks";
import * as Effect from "effect/Effect";
import { LineWebhookSignatureError } from "./errors.ts";

export type { WebhookPayload, WebhookSecret } from "@distilled.cloud/core/webhooks";

export interface VerifySignatureOptions {
  /** The raw request body, exactly as LINE sent it. Do not pass parsed or reserialized JSON. */
  readonly payload: WebhookPayload;
  /** The `x-line-signature` header. */
  readonly signature: string | null | undefined;
  /** The channel secret. */
  readonly secret: WebhookSecret;
}

const encoder = /*@__PURE__*/ new TextEncoder();

const fail = (message: string, cause?: unknown) =>
  Effect.fail(new LineWebhookSignatureError({ message, cause }));

/**
 * Fails with `LineWebhookSignatureError` unless `signature` is the base64
 * HMAC-SHA256 of `payload` under the channel `secret`.
 */
export const verifySignature = /*@__PURE__*/ Effect.fn("Line.Webhooks.verifySignature")(function* (
  options: VerifySignatureOptions,
) {
  const secret = reveal(options.secret);
  if (secret === "") return yield* fail("The channel secret is empty");
  const signature = options.signature;
  if (!signature) return yield* fail("The x-line-signature header is missing");
  const crypto = yield* Crypto;
  const digest = yield* crypto.importHmacKey(secret).pipe(
    Effect.flatMap((key) => crypto.hmacSha256(key, payloadBytes(options.payload))),
    Effect.mapError(
      (cause) =>
        new LineWebhookSignatureError({ message: "Unable to compute the signature", cause }),
    ),
  );
  if (!timingSafeEqual(encoder.encode(toBase64(digest)), encoder.encode(signature))) {
    return yield* fail("The signature doesn't match the channel secret");
  }
});
