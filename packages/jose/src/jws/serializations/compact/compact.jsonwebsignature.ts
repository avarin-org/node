import type { Buffer } from "node:buffer";

import type { JsonWebSignatureHeader } from "../../header/jsonwebsignature.header.ts";

/**
 * Compact JSON Web Signature.
 *
 * @see {@link https://www.rfc-editor.org/rfc/rfc7515.html#section-7.1|RFC 7515 JWS Compact Serialization}
 */
export interface CompactJsonWebSignature<T extends JsonWebSignatureHeader = JsonWebSignatureHeader> {
  /**
   * JSON Web Signature Payload.
   */
  readonly payload: Buffer;

  /**
   * JSON Web Signature Protected Header.
   */
  readonly header: T;
}
