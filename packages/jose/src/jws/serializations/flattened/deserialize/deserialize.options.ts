import type { Buffer } from "node:buffer";

import type { Constructor } from "@avarin/primitives/types";

import type { DigitalSignatureAlgorithm } from "../../../../jwa/jws/digital-signature-algorithm.type.ts";
import type { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import type { JsonWebSignatureHeader } from "../../../header/jsonwebsignature.header.ts";

/**
 * Flattened JSON Web Signature deserialize options.
 */
export interface DeserializeOptions<T extends JsonWebSignatureHeader = JsonWebSignatureHeader> {
  /**
   * JSON Web Key.
   */
  readonly jsonWebKey?: JsonWebKey | null;

  /**
   * Expected JSON Web Signature Digital Signature Algorithms.
   */
  readonly expectedDigitalSignatureAlgorithms?: DigitalSignatureAlgorithm[];

  /**
   * Detached Payload.
   */
  readonly detachedPayload?: Buffer;

  /**
   * Custom JSON Web Signature Header Constructor.
   */
  readonly HeaderConstructor?: Constructor<T>;
}
