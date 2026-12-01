import type { Constructor } from "@avarin/primitives/types";

import type { DigitalSignatureAlgorithm } from "../../../../jwa/jws/digital-signature-algorithm.type.ts";
import type { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import type { JsonWebSignatureHeader } from "../../../../jws/header/jsonwebsignature.header.ts";
import type { JsonWebTokenClaimsOptions } from "../../../claims/jsonwebtoken.claims.options.ts";
import type { JsonWebTokenClaims } from "../../../claims/jsonwebtoken.claims.ts";

/**
 * Signed JSON Web Token deserialize options.
 */
export interface DeserializeOptions<
  T extends JsonWebTokenClaims = JsonWebTokenClaims,
  U extends JsonWebSignatureHeader = JsonWebSignatureHeader,
> {
  /**
   * JSON Web Key.
   */
  readonly jsonWebKey?: JsonWebKey | null;

  /**
   * Expected JSON Web Signature Digital Signature Algorithms.
   */
  readonly expectedDigitalSignatureAlgorithms?: DigitalSignatureAlgorithm[];

  /**
   * JSON Web Token Claims Options.
   */
  readonly claimsOptions?: JsonWebTokenClaimsOptions;

  /**
   * Custom JSON Web Token Claims Constructor.
   */
  readonly ClaimsConstructor?: Constructor<T>;

  /**
   * Custom JSON Web Signature Header Constructor.
   */
  readonly HeaderConstructor?: Constructor<U>;
}
