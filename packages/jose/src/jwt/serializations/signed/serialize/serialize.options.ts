import type { Constructor } from "@avarin/primitives/types";

import type { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import type { JsonWebSignatureHeader } from "../../../../jws/header/jsonwebsignature.header.ts";
import type { JsonWebTokenClaims } from "../../../claims/jsonwebtoken.claims.ts";

/**
 * Signed JSON Web Token serialize options.
 */
export interface SerializeOptions<
  T extends JsonWebTokenClaims = JsonWebTokenClaims,
  U extends JsonWebSignatureHeader = JsonWebSignatureHeader,
> {
  /**
   * JSON Web Key.
   */
  readonly jsonWebKey?: JsonWebKey | null;

  /**
   * Custom JSON Web Token Claims Constructor.
   */
  readonly ClaimsConstructor?: Constructor<T>;

  /**
   * Custom JSON Web Signature Header Constructor.
   */
  readonly HeaderConstructor?: Constructor<U>;
}
