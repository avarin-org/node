import type { Constructor } from "@avarin/primitives/types";

import type { JsonWebEncryptionHeader } from "../../../../jwe/header/jsonwebencryption.header.ts";
import type { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import type { JsonWebTokenClaims } from "../../../claims/jsonwebtoken.claims.ts";

/**
 * Encrypted JSON Web Token serialize options.
 */
export interface SerializeOptions<
  T extends JsonWebTokenClaims = JsonWebTokenClaims,
  U extends JsonWebEncryptionHeader = JsonWebEncryptionHeader,
> {
  /**
   * JSON Web Key.
   */
  readonly jsonWebKey?: JsonWebKey;

  /**
   * Custom JSON Web Token Claims Constructor.
   */
  readonly ClaimsConstructor?: Constructor<T>;

  /**
   * Custom JSON Web Encryption Header Constructor.
   */
  readonly HeaderConstructor?: Constructor<U>;
}
