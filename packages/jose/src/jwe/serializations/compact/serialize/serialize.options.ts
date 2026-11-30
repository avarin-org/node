import type { Constructor } from "@avarin/primitives/types";

import type { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import type { JsonWebEncryptionHeader } from "../../../header/jsonwebencryption.header.ts";

/**
 * Compact JSON Web Encryption serialize options.
 */
export interface SerializeOptions<T extends JsonWebEncryptionHeader = JsonWebEncryptionHeader> {
  /**
   * JSON Web Key.
   */
  readonly jsonWebKey?: JsonWebKey;

  /**
   * Detached Ciphertext.
   *
   * @default false
   */
  readonly detached?: boolean;

  /**
   * Custom JSON Web Encryption Header Constructor.
   */
  readonly HeaderConstructor?: Constructor<T>;
}
