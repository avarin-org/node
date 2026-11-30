import type { Constructor } from "@avarin/primitives/types";

import type { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import type { JsonWebSignatureHeader } from "../../../header/jsonwebsignature.header.ts";

/**
 * Flattened JSON Web Signature serialize options.
 */
export interface SerializeOptions<T extends JsonWebSignatureHeader = JsonWebSignatureHeader> {
  /**
   * JSON Web Key.
   */
  readonly jsonWebKey?: JsonWebKey | null;

  /**
   * Detached Payload.
   *
   * @default false
   */
  readonly detached?: boolean;

  /**
   * Custom JSON Web Signature Header Constructor.
   */
  readonly HeaderConstructor?: Constructor<T>;
}
