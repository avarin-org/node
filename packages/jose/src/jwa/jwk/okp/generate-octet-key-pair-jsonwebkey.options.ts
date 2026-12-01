import type { EdwardsMontgomeryCurve } from "./edwards-montgomery-curve.type.ts";

/**
 * Octet Key Pair JSON Web Key Generation Options.
 */
export interface GenerateOctetKeyPairJsonWebKeyOptions extends NodeJS.Dict<unknown> {
  /**
   * Name of the Curve.
   */
  readonly curve: EdwardsMontgomeryCurve;
}
