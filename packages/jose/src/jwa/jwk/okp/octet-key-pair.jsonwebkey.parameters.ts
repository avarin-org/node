import type { JsonWebKeyParameters } from "../../../jwk/jsonwebkey.parameters.ts";
import type { EdwardsMontgomeryCurve } from "./edwards-montgomery-curve.type.ts";

/**
 * Octet Key Pair JSON Web Key Parameters.
 *
 * @see {@link https://www.rfc-editor.org/rfc/rfc8037.html#section-2|RFC 8037 Key Type "OKP"}
 */
export interface OctetKeyPairJsonWebKeyParameters extends JsonWebKeyParameters<"OKP"> {
  /**
   * Curve.
   *
   * Contains the subtype of the key.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc8037.html#section-3.1|RFC 8037 Signatures}
   * @see {@link https://www.rfc-editor.org/rfc/rfc8037.html#section-3.2|RFC 8037 ECDH-ES}
   */
  readonly crv: EdwardsMontgomeryCurve;

  /**
   * Public Key.
   *
   * Contains the public key.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc8037.html#section-2|RFC 8037 Key Type "OKP"}
   */
  readonly x: string;

  /**
   * Private Key.
   *
   * Contains the private key.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc8037.html#section-2|RFC 8037 Key Type "OKP"}
   */
  readonly d?: string;
}
