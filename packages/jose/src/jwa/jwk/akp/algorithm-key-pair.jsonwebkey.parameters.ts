import type { JsonWebKeyParameters } from "../../../jwk/jsonwebkey.parameters.ts";
import type { DigitalSignatureAlgorithm } from "../../jws/digital-signature-algorithm.type.ts";

/**
 * Algorithm Key Pair JSON Web Key Parameters.
 *
 * @see {@link https://www.rfc-editor.org/rfc/rfc9964.html#section-3|RFC 9964 AKP Key Type}
 */
export interface AlgorithmKeyPairJsonWebKeyParameters extends JsonWebKeyParameters<"AKP"> {
  /**
   * Algorithm Key Pair Algorithm.
   *
   * Identifies the algorithm intended for use with the key.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc9964.html#section-5|RFC 9964 ML-DSA Algorithms}
   */
  readonly alg: Extract<DigitalSignatureAlgorithm, "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87">;

  /**
   * Public information of the key.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc9964.html#section-3|RFC 9964 AKP Key Type}
   */
  readonly pub: string;

  /**
   * Private information of the key.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc9964.html#section-3|RFC 9964 AKP Key Type}
   */
  readonly priv?: string;
}
