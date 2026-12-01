import type { DigitalSignatureAlgorithm } from "../../jws/digital-signature-algorithm.type.ts";

/**
 * Algorithm Key Pair JSON Web Key Generation Options.
 */
export interface GenerateAlgorithmKeyPairJsonWebKeyOptions extends NodeJS.Dict<unknown> {
  /**
   * Name of the Algorithm Key Pair Algorithm.
   */
  readonly algorithm: Extract<DigitalSignatureAlgorithm, "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87">;
}
