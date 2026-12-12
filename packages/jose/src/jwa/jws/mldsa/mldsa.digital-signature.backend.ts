import { sign, verify } from "node:crypto";
import { promisify } from "node:util";

import { InvalidJsonWebKeyError } from "../../../errors/invalid-jsonwebkey.error.ts";
import { InvalidJsonWebSignatureError } from "../../../errors/invalid-jsonwebsignature.error.ts";
import { JsonWebKey } from "../../../jwk/jsonwebkey.ts";
import type { AlgorithmKeyPairJsonWebKeyParameters } from "../../jwk/akp/algorithm-key-pair.jsonwebkey.parameters.ts";
import type { DigitalSignatureAlgorithm } from "../digital-signature-algorithm.type.ts";
import { DigitalSignatureBackend } from "../digital-signature.backend.ts";

const signAsync = promisify(sign);
const verifyAsync = promisify(verify);

/**
 * Implementation of the ML-DSA Digital Signature Backend.
 *
 * @see {@link https://www.rfc-editor.org/rfc/rfc9964.html#section-5|RFC 9964 ML-DSA Algorithms}
 */
export class MLDSADigitalSignatureBackend extends DigitalSignatureBackend {
  /**
   * Instantiates a new ML-DSA Digital Signature Backend.
   *
   * @param algorithm Digital Signature Algorithm.
   */
  public constructor(algorithm: Extract<DigitalSignatureAlgorithm, "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87">) {
    super(algorithm);
  }

  /**
   * Signs a Message using the provided JSON Web Key.
   *
   * @param message Message to be signed.
   * @param jsonWebKey JSON Web Key used to sign the Message.
   * @returns Signature of the Message.
   * @throws {InvalidJsonWebKeyError} The provided JSON Web Key cannot be used by the Digital Signature Algorithm.
   */
  public async sign(message: Buffer, jsonWebKey: JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>): Promise<Buffer> {
    this.validateJsonWebKey(jsonWebKey);

    if (jsonWebKey.cryptoKey.type !== "private") {
      throw new InvalidJsonWebKeyError("The provided JSON Web Key cannot be used to sign a Message.");
    }

    return await signAsync(null, message, jsonWebKey.cryptoKey);
  }

  /**
   * Checks if the provided Signature and Message match based on the provided JSON Web Key.
   *
   * @param signature Signature to be verified.
   * @param message Message to be matched against the Signature.
   * @param jsonWebKey JSON Web Key used to verify the Signature.
   * @throws {InvalidJsonWebKeyError} The provided JSON Web Key cannot be used by the Digital Signature Algorithm.
   * @throws {InvalidJsonWebSignatureError} Failed to verify the provided JSON Web Signature.
   */
  public async verify(
    signature: Buffer,
    message: Buffer,
    jsonWebKey: JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>,
  ): Promise<void> {
    this.validateJsonWebKey(jsonWebKey);

    const result = await verifyAsync(null, message, jsonWebKey.cryptoKey, signature);

    if (!result) {
      throw new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
    }
  }

  /**
   * Checks if the provided JSON Web Key can be used.
   *
   * @param jsonWebKey JSON Web Key to be checked.
   * @throws {InvalidJsonWebKeyError} The provided JSON Web Key cannot be used by the Digital Signature Algorithm.
   */
  private validateJsonWebKey(jsonWebKey: JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>): void {
    if (
      !(jsonWebKey instanceof JsonWebKey) ||
      ("alg" in jsonWebKey.parameters && jsonWebKey.parameters.alg !== this.name)
    ) {
      throw new InvalidJsonWebKeyError("The provided JSON Web Key cannot be used by the Digital Signature Algorithm.");
    }

    if (jsonWebKey.parameters.kty !== "AKP") {
      throw new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "AKP" JSON Web Keys.');
    }
  }
}
