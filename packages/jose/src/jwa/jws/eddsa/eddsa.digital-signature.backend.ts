import type { Buffer } from "node:buffer";
import { sign, verify } from "node:crypto";
import { promisify } from "node:util";

import { InvalidJsonWebKeyError } from "../../../errors/invalid-jsonwebkey.error.ts";
import { InvalidJsonWebSignatureError } from "../../../errors/invalid-jsonwebsignature.error.ts";
import { JsonWebKey } from "../../../jwk/jsonwebkey.js";
import type { EdwardsCurve } from "../../jwk/okp/edwards-curve.type.ts";
import type { OctetKeyPairJsonWebKeyParameters } from "../../jwk/okp/octet-key-pair.jsonwebkey.parameters.ts";
import type { DigitalSignatureAlgorithm } from "../digital-signature-algorithm.type.ts";
import { DigitalSignatureBackend } from "../digital-signature.backend.ts";

const signAsync = promisify(sign);
const verifyAsync = promisify(verify);

/**
 * Implementation of the EdDSA Digital Signature Backend.
 *
 * @see {@link https://www.rfc-editor.org/rfc/rfc8037.html#section-3.1|RFC 8037 Signatures}
 */
export class EdDSADigitalSignatureBackend extends DigitalSignatureBackend {
  /**
   * Elliptic Curve.
   */
  private readonly curve?: EdwardsCurve;

  /**
   * Supported Edwards Curves.
   */
  readonly #curves: EdwardsCurve[] = ["Ed25519", "Ed448"];

  /**
   * Instantiates a new EdDSA Digital Signature Backend.
   *
   * @param algorithm Digital Signature Algorithm.
   */
  public constructor(algorithm: Extract<DigitalSignatureAlgorithm, "Ed25519" | "Ed448" | "EdDSA">) {
    super(algorithm);

    if (algorithm !== "EdDSA") {
      this.curve = algorithm;
    }
  }

  /**
   * Signs a Message using the provided JSON Web Key.
   *
   * @param message Message to be signed.
   * @param jsonWebKey JSON Web Key used to sign the Message.
   * @returns Signature of the Message.
   * @throws {InvalidJsonWebKeyError} The provided JSON Web Key cannot be used by the Digital Signature Algorithm.
   */
  public async sign(message: Buffer, jsonWebKey: JsonWebKey<OctetKeyPairJsonWebKeyParameters>): Promise<Buffer> {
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
    jsonWebKey: JsonWebKey<OctetKeyPairJsonWebKeyParameters>,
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
  private validateJsonWebKey(jsonWebKey: JsonWebKey<OctetKeyPairJsonWebKeyParameters>): void {
    if (
      !(jsonWebKey instanceof JsonWebKey) ||
      ("alg" in jsonWebKey.parameters && jsonWebKey.parameters.alg !== this.name)
    ) {
      throw new InvalidJsonWebKeyError("The provided JSON Web Key cannot be used by the Digital Signature Algorithm.");
    }

    if (jsonWebKey.parameters.kty !== "OKP") {
      throw new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "OKP" JSON Web Keys.');
    }

    if (!this.#curves.includes(jsonWebKey.parameters.crv as EdwardsCurve)) {
      if (typeof this.curve !== "string") {
        throw new InvalidJsonWebKeyError(
          `The JSON Web Key Parameter "crv" must be one of ["${this.#curves.join('", "')}"].`,
        );
      }

      throw new InvalidJsonWebKeyError(`The JSON Web Key Parameter "crv" must be "${this.curve}".`);
    }
  }
}
