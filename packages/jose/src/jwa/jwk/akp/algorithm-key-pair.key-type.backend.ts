import { Buffer } from "node:buffer";
import { createPrivateKey, createPublicKey, generateKeyPair } from "node:crypto";
import type { JsonWebKeyInput, KeyObject } from "node:crypto";
import { promisify } from "node:util";

import { Objects } from "@avarin/primitives/objects";
import { Strings } from "@avarin/primitives/strings";

import { InvalidJsonWebKeyError } from "../../../errors/invalid-jsonwebkey.error.ts";
import type { JsonWebKeyParameters } from "../../../jwk/jsonwebkey.parameters.ts";
import type { JsonWebKey } from "../../../jwk/jsonwebkey.ts";
import type { DigitalSignatureAlgorithm } from "../../jws/digital-signature-algorithm.type.ts";
import { KeyTypeBackend } from "../key-type.backend.ts";
import type { AlgorithmKeyPairJsonWebKeyParameters } from "./algorithm-key-pair.jsonwebkey.parameters.ts";
import type { GenerateAlgorithmKeyPairJsonWebKeyOptions } from "./generate-algorithm-key-pair-jsonwebkey.options.ts";

const generateKeyPairAsync = promisify(generateKeyPair);

/**
 * Implementation of the Algorithm Key Pair Key Type Backend.
 *
 * @see {@link https://www.rfc-editor.org/rfc/rfc9964.html#section-3|RFC 9964 AKP Key Type}
 */
export class AlgorithmKeyPairKeyTypeBackend extends KeyTypeBackend<AlgorithmKeyPairJsonWebKeyParameters> {
  /**
   * JSON Web Key Key Type.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc7517.html#section-4.1|RFC 7517 "kty" (Key Type) Parameter}
   * @see {@link https://www.rfc-editor.org/rfc/rfc9964.html#section-3|RFC 9964 AKP Key Type}
   */
  public readonly name = "AKP" as const;

  /**
   * Supported JSON Web Key Algorithm Key Pair Algorithms.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc9964.html#section-5|RFC 9964 ML-DSA Algorithms}
   */
  readonly #algorithms: Record<Extract<DigitalSignatureAlgorithm, "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87">, string> = {
    "ML-DSA-44": "ml-dsa-44",
    "ML-DSA-65": "ml-dsa-65",
    "ML-DSA-87": "ml-dsa-87",
  };

  /**
   * Algorithm Key Pair Algorithms Private and Public Key Sizes in bytes.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc9964.html#section-5|RFC 9964 ML-DSA Algorithms}
   */
  readonly #publicKeySizes: Record<
    Extract<DigitalSignatureAlgorithm, "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87">,
    number
  > = {
    "ML-DSA-44": 1312,
    "ML-DSA-65": 1952,
    "ML-DSA-87": 2592,
  };

  /**
   * Generates a JSON Web Key based on the provided options.
   *
   * @param options JSON Web Key Generation Options.
   * @param parameters Optional additional JSON Web Key Parameters.
   * @returns Generated JSON Web Key.
   * @throws {InvalidJsonWebKeyError} The provided additional JSON Web Key Parameters is invalid.
   * @throws {TypeError} The provided Generation Options is invalid.
   */
  public async generate(
    options: GenerateAlgorithmKeyPairJsonWebKeyOptions,
    parameters: Partial<JsonWebKeyParameters> = {},
  ): Promise<JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>> {
    if (!Objects.isPlain(options)) {
      throw new TypeError("The provided Algorithm Key Pair JSON Web Key Generation Options is invalid.");
    }

    if (
      !("algorithm" in options) ||
      !Strings.isNonEmpty(options.algorithm) ||
      !(options.algorithm in this.#algorithms)
    ) {
      throw new TypeError('The provided Algorithm Key Pair JSON Web Key Generation Option "algorithm" is invalid.');
    }

    // oxlint-disable-next-line typescript/no-explicit-any typescript/no-unsafe-argument
    const { privateKey } = await generateKeyPairAsync(this.#algorithms[options.algorithm] as any);

    const jsonWebKeyParameters = {
      ...parameters,
      ...privateKey.export({ format: "jwk" }),
    } as AlgorithmKeyPairJsonWebKeyParameters;

    const { create } = await import("../../../jwk/create/create.ts");

    return await create(jsonWebKeyParameters);
  }

  /**
   * Creates a native Crypto Key.
   *
   * @param parameters JSON Web Key Parameters.
   * @returns Native Crypto Key.
   */
  public getCryptoKey(parameters: AlgorithmKeyPairJsonWebKeyParameters): KeyObject {
    const input: JsonWebKeyInput = { format: "jwk", key: parameters };
    return "priv" in parameters ? createPrivateKey(input) : createPublicKey(input);
  }

  /**
   * Returns the Private Parameters of the JSON Web Key.
   *
   * @returns JSON Web Key Private Parameters.
   */
  public getPrivateParameters(): string[] {
    return ["priv"];
  }

  /**
   * Returns the JSON Web Key Thumbprint Parameters in lexicographic order.
   *
   * @param parameters JSON Web Key Parameters.
   * @returns JSON Web Key Thumbprint Parameters.
   */
  protected getThumbprintParameters(
    parameters: AlgorithmKeyPairJsonWebKeyParameters,
  ): AlgorithmKeyPairJsonWebKeyParameters {
    return { alg: parameters.alg, kty: parameters.kty, pub: parameters.pub };
  }

  /**
   * Validates the provided JSON Web Key Parameters.
   *
   * @param parameters JSON Web Key Parameters.
   * @throws {InvalidJsonWebKeyError} The provided JSON Web Key Parameters is invalid.
   */
  public override validate(parameters: AlgorithmKeyPairJsonWebKeyParameters): void {
    if (!Strings.isNonEmpty(parameters.alg) || !(parameters.alg in this.#algorithms)) {
      throw new InvalidJsonWebKeyError('Invalid JSON Web Key Parameter "alg".');
    }

    if (
      !Strings.isNonEmpty(parameters.pub) ||
      Buffer.byteLength(parameters.pub, "base64url") !== this.#publicKeySizes[parameters.alg]
    ) {
      throw new InvalidJsonWebKeyError('Invalid JSON Web Key Parameter "pub".');
    }

    if (
      "priv" in parameters &&
      (!Strings.isNonEmpty(parameters.priv) || Buffer.byteLength(parameters.priv, "base64url") !== 32)
    ) {
      throw new InvalidJsonWebKeyError('Invalid JSON Web Key Parameter "priv".');
    }

    super.validate(parameters);
  }
}
