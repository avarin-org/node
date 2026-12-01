import { createPrivateKey, createPublicKey, generateKeyPair } from "node:crypto";
import type { JsonWebKeyInput, KeyObject } from "node:crypto";
import { promisify } from "node:util";

import { Objects } from "@avarin/primitives/objects";
import { Strings } from "@avarin/primitives/strings";

import { InvalidJsonWebKeyError } from "../../../errors/invalid-jsonwebkey.error.ts";
import type { JsonWebKeyParameters } from "../../../jwk/jsonwebkey.parameters.ts";
import type { JsonWebKey } from "../../../jwk/jsonwebkey.ts";
import { KeyTypeBackend } from "../key-type.backend.ts";
import type { EdwardsMontgomeryCurve } from "./edwards-montgomery-curve.type.ts";
import type { GenerateOctetKeyPairJsonWebKeyOptions } from "./generate-octet-key-pair-jsonwebkey.options.ts";
import type { OctetKeyPairJsonWebKeyParameters } from "./octet-key-pair.jsonwebkey.parameters.ts";

const generateKeyPairAsync = promisify(generateKeyPair);

/**
 * Implementation of the Octet Key Pair Key Type Backend.
 *
 * @see {@link https://www.rfc-editor.org/rfc/rfc8037.html#section-2|RFC 8037 Key Type "OKP"}
 */
export class OctetKeyPairKeyTypeBackend extends KeyTypeBackend<OctetKeyPairJsonWebKeyParameters> {
  /**
   * JSON Web Key Key Type.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc7517.html#section-4.1|RFC 7517 "kty" (Key Type) Parameter}
   * @see {@link https://www.rfc-editor.org/rfc/rfc8037.html#section-2|RFC 8037 Key Type "OKP"}
   */
  public readonly name = "OKP" as const;

  /**
   * Supported JSON Web Key Octet Key Pair Curves.
   *
   * @see {@link https://www.rfc-editor.org/rfc/rfc8037.html#section-3.1|RFC 8037 Signature}
   * @see {@link https://www.rfc-editor.org/rfc/rfc8037.html#section-3.2|RFC 8037 ECDH-ES}
   */
  readonly #curves: Record<EdwardsMontgomeryCurve, string> = {
    Ed25519: "ed25519",
    Ed448: "ed448",
    X25519: "x25519",
    X448: "x448",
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
    options: GenerateOctetKeyPairJsonWebKeyOptions,
    parameters: Partial<JsonWebKeyParameters> = {},
  ): Promise<JsonWebKey<OctetKeyPairJsonWebKeyParameters>> {
    if (!Objects.isPlain(options)) {
      throw new TypeError("The provided Octet Key Pair JSON Web Key Generation Options is invalid.");
    }

    if (!("curve" in options) || !Strings.isNonEmpty(options.curve) || !(options.curve in this.#curves)) {
      throw new TypeError('The provided Octet Key Pair JSON Web Key Generation Option "curve" is invalid.');
    }

    // oxlint-disable-next-line typescript/no-explicit-any typescript/no-unsafe-argument
    const { privateKey } = await generateKeyPairAsync(this.#curves[options.curve] as any);

    const jsonWebKeyParameters = {
      ...parameters,
      ...privateKey.export({ format: "jwk" }),
    } as OctetKeyPairJsonWebKeyParameters;

    const { create } = await import("../../../jwk/create/create.ts");

    return await create(jsonWebKeyParameters);
  }

  /**
   * Creates a native Crypto Key.
   *
   * @param parameters JSON Web Key Parameters.
   * @returns Native Crypto Key.
   */
  public getCryptoKey(parameters: OctetKeyPairJsonWebKeyParameters): KeyObject {
    const input: JsonWebKeyInput = { format: "jwk", key: parameters };
    return "d" in parameters ? createPrivateKey(input) : createPublicKey(input);
  }

  /**
   * Returns the Private Parameters of the JSON Web Key.
   *
   * @returns JSON Web Key Private Parameters.
   */
  public getPrivateParameters(): string[] {
    return ["d"];
  }

  /**
   * Returns the JSON Web Key Thumbprint Parameters in lexicographic order.
   *
   * @param parameters JSON Web Key Parameters.
   * @returns JSON Web Key Thumbprint Parameters.
   */
  protected getThumbprintParameters(parameters: OctetKeyPairJsonWebKeyParameters): OctetKeyPairJsonWebKeyParameters {
    return { crv: parameters.crv, kty: parameters.kty, x: parameters.x };
  }

  /**
   * Validates the provided JSON Web Key Parameters.
   *
   * @param parameters JSON Web Key Parameters.
   * @throws {InvalidJsonWebKeyError} The provided JSON Web Key Parameters is invalid.
   */
  public override validate(parameters: OctetKeyPairJsonWebKeyParameters): void {
    if (!Strings.isNonEmpty(parameters.crv) || !(parameters.crv in this.#curves)) {
      throw new InvalidJsonWebKeyError('Invalid JSON Web Key Parameter "crv".');
    }

    if (!Strings.isNonEmpty(parameters.x)) {
      throw new InvalidJsonWebKeyError('Invalid JSON Web Key Parameter "x".');
    }

    if ("d" in parameters && !Strings.isNonEmpty(parameters.d)) {
      throw new InvalidJsonWebKeyError('Invalid JSON Web Key Parameter "d".');
    }

    super.validate(parameters);
  }
}
