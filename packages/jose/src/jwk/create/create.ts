import { Objects } from "@avarin/primitives/objects";

import { InvalidJsonWebKeyError } from "../../errors/invalid-jsonwebkey.error.ts";
import type { AlgorithmKeyPairJsonWebKeyParameters } from "../../jwa/jwk/akp/algorithm-key-pair.jsonwebkey.parameters.ts";
import type { EllipticCurveJsonWebKeyParameters } from "../../jwa/jwk/ec/elliptic-curve.jsonwebkey.parameters.ts";
import type { OctetSequenceJsonWebKeyParameters } from "../../jwa/jwk/oct/octet-sequence.jsonwebkey.parameters.ts";
import type { OctetKeyPairJsonWebKeyParameters } from "../../jwa/jwk/okp/octet-key-pair.jsonwebkey.parameters.ts";
import type { RsaJsonWebKeyParameters } from "../../jwa/jwk/rsa/rsa.jsonwebkey.parameters.ts";
import { getX509CertificateChain } from "../../utils/get-x509-certificate-chain/get-x509-certificate-chain.ts";
import { validateJsonWebKeyAndX509CertificateChain } from "../../utils/validate-jsonwebkey-and-x509-certificate-chain/validate-jsonwebkey-and-x509-certificate-chain.ts";
import type { JsonWebKeyParameters } from "../jsonwebkey.parameters.ts";
import { JsonWebKey } from "../jsonwebkey.ts";

/**
 * Creates an Algorithm Key Pair JSON Web Key based on the provided Parameters.
 *
 * @param parameters Algorithm Key Pair JSON Web Key Parameters.
 * @param additionalParameters Optional additional JSON Web Key Parameters.
 * @returns Algorithm Key Pair JSON Web Key.
 * @throws {InvalidJsonWebKeyError} The provided JSON Web Key Parameters is invalid.
 */
export async function create(
  parameters: AlgorithmKeyPairJsonWebKeyParameters,
  additionalParameters?: Partial<JsonWebKeyParameters>,
): Promise<JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>>;

/**
 * Creates an Elliptic Curve JSON Web Key based on the provided Parameters.
 *
 * @param parameters Elliptic Curve JSON Web Key Parameters.
 * @param additionalParameters Optional additional JSON Web Key Parameters.
 * @returns Elliptic Curve JSON Web Key.
 * @throws {InvalidJsonWebKeyError} The provided JSON Web Key Parameters is invalid.
 */
export async function create(
  parameters: EllipticCurveJsonWebKeyParameters,
  additionalParameters?: Partial<JsonWebKeyParameters>,
): Promise<JsonWebKey<EllipticCurveJsonWebKeyParameters>>;

/**
 * Creates an Octet Key Pair JSON Web Key based on the provided Parameters.
 *
 * @param parameters Octet Key Pair JSON Web Key Parameters.
 * @param additionalParameters Optional additional JSON Web Key Parameters.
 * @returns Octet Key Pair JSON Web Key.
 * @throws {InvalidJsonWebKeyError} The provided JSON Web Key Parameters is invalid.
 */
export async function create(
  parameters: OctetKeyPairJsonWebKeyParameters,
  additionalParameters?: Partial<JsonWebKeyParameters>,
): Promise<JsonWebKey<OctetKeyPairJsonWebKeyParameters>>;

/**
 * Creates an Octet Sequence JSON Web Key based on the provided Parameters.
 *
 * @param parameters Octet Sequence JSON Web Key Parameters.
 * @param additionalParameters Optional additional JSON Web Key Parameters.
 * @returns Octet Sequence JSON Web Key.
 * @throws {InvalidJsonWebKeyError} The provided JSON Web Key Parameters is invalid.
 */
export async function create(
  parameters: OctetSequenceJsonWebKeyParameters,
  additionalParameters?: Partial<JsonWebKeyParameters>,
): Promise<JsonWebKey<OctetSequenceJsonWebKeyParameters>>;

/**
 * Creates an RSA JSON Web Key based on the provided Parameters.
 *
 * @param parameters RSA JSON Web Key Parameters.
 * @param additionalParameters Optional additional JSON Web Key Parameters.
 * @returns RSA JSON Web Key.
 * @throws {InvalidJsonWebKeyError} The provided JSON Web Key Parameters is invalid.
 */
export async function create(
  parameters: RsaJsonWebKeyParameters,
  additionalParameters?: Partial<JsonWebKeyParameters>,
): Promise<JsonWebKey<RsaJsonWebKeyParameters>>;

/**
 * Creates a JSON Web Key based on the provided Parameters.
 *
 * @param parameters JSON Web Key Parameters.
 * @param additionalParameters Optional additional JSON Web Key Parameters.
 * @returns JSON Web Key.
 * @throws {InvalidJsonWebKeyError} The provided JSON Web Key Parameters is invalid.
 */
export async function create<T extends JsonWebKeyParameters>(
  parameters: T,
  additionalParameters?: Partial<JsonWebKeyParameters>,
): Promise<JsonWebKey<T>>;

/**
 * Creates a JSON Web Key based on the provided Parameters.
 *
 * @param parameters JSON Web Key Parameters.
 * @param additionalParameters Optional additional JSON Web Key Parameters.
 * @returns JSON Web Key.
 * @throws {InvalidJsonWebKeyError} The provided JSON Web Key Parameters is invalid.
 */
export async function create<T extends JsonWebKeyParameters = JsonWebKeyParameters>(
  parameters: T,
  additionalParameters: Partial<JsonWebKeyParameters> = {},
): Promise<JsonWebKey<T>> {
  if (!Objects.isPlain(parameters)) {
    throw new InvalidJsonWebKeyError("The provided JSON Web Key Parameters is invalid.");
  }

  if (!Objects.isPlain(additionalParameters)) {
    throw new InvalidJsonWebKeyError("The provided JSON Web Key Parameters is invalid.");
  }

  const jsonWebKeyParameters: T = { ...parameters, ...additionalParameters };

  const jsonWebKey = new JsonWebKey(jsonWebKeyParameters);
  const certificateChain = await getX509CertificateChain(jsonWebKeyParameters);

  if (certificateChain !== null) {
    validateJsonWebKeyAndX509CertificateChain(jsonWebKeyParameters, certificateChain);
  }

  jsonWebKey.certificateChain = certificateChain;

  return jsonWebKey;
}
