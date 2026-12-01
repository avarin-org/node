import { Functions } from "@avarin/primitives/functions";
import type { Constructor } from "@avarin/primitives/types";

import { InvalidJsonWebTokenError } from "../../../../errors/invalid-jsonwebtoken.error.ts";
import type { JsonWebEncryptionHeaderParameters } from "../../../../jwe/header/jsonwebencryption.header.parameters.ts";
import type { JsonWebEncryptionHeader } from "../../../../jwe/header/jsonwebencryption.header.ts";
import { jwe } from "../../../../jwe/index.ts";
import { claims as jwtClaims } from "../../../claims/index.ts";
import type { JsonWebTokenClaimsParameters } from "../../../claims/jsonwebtoken.claims.parameters.ts";
import { JsonWebTokenClaims } from "../../../claims/jsonwebtoken.claims.ts";
import type { SerializeOptions } from "./serialize.options.ts";

function validateOptions(options: SerializeOptions): void {
  if (
    "ClaimsConstructor" in options &&
    (!Functions.isClass(options.ClaimsConstructor) ||
      !(options.ClaimsConstructor.prototype instanceof JsonWebTokenClaims))
  ) {
    throw new TypeError('The provided Encrypted JSON Web Token Serialize Option "ClaimsConstructor" is invalid.');
  }
}

/**
 * Serializes the provided JSON Web Token Parameters into an Encrypted Token.
 *
 * @param claims JSON Web Token Claims Parameters.
 * @param header JSON Web Encryption Protected Header Parameters.
 * @param options Encrypted JSON Web Token serialize options.
 * @returns Encrypted JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to serialize the Encrypted JSON Web Token.
 */
export async function serialize<
  T extends JsonWebTokenClaims = JsonWebTokenClaims,
  U extends JsonWebEncryptionHeader = JsonWebEncryptionHeader,
>(
  claims: JsonWebTokenClaimsParameters,
  header: JsonWebEncryptionHeaderParameters,
  options: SerializeOptions<T, U> = {},
): Promise<string> {
  try {
    Reflect.deleteProperty(options, "detached");
    validateOptions(options);

    const ClaimsConstructor = (options.ClaimsConstructor ?? JsonWebTokenClaims) as Constructor<T>;
    const jsonWebTokenClaims = await jwtClaims.create(ClaimsConstructor, claims);

    return await jwe.compact.serialize(jsonWebTokenClaims.toBuffer(), header, options);
  } catch (error: unknown) {
    throw new InvalidJsonWebTokenError("Failed to serialize the Encrypted JSON Web Token.", { cause: error });
  }
}
