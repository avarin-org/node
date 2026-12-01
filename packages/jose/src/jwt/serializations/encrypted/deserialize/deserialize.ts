import { Functions } from "@avarin/primitives/functions";
import type { Constructor } from "@avarin/primitives/types";

import { InvalidJsonWebTokenError } from "../../../../errors/invalid-jsonwebtoken.error.ts";
import type { JsonWebEncryptionHeader } from "../../../../jwe/header/jsonwebencryption.header.ts";
import { jwe } from "../../../../jwe/index.ts";
import { claims as jwtClaims } from "../../../claims/index.ts";
import { JsonWebTokenClaims } from "../../../claims/jsonwebtoken.claims.ts";
import type { EncryptedJsonWebToken } from "../encrypted.jsonwebtoken.ts";
import type { DeserializeOptions } from "./deserialize.options.ts";

function validateOptions(options: DeserializeOptions): void {
  if (
    "ClaimsConstructor" in options &&
    (!Functions.isClass(options.ClaimsConstructor) ||
      !(options.ClaimsConstructor.prototype instanceof JsonWebTokenClaims))
  ) {
    throw new TypeError('The provided Encrypted JSON Web Token Deserialize Option "ClaimsConstructor" is invalid.');
  }
}

/**
 * Deserializes the provided Encrypted JSON Web Token.
 *
 * @param token Encrypted JSON Web Token.
 * @param options Encrypted JSON Web Token deserialize options.
 * @returns Encrypted JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to deserialize the Encrypted JSON Web Token.
 */
export async function deserialize<
  T extends JsonWebTokenClaims = JsonWebTokenClaims,
  U extends JsonWebEncryptionHeader = JsonWebEncryptionHeader,
>(token: string, options: DeserializeOptions<T, U> = {}): Promise<EncryptedJsonWebToken<T, U>> {
  try {
    Reflect.deleteProperty(options, "detachedCiphertext");
    const { header, plaintext } = await jwe.compact.deserialize(token, options);

    validateOptions(options);
    const ClaimsConstructor = (options.ClaimsConstructor ?? JsonWebTokenClaims) as Constructor<T>;

    return {
      claims: await jwtClaims.parse(ClaimsConstructor, plaintext.toString("utf8")),
      header,
    };
  } catch (error: unknown) {
    throw new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause: error });
  }
}
