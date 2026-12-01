import { Functions } from "@avarin/primitives/functions";
import type { Constructor } from "@avarin/primitives/types";

import { InvalidJsonWebTokenError } from "../../../../errors/invalid-jsonwebtoken.error.ts";
import type { JsonWebSignatureHeader } from "../../../../jws/header/jsonwebsignature.header.ts";
import { jws } from "../../../../jws/index.ts";
import { claims as jwtClaims } from "../../../claims/index.ts";
import { JsonWebTokenClaims } from "../../../claims/jsonwebtoken.claims.ts";
import type { SignedJsonWebToken } from "../signed.jsonwebtoken.ts";
import type { DeserializeOptions } from "./deserialize.options.ts";

function validateOptions(options: DeserializeOptions): void {
  if (
    "ClaimsConstructor" in options &&
    (!Functions.isClass(options.ClaimsConstructor) ||
      !(options.ClaimsConstructor.prototype instanceof JsonWebTokenClaims))
  ) {
    throw new TypeError('The provided Signed JSON Web Token Deserialize Option "ClaimsConstructor" is invalid.');
  }
}

/**
 * Deserializes the provided Signed JSON Web Token.
 *
 * @param token Signed JSON Web Token.
 * @param options Signed JSON Web Token deserialize options.
 * @returns Signed JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to deserialize the Signed JSON Web Token.
 */
export async function deserialize<
  T extends JsonWebTokenClaims = JsonWebTokenClaims,
  U extends JsonWebSignatureHeader = JsonWebSignatureHeader,
>(token: string, options: DeserializeOptions<T, U> = {}): Promise<SignedJsonWebToken<T, U>> {
  try {
    Reflect.deleteProperty(options, "detachedPayload");
    const { header, payload } = await jws.compact.deserialize(token, options);

    validateOptions(options);
    const ClaimsConstructor = (options.ClaimsConstructor ?? JsonWebTokenClaims) as Constructor<T>;

    return {
      claims: await jwtClaims.parse(ClaimsConstructor, payload.toString("utf8")),
      header,
    };
  } catch (error: unknown) {
    throw new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause: error });
  }
}
