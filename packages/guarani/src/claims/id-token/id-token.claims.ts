import { InvalidJsonWebTokenClaimsError } from "@avarin/jose/errors";
import { JsonWebTokenClaims } from "@avarin/jose/jwt";
import type { JsonWebTokenClaimsOptions } from "@avarin/jose/jwt";
import { Strings } from "@avarin/primitives/strings";

import type { IdTokenClaimsParameters } from "./id-token.claims.parameters.ts";

/**
 * OpenID Connect ID Token Claims.
 */
export class IdTokenClaims extends JsonWebTokenClaims<IdTokenClaimsParameters> {
  /**
   * Instantiates a new ID Token Claims.
   *
   * @param parameters ID Token Claims Parameters.
   * @param options ID Token Claims Options.
   * @throws {InvalidJsonWebTokenClaimsError} The provided ID Token Claims Parameters is invalid.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(parameters: IdTokenClaimsParameters, options?: JsonWebTokenClaimsOptions) {
    super(parameters, options);
  }

  /**
   * Validates the provided ID Token Claims Parameters.
   *
   * @param parameters ID Token Claims Parameters.
   * @throws {InvalidJsonWebTokenClaimsError} The provided ID Token Claims Parameters is invalid.
   * @throws {TypeError} The provided ID Token Claims Parameters is invalid.
   */
  protected override validate(parameters: IdTokenClaimsParameters): void {
    if (!("iss" in parameters)) {
      throw new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "iss".');
    }

    if (!("sub" in parameters)) {
      throw new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "sub".');
    }

    if (!("aud" in parameters)) {
      throw new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "aud".');
    }

    if (!("exp" in parameters)) {
      throw new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "exp".');
    }

    if (!("iat" in parameters)) {
      throw new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "iat".');
    }

    if (
      "auth_time" in parameters &&
      (typeof parameters.auth_time !== "number" || !Number.isInteger(parameters.auth_time) || parameters.auth_time < 0)
    ) {
      throw new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "auth_time".');
    }

    if ("nonce" in parameters && !Strings.isNonEmpty(parameters.nonce)) {
      throw new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "nonce".');
    }

    if ("acr" in parameters && !Strings.isNonEmpty(parameters.acr)) {
      throw new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "acr".');
    }

    if (
      "amr" in parameters &&
      (!Array.isArray(parameters.amr) ||
        parameters.amr.length === 0 ||
        parameters.amr.some((method) => !Strings.isNonEmpty(method)))
    ) {
      throw new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "amr".');
    }

    if ("azp" in parameters && !Strings.isNonEmpty(parameters.azp)) {
      throw new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "azp".');
    }

    if ("at_hash" in parameters && !Strings.isNonEmpty(parameters.at_hash)) {
      throw new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "at_hash".');
    }

    if ("c_hash" in parameters && !Strings.isNonEmpty(parameters.c_hash)) {
      throw new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "c_hash".');
    }
  }
}
