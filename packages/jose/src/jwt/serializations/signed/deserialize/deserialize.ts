import { Functions } from "@avarin/primitives/functions";
import { Objects } from "@avarin/primitives/objects";
import { Strings } from "@avarin/primitives/strings";
import type { Constructor } from "@avarin/primitives/types";

import { InvalidJsonWebTokenError } from "../../../../errors/invalid-jsonwebtoken.error.ts";
import { JsonWebSignatureHeader } from "../../../../jws/header/jsonwebsignature.header.js";
import { jws } from "../../../../jws/index.ts";
import { claims as jwtClaims } from "../../../claims/index.ts";
import { JsonWebTokenClaims } from "../../../claims/jsonwebtoken.claims.js";
import type { SignedJsonWebToken } from "../signed.jsonwebtoken.ts";
import type { DeserializeOptions } from "./deserialize.options.ts";

/**
 * Deserializes the provided Signed JSON Web Token.
 *
 * @param token Signed JSON Web Token.
 * @param options Signed JSON Web Token deserialize options.
 * @returns Signed JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to deserialize the Signed JSON Web Token.
 * @throws {TypeError} One of the provided arguments is invalid.
 */
export async function deserialize(token: string, options?: DeserializeOptions): Promise<SignedJsonWebToken>;

/**
 * Deserializes the provided Signed JSON Web Token.
 *
 * @param ClaimsConstructor JSON Web Token Claims Constructor.
 * @param token Signed JSON Web Token.
 * @param options Signed JSON Web Token deserialize options.
 * @returns Signed JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to deserialize the Signed JSON Web Token.
 * @throws {TypeError} One of the provided arguments is invalid.
 */
export async function deserialize<T extends JsonWebTokenClaims>(
  ClaimsConstructor: Constructor<T>,
  token: string,
  options?: DeserializeOptions,
): Promise<SignedJsonWebToken>;

/**
 * Deserializes the provided Signed JSON Web Token.
 *
 * @param HeaderConstructor JSON Web Signature Header Constructor.
 * @param token Signed JSON Web Token.
 * @param options Signed JSON Web Token deserialize options.
 * @returns Signed JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to deserialize the Signed JSON Web Token.
 * @throws {TypeError} One of the provided arguments is invalid.
 */
export async function deserialize<T extends JsonWebSignatureHeader>(
  HeaderConstructor: Constructor<T>,
  token: string,
  options?: DeserializeOptions,
): Promise<SignedJsonWebToken>;

/**
 * Deserializes the provided Signed JSON Web Token.
 *
 * @param ClaimsConstructor JSON Web Token Claims Constructor.
 * @param HeaderConstructor JSON Web Signature Header Constructor.
 * @param token Signed JSON Web Token.
 * @param options Signed JSON Web Token deserialize options.
 * @returns Signed JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to deserialize the Signed JSON Web Token.
 * @throws {TypeError} One of the provided arguments is invalid.
 */
export async function deserialize<T extends JsonWebTokenClaims, U extends JsonWebSignatureHeader>(
  ClaimsConstructor: Constructor<T>,
  HeaderConstructor: Constructor<U>,
  token: string,
  options?: DeserializeOptions,
): Promise<SignedJsonWebToken>;

/**
 * Deserializes the provided Signed JSON Web Token.
 *
 * @param tokenOrClaimsConstructorOrHeaderConstructor Signed JSON Web Token or JSON Web Token Claims Constructor or JSON
 *   Web Signature Header Constructor.
 * @param optionsOrTokenOrHeaderConstructor Signed JSON Web Token deserialize options or Signed JSON Web Token or JSON
 *   Web Signature Header Constructor.
 * @param optionsOrToken Signed JSON Web Token deserialize options or Signed JSON Web Token.
 * @param options Signed JSON Web Token deserialize options.
 * @returns Signed JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to deserialize the Signed JSON Web Token.
 * @throws {TypeError} One of the provided arguments is invalid.
 */
export async function deserialize<
  T extends JsonWebTokenClaims = JsonWebTokenClaims,
  U extends JsonWebSignatureHeader = JsonWebSignatureHeader,
>(
  tokenOrClaimsConstructorOrHeaderConstructor: string | Constructor<T> | Constructor<U>,
  optionsOrTokenOrHeaderConstructor?: DeserializeOptions | string | Constructor<U>,
  optionsOrToken?: DeserializeOptions | string,
  options?: DeserializeOptions,
): Promise<SignedJsonWebToken<T>> {
  let ClaimsConstructor!: Constructor<T>;
  let HeaderConstructor!: Constructor<U>;
  let token!: string;

  if (arguments.length === 1) {
    ClaimsConstructor = JsonWebTokenClaims as Constructor<T>;
    HeaderConstructor = JsonWebSignatureHeader as Constructor<U>;
    token = tokenOrClaimsConstructorOrHeaderConstructor as string;
  }

  if (arguments.length === 2) {
    if (Strings.isNonEmpty(tokenOrClaimsConstructorOrHeaderConstructor)) {
      ClaimsConstructor = JsonWebTokenClaims as Constructor<T>;
      HeaderConstructor = JsonWebSignatureHeader as Constructor<U>;
      token = tokenOrClaimsConstructorOrHeaderConstructor;
      options = optionsOrTokenOrHeaderConstructor as DeserializeOptions;
    }

    if (Functions.isClass(tokenOrClaimsConstructorOrHeaderConstructor)) {
      if (tokenOrClaimsConstructorOrHeaderConstructor.prototype instanceof JsonWebTokenClaims) {
        ClaimsConstructor = tokenOrClaimsConstructorOrHeaderConstructor as Constructor<T>;
        HeaderConstructor = JsonWebSignatureHeader as Constructor<U>;
        token = optionsOrTokenOrHeaderConstructor as string;
      }

      if (tokenOrClaimsConstructorOrHeaderConstructor.prototype instanceof JsonWebSignatureHeader) {
        ClaimsConstructor = JsonWebTokenClaims as Constructor<T>;
        HeaderConstructor = tokenOrClaimsConstructorOrHeaderConstructor as Constructor<U>;
        token = optionsOrTokenOrHeaderConstructor as string;
      }
    }
  }

  if (arguments.length === 3 && Functions.isClass(tokenOrClaimsConstructorOrHeaderConstructor)) {
    if (Strings.isNonEmpty(optionsOrTokenOrHeaderConstructor)) {
      if (tokenOrClaimsConstructorOrHeaderConstructor.prototype instanceof JsonWebTokenClaims) {
        ClaimsConstructor = tokenOrClaimsConstructorOrHeaderConstructor as Constructor<T>;
        HeaderConstructor = JsonWebSignatureHeader as Constructor<U>;
        token = optionsOrTokenOrHeaderConstructor;
        options = optionsOrToken as DeserializeOptions;
      }

      if (tokenOrClaimsConstructorOrHeaderConstructor.prototype instanceof JsonWebSignatureHeader) {
        ClaimsConstructor = JsonWebTokenClaims as Constructor<T>;
        HeaderConstructor = tokenOrClaimsConstructorOrHeaderConstructor as Constructor<U>;
        token = optionsOrTokenOrHeaderConstructor;
        options = optionsOrToken as DeserializeOptions;
      }
    }

    if (Functions.isClass(optionsOrTokenOrHeaderConstructor)) {
      ClaimsConstructor = tokenOrClaimsConstructorOrHeaderConstructor as Constructor<T>;
      HeaderConstructor = optionsOrTokenOrHeaderConstructor;
      token = optionsOrToken as string;
    }
  }

  if (arguments.length === 4) {
    ClaimsConstructor = tokenOrClaimsConstructorOrHeaderConstructor as Constructor<T>;
    HeaderConstructor = optionsOrTokenOrHeaderConstructor as Constructor<U>;
    token = optionsOrToken as string;
  }

  if (!Strings.isNonEmpty(token)) {
    throw new TypeError("One of the provided arguments is invalid.");
  }

  if (
    !Functions.isClass(ClaimsConstructor) ||
    (ClaimsConstructor !== JsonWebTokenClaims && !(ClaimsConstructor.prototype instanceof JsonWebTokenClaims))
  ) {
    throw new TypeError("One of the provided arguments is invalid.");
  }

  if (
    !Functions.isClass(HeaderConstructor) ||
    (HeaderConstructor !== JsonWebSignatureHeader && !(HeaderConstructor.prototype instanceof JsonWebSignatureHeader))
  ) {
    throw new TypeError("One of the provided arguments is invalid.");
  }

  if (typeof options !== "undefined" && !Objects.isPlain(options)) {
    throw new TypeError("One of the provided arguments is invalid.");
  }

  try {
    const { header, payload } = await jws.compact.deserialize(HeaderConstructor, token, options);

    if (header.parameters.b64 === false) {
      throw new InvalidJsonWebTokenError('Cannot use the JOSE Header Parameter "b64".');
    }

    return {
      claims: await jwtClaims.parse(ClaimsConstructor, payload.toString("utf8")),
      header,
    };
  } catch (error: unknown) {
    throw new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause: error });
  }
}
