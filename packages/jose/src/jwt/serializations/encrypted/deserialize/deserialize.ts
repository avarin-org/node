import { Functions } from "@avarin/primitives/functions";
import { Objects } from "@avarin/primitives/objects";
import { Strings } from "@avarin/primitives/strings";
import type { Constructor } from "@avarin/primitives/types";

import { InvalidJsonWebTokenError } from "../../../../errors/invalid-jsonwebtoken.error.ts";
import { JsonWebEncryptionHeader } from "../../../../jwe/header/jsonwebencryption.header.js";
import { jwe } from "../../../../jwe/index.ts";
import { claims as jwtClaims } from "../../../claims/index.ts";
import { JsonWebTokenClaims } from "../../../claims/jsonwebtoken.claims.js";
import type { EncryptedJsonWebToken } from "../encrypted.jsonwebtoken.ts";
import type { DeserializeOptions } from "./deserialize.options.ts";

/**
 * Deserializes the provided Encrypted JSON Web Token.
 *
 * @param token Encrypted JSON Web Token.
 * @param options Encrypted JSON Web Token deserialize options.
 * @returns Encrypted JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to deserialize the Encrypted JSON Web Token.
 * @throws {TypeError} One of the provided arguments is invalid.
 */
export async function deserialize(token: string, options?: DeserializeOptions): Promise<EncryptedJsonWebToken>;

/**
 * Deserializes the provided Encrypted JSON Web Token.
 *
 * @param ClaimsConstructor JSON Web Token Claims Constructor.
 * @param token Encrypted JSON Web Token.
 * @param options Encrypted JSON Web Token deserialize options.
 * @returns Encrypted JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to deserialize the Encrypted JSON Web Token.
 * @throws {TypeError} One of the provided arguments is invalid.
 */
export async function deserialize<T extends JsonWebTokenClaims>(
  ClaimsConstructor: Constructor<T>,
  token: string,
  options?: DeserializeOptions,
): Promise<EncryptedJsonWebToken>;

/**
 * Deserializes the provided Encrypted JSON Web Token.
 *
 * @param HeaderConstructor JSON Web Encryption Header Constructor.
 * @param token Encrypted JSON Web Token.
 * @param options Encrypted JSON Web Token deserialize options.
 * @returns Encrypted JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to deserialize the Encrypted JSON Web Token.
 * @throws {TypeError} One of the provided arguments is invalid.
 */
export async function deserialize<T extends JsonWebEncryptionHeader>(
  HeaderConstructor: Constructor<T>,
  token: string,
  options?: DeserializeOptions,
): Promise<EncryptedJsonWebToken>;

/**
 * Deserializes the provided Encrypted JSON Web Token.
 *
 * @param ClaimsConstructor JSON Web Token Claims Constructor.
 * @param HeaderConstructor JSON Web Encryption Header Constructor.
 * @param token Encrypted JSON Web Token.
 * @param options Encrypted JSON Web Token deserialize options.
 * @returns Encrypted JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to deserialize the Encrypted JSON Web Token.
 * @throws {TypeError} One of the provided arguments is invalid.
 */
export async function deserialize<T extends JsonWebTokenClaims, U extends JsonWebEncryptionHeader>(
  ClaimsConstructor: Constructor<T>,
  HeaderConstructor: Constructor<U>,
  token: string,
  options?: DeserializeOptions,
): Promise<EncryptedJsonWebToken>;

/**
 * Deserializes the provided Encrypted JSON Web Token.
 *
 * @param tokenOrClaimsConstructorOrHeaderConstructor Encrypted JSON Web Token or JSON Web Token Claims Constructor or
 *   JSON Web Encryption Header Constructor.
 * @param optionsOrTokenOrHeaderConstructor Encrypted JSON Web Token deserialize options or Encrypted JSON Web Token or
 *   JSON Web Encryption Header Constructor.
 * @param optionsOrToken Encrypted JSON Web Token deserialize options or Encrypted JSON Web Token.
 * @param options Encrypted JSON Web Token deserialize options.
 * @returns Encrypted JSON Web Token.
 * @throws {InvalidJsonWebTokenError} Failed to deserialize the Encrypted JSON Web Token.
 * @throws {TypeError} One of the provided arguments is invalid.
 */
export async function deserialize<
  T extends JsonWebTokenClaims = JsonWebTokenClaims,
  U extends JsonWebEncryptionHeader = JsonWebEncryptionHeader,
>(
  tokenOrClaimsConstructorOrHeaderConstructor: string | Constructor<T> | Constructor<U>,
  optionsOrTokenOrHeaderConstructor?: DeserializeOptions | string | Constructor<U>,
  optionsOrToken?: DeserializeOptions | string,
  options?: DeserializeOptions,
): Promise<EncryptedJsonWebToken<T>> {
  let ClaimsConstructor!: Constructor<T>;
  let HeaderConstructor!: Constructor<U>;
  let token!: string;

  if (arguments.length === 1) {
    ClaimsConstructor = JsonWebTokenClaims as Constructor<T>;
    HeaderConstructor = JsonWebEncryptionHeader as Constructor<U>;
    token = tokenOrClaimsConstructorOrHeaderConstructor as string;
  }

  if (arguments.length === 2) {
    if (Strings.isNonEmpty(tokenOrClaimsConstructorOrHeaderConstructor)) {
      ClaimsConstructor = JsonWebTokenClaims as Constructor<T>;
      HeaderConstructor = JsonWebEncryptionHeader as Constructor<U>;
      token = tokenOrClaimsConstructorOrHeaderConstructor;
      options = optionsOrTokenOrHeaderConstructor as DeserializeOptions;
    }

    if (Functions.isClass(tokenOrClaimsConstructorOrHeaderConstructor)) {
      if (tokenOrClaimsConstructorOrHeaderConstructor.prototype instanceof JsonWebTokenClaims) {
        ClaimsConstructor = tokenOrClaimsConstructorOrHeaderConstructor as Constructor<T>;
        HeaderConstructor = JsonWebEncryptionHeader as Constructor<U>;
        token = optionsOrTokenOrHeaderConstructor as string;
      }

      if (tokenOrClaimsConstructorOrHeaderConstructor.prototype instanceof JsonWebEncryptionHeader) {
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
        HeaderConstructor = JsonWebEncryptionHeader as Constructor<U>;
        token = optionsOrTokenOrHeaderConstructor;
        options = optionsOrToken as DeserializeOptions;
      }

      if (tokenOrClaimsConstructorOrHeaderConstructor.prototype instanceof JsonWebEncryptionHeader) {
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
    (HeaderConstructor !== JsonWebEncryptionHeader && !(HeaderConstructor.prototype instanceof JsonWebEncryptionHeader))
  ) {
    throw new TypeError("One of the provided arguments is invalid.");
  }

  if (typeof options !== "undefined" && !Objects.isPlain(options)) {
    throw new TypeError("One of the provided arguments is invalid.");
  }

  try {
    const { header, plaintext } = await jwe.compact.deserialize(HeaderConstructor, token, options);

    return {
      claims: await jwtClaims.parse(ClaimsConstructor, plaintext.toString("utf8")),
      header,
    };
  } catch (error: unknown) {
    throw new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause: error });
  }
}
