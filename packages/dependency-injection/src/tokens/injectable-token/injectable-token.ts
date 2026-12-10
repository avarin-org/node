import { Functions } from "@avarin/primitives/functions";
import { Strings } from "@avarin/primitives/strings";
import type { AbstractConstructor, Constructor } from "@avarin/primitives/types";

import { LazyToken } from "../lazy-token/lazy-token.ts";

/**
 * Supported Injectable Tokens.
 */
export type InjectableToken<T = unknown> = string | symbol | AbstractConstructor<T> | Constructor<T> | LazyToken<T>;

/**
 * Checks if the provided token is a valid Injectable Token.
 *
 * @param token Token to be checked.
 * @returns Whether or not the provided token is a valid Injectable Token.
 */
export function isInjectableToken<T = unknown>(token: unknown): token is InjectableToken<T> {
  return (
    Strings.isNonEmpty(token) || typeof token === "symbol" || Functions.isClass<T>(token) || token instanceof LazyToken
  );
}
