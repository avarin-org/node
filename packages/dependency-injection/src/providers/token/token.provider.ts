import { Objects } from "@avarin/primitives/objects";

import { isInjectableToken } from "../../tokens/injectable-token/injectable-token.ts";
import type { InjectableToken } from "../../tokens/injectable-token/injectable-token.ts";

/**
 * Definition of the Token Provider.
 */
export interface TokenProvider<T> {
  /**
   * Injectable Token to be aliased on the resolution of the original Injectable Token.
   */
  readonly useToken: InjectableToken<T>;
}

/**
 * Checks if the provided provider is a valid Token Provider.
 *
 * @param provider Provider to be checked.
 * @returns Whether or not the provided provider is a valid Token Provider.
 */
export function isTokenProvider<T>(provider: unknown): provider is TokenProvider<T> {
  if (!Objects.isPlain(provider)) {
    return false;
  }

  const { useToken } = provider as TokenProvider<T>;

  return isInjectableToken<T>(useToken);
}
