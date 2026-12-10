import { Objects } from "@avarin/primitives/objects";

import { TokenDescriptor } from "../../metadata/token-descriptor/token-descriptor.ts";
import { isInjectableToken } from "../../tokens/injectable-token/injectable-token.ts";
import type { InjectableToken } from "../../tokens/injectable-token/injectable-token.ts";

/**
 * Definition of a Factory.
 */
// oxlint-disable-next-line typescript/no-explicit-any
export type Factory<T> = (...args: any[]) => T;

/**
 * Definition of the Factory Provider.
 */
export interface FactoryProvider<T> {
  /**
   * Factory function to be resolved.
   */
  readonly useFactory: Factory<T>;

  /**
   * Token Descriptors or Injectable Tokens to be injected in the resolution of the Factory.
   */
  readonly inject: (TokenDescriptor | InjectableToken)[];
}

/**
 * Checks if the provided provider is a valid Factory Provider.
 *
 * @param provider Provider to be checked.
 * @returns Whether or not the provided provider is a valid Factory Provider.
 */
export function isFactoryProvider<T>(provider: unknown): provider is FactoryProvider<T> {
  if (!Objects.isPlain(provider)) {
    return false;
  }

  const { inject, useFactory } = provider as FactoryProvider<T>;

  return (
    typeof useFactory === "function" &&
    !("prototype" in useFactory) &&
    Array.isArray(inject) &&
    Reflect.get(useFactory, "length") === inject.length &&
    inject.every((token) => isInjectableToken(token) || TokenDescriptor.check(token))
  );
}
