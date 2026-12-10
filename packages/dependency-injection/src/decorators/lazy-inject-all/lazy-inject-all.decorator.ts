import type { AbstractConstructor, Constructor } from "@avarin/primitives/types";

import { PARAM_TOKENS, PROP_TOKENS } from "../../metadata/metadata-keys.ts";
import { TokenDescriptor } from "../../metadata/token-descriptor/token-descriptor.ts";
import type { InjectableToken } from "../../tokens/injectable-token/injectable-token.ts";
import { LazyToken } from "../../tokens/lazy-token/lazy-token.ts";

/**
 * Injects a Prozy of all the resolved instances of the requested Injectable Token.
 *
 * @param wrappedToken Lazy Injectable Token used to resolve the dependencies.
 * @returns Parameter or Property Decorator.
 */
export function LazyInjectAll<T>(wrappedToken: () => InjectableToken<T>): ParameterDecorator & PropertyDecorator {
  return (
    target: object | AbstractConstructor<T> | Constructor<T>,
    propertyKey?: string | symbol,
    parameterIndex?: number,
  ): void => {
    const descriptor: Partial<TokenDescriptor<T>> = { multiple: true, token: new LazyToken(wrappedToken) };

    // Injects into an argument of the constructor.
    if (typeof propertyKey === "undefined" && typeof parameterIndex !== "undefined" && typeof target !== "object") {
      TokenDescriptor.set<T>(PARAM_TOKENS, target, parameterIndex, descriptor);
    }

    // Injects into a property of the target.
    if (typeof propertyKey !== "undefined" && typeof parameterIndex === "undefined") {
      TokenDescriptor.set<T>(PROP_TOKENS, target, propertyKey, descriptor);
    }
  };
}
