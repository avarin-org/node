import type { AbstractConstructor, Constructor } from "@avarin/primitives/types";

import { PARAM_TOKENS, PROP_TOKENS } from "../../metadata/metadata-keys.ts";
import { TokenDescriptor } from "../../metadata/token-descriptor/token-descriptor.ts";

/**
 * Marks the dependency as optional as informs the Dependency Injection Container to inject **undefined** when the
 * Injectable Token of the dependency is not registered.
 *
 * @returns Parameter or Property Decorator.
 */
export function Optional<T>(): ParameterDecorator & PropertyDecorator {
  return (
    target: object | AbstractConstructor<T> | Constructor<T>,
    propertyKey?: string | symbol,
    parameterIndex?: number,
  ): void => {
    const descriptor: Partial<TokenDescriptor<T>> = { optional: true };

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
