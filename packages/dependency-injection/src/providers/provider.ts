import type { ClassProvider } from "./class/class.provider.ts";
import { isClassProvider } from "./class/class.provider.ts";
import type { FactoryProvider } from "./factory/factory.provider.ts";
import { isFactoryProvider } from "./factory/factory.provider.ts";
import type { TokenProvider } from "./token/token.provider.ts";
import { isTokenProvider } from "./token/token.provider.ts";
import type { ValueProvider } from "./value/value.provider.ts";
import { isValueProvider } from "./value/value.provider.ts";

/**
 * Supported Provider Types.
 */
export type ProviderType = "class" | "factory" | "token" | "value";

/**
 * Denotes a Provider.
 */
export type Provider<T> = ClassProvider<T> | FactoryProvider<T> | TokenProvider<T> | ValueProvider<T>;

/**
 * Checks if the provided provider is a valid Provider.
 *
 * @param provider Provider to be checked.
 * @returns Whether or not the provided provider is a valid Provider.
 */
export function isProvider<T>(provider: unknown): provider is Provider<T> {
  const checks = [
    isClassProvider<T>(provider),
    isFactoryProvider<T>(provider),
    isTokenProvider<T>(provider),
    isValueProvider<T>(provider),
  ];

  return checks.filter(Boolean).length === 1;
}
