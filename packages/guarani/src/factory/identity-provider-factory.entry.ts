import type { FactoryProvider } from "@avarin/dependency-injection";
import type { Constructor } from "@avarin/primitives/types";

/**
 * Indicates an Entry to the Identity Provider Factory.
 */
export type IdentityProviderFactoryEntry<T> = T | Constructor<T> | FactoryProvider<T>;
