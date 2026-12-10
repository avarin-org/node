import { Functions } from "@avarin/primitives/functions";
import { Objects } from "@avarin/primitives/objects";
import type { AbstractConstructor, Constructor } from "@avarin/primitives/types";

/**
 * Definition of the Class Provider.
 */
export interface ClassProvider<T> {
  /**
   * Constructor to be resolved.
   */
  readonly useClass: AbstractConstructor<T> | Constructor<T>;
}

/**
 * Checks if the provided provider is a valid Class Provider.
 *
 * @param provider Provider to be checked.
 * @returns Whether or not the provided provider is a valid Class Provider.
 */
export function isClassProvider<T>(provider: unknown): provider is ClassProvider<T> {
  if (!Objects.isPlain(provider)) {
    return false;
  }

  const { useClass } = provider as ClassProvider<T>;

  return Functions.isClass(useClass);
}
