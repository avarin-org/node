import { Objects } from "@avarin/primitives/objects";

/**
 * Definition of the Value Provider.
 */
export interface ValueProvider<T> {
  /**
   * Value to be used on the resolution of the Provider.
   */
  readonly useValue: T;
}

/**
 * Checks if the provided provider is a valid Value Provider.
 *
 * @param provider Provider to be checked.
 * @returns Whether or not the provided provider is a valid Value Provider.
 */
export function isValueProvider<T>(provider: unknown): provider is ValueProvider<T> {
  if (!Objects.isPlain(provider)) {
    return false;
  }

  const { useValue } = provider as ValueProvider<T>;

  return typeof useValue !== "undefined";
}
