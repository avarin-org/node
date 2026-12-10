import { Objects } from "@avarin/primitives/objects";
import type { AbstractConstructor, Constructor } from "@avarin/primitives/types";

import { isInjectableToken } from "../../tokens/injectable-token/injectable-token.ts";
import type { InjectableToken } from "../../tokens/injectable-token/injectable-token.ts";

/**
 * Describes the metadata related to an injection in a resolution context.
 */
export interface TokenDescriptor<T = unknown> {
  /**
   * Token to be resolved.
   */
  token: InjectableToken<T>;

  /**
   * Informs whether or not the Container will return all instances of the Token.
   *
   * @default false
   */
  multiple?: boolean;

  /**
   * Informs if the resolution of the Token is optional.
   *
   * @default false
   */
  optional?: boolean;
}

// oxlint-disable-next-line typescript/no-namespace
export namespace TokenDescriptor {
  /**
   * Checks if the provided descriptor is a valid Token Descriptor.
   *
   * @param descriptor Token Descriptor to be checked.
   * @returns Whether or not the provided descriptor is a valid Token Descriptor.
   */
  export function check<T>(descriptor: unknown): descriptor is TokenDescriptor<T> {
    return (
      Objects.isPlain(descriptor) &&
      "token" in descriptor &&
      isInjectableToken(descriptor.token) &&
      (!("multiple" in descriptor) || typeof descriptor.multiple === "boolean") &&
      (!("optional" in descriptor) || typeof descriptor.optional === "boolean")
    );
  }

  /**
   * Retrieves the Token Descriptor Registry of the target.
   *
   * @param metadataKey Metadata Key of the Token Descriptor.
   * @param target Object where the Token Descriptor is defined.
   * @returns Registry of the Token Descriptors of the target.
   */
  export function getByTarget<T>(
    metadataKey: symbol,
    target: object | AbstractConstructor<T> | Constructor<T>,
  ): Map<string | symbol | number, TokenDescriptor<T>> {
    return (
      (Reflect.getMetadata(metadataKey, target) as Map<string | symbol | number, TokenDescriptor<T>>) ??
      new Map<string | symbol | number, TokenDescriptor<T>>()
    );
  }

  /**
   * Registers the data provided into the Token Descriptor based on the provided parameters.
   *
   * @param metadataKey Metadata Key used to define the Token Descriptor.
   * @param target Object where the Token Descriptor will be defined.
   * @param propertyOrIndex Property name or constructor parameter index.
   * @param descriptor Data to be set at the Token Descriptor.
   */
  export function set<T>(
    metadataKey: symbol,
    target: object | AbstractConstructor<T> | Constructor<T>,
    propertyOrIndex: string | symbol | number,
    descriptor: Partial<TokenDescriptor<T>>,
  ): void {
    const tokenDescriptors = getByTarget(metadataKey, target);
    const tokenDescriptor = tokenDescriptors.get(propertyOrIndex) ?? ({} as TokenDescriptor<T>);

    Object.assign(tokenDescriptor, descriptor);
    tokenDescriptors.set(propertyOrIndex, tokenDescriptor);
    Reflect.defineMetadata(metadataKey, tokenDescriptors, target);
  }
}
