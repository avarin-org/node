import { PARAM_TOKENS, PARAM_TYPES } from "../../metadata/metadata-keys.ts";
import { TokenDescriptor } from "../../metadata/token-descriptor/token-descriptor.ts";
import type { InjectableToken } from "../../tokens/injectable-token/injectable-token.ts";

/**
 * Marks the decorated class as an Injectable Token to be resolved by the Dependency Injection Container.
 *
 * @returns Class Decorator.
 */
export function Injectable(): ClassDecorator {
  return (target): void => {
    // Constructor
    const designParamTypes = (Reflect.getMetadata("design:paramtypes", target) as InjectableToken[]) ?? [];

    const paramTokenDescriptors = TokenDescriptor.getByTarget(PARAM_TOKENS, target);

    const tokenDescriptors: TokenDescriptor[] = designParamTypes.map((designParamType, index) => {
      const tokenDescriptor = paramTokenDescriptors.get(index) ?? ({} as TokenDescriptor);

      tokenDescriptor.token ??= designParamType;
      tokenDescriptor.multiple ??= false;
      tokenDescriptor.optional ??= false;

      return tokenDescriptor;
    });

    Reflect.defineMetadata(PARAM_TYPES, tokenDescriptors, target);
  };
}
