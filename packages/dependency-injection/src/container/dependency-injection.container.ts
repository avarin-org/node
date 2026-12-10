import type { AbstractConstructor, Constructor } from "@avarin/primitives/types";

import { Binding } from "../bindings/binding/binding.ts";
import { Lifecycle } from "../bindings/lifecycle/lifecycle.enum.ts";
import { ProviderBinding } from "../bindings/provider/provider.ts";
import { ResolutionError } from "../errors/resolution/resolution.error.ts";
import { PARAM_TYPES, PROP_TOKENS } from "../metadata/metadata-keys.ts";
import { TokenDescriptor } from "../metadata/token-descriptor/token-descriptor.ts";
import { isClassProvider } from "../providers/class/class.provider.ts";
import { isFactoryProvider } from "../providers/factory/factory.provider.ts";
import type { Factory } from "../providers/factory/factory.provider.ts";
import type { Provider } from "../providers/provider.ts";
import { isTokenProvider } from "../providers/token/token.provider.ts";
import { isValueProvider } from "../providers/value/value.provider.ts";
import { isInjectableToken } from "../tokens/injectable-token/injectable-token.ts";
import type { InjectableToken } from "../tokens/injectable-token/injectable-token.ts";
import { LazyToken } from "../tokens/lazy-token/lazy-token.ts";
import { Registry } from "./registry/registry.ts";

/**
 * Implementation of the Dependency Injection Container.
 */
export class DependencyInjectionContainer {
  /**
   * Registry that maps the Tokens to their respective Bindings.
   */
  private readonly registry = new Registry();

  /**
   * Creates a Binding Fluent Syntax for the provided Token.
   *
   * @param token Token.
   * @returns Provider Binding Fluent Syntax.
   */
  public bind<T>(token: InjectableToken<T>): ProviderBinding<T> {
    const binding = new Binding<T>(token);
    this.registry.set(token, binding);
    return new ProviderBinding<T>(binding);
  }

  /**
   * Resolves the requested Token.
   *
   * The Token must be known by the Container.
   *
   * @param token Token to be resolved.
   * @returns Resolved instance or value based on the Token.
   * @throws {ResolutionError} Attempted to resolve an invalid provider.
   * @throws {TokenNotRegisteredError} The Token is not registered at the Container.
   */
  public resolve<T>(token: InjectableToken<T>): T {
    return this.resolveToken<T>(token);
  }

  /**
   * Resolves all the instances of the requested Token.
   *
   * The Token must be known by the Container.
   *
   * @param token Token to be resolved.
   * @returns Array of the resolved instances based on the Token.
   * @throws {ResolutionError} Attempted to resolve an invalid provider.
   * @throws {TokenNotRegisteredError} The Token is not registered at the Container.
   */
  public resolveAll<T>(token: InjectableToken<T>): T[] {
    return this.resolveAllTokens<T>(token);
  }

  /**
   * Checks if the provided Token is registered at the Container.
   *
   * @param token Token to be checked.
   * @returns Whether or not the provided Token is registered at the Container.
   */
  public has<T>(token: InjectableToken<T>): boolean {
    return this.registry.has(token);
  }

  /**
   * Deletes an Token from the Container.
   *
   * @param token Token to be deleted.
   */
  public delete<T>(token: InjectableToken<T>): void {
    this.registry.delete(token);
  }

  /**
   * Removes all Tokens from the Container.
   */
  public clear(): void {
    this.registry.clear();
  }

  /**
   * Helper function used to resolve the requested Token and provide support for the Request Lifecycle, while also
   * keeping it transparent to the public api.
   *
   * @param token Token to be resolved.
   * @param requestResolutions Mapping of the Request-scoped resolved instances.
   * @returns Resolved instance or valued based on the Token.
   * @throws {ResolutionError} Attempted to resolve an invalid provider.
   * @throws {TokenNotRegisteredError} The Token is not registered at the Container.
   */
  private resolveToken<T>(token: InjectableToken<T>, requestResolutions = new Map<InjectableToken<T>, T>()): T {
    if (token instanceof LazyToken) {
      return token.resolve((lazyToken) => this.resolveToken<T>(lazyToken, requestResolutions));
    }

    const binding = this.registry.get<T>(token);
    return this.resolveBinding<T>(binding, requestResolutions);
  }

  /**
   * Helper function used to resolve all of the bindings of the requested Token and provide support for the Request
   * Lifecycle, while also keeping it transparent to the public api.
   *
   * @param token Token to be resolved.
   * @param requestResolutions Mapping of the Request-scoped resolved instances.
   * @returns Array of the resolved instances based on the Token.
   * @throws {ResolutionError} Attempted to resolve an invalid provider.
   * @throws {TokenNotRegisteredError} The Token is not registered at the Container.
   */
  private resolveAllTokens<T>(token: InjectableToken<T>, requestResolutions = new Map<InjectableToken<T>, T>()): T[] {
    if (token instanceof LazyToken) {
      return token.resolveAll((lazyToken) => this.resolveAllTokens<T>(lazyToken, requestResolutions));
    }

    const bindings = this.registry.getAll<T>(token);
    return bindings.map((binding) => this.resolveBinding<T>(binding, requestResolutions));
  }

  /**
   * Resolves the requested Binding based on its Lifecycle.
   *
   * @param binding Binding to be resolved.
   * @param requestResolutions Mapping of the Request-scoped resolved instances.
   * @returns Resolved instance.
   * @throws {ResolutionError} Attempted to resolve an invalid provider.
   * @throws {TokenNotRegisteredError} The Token is not registered at the Container.
   */
  private resolveBinding<T>(binding: Binding<T>, requestResolutions: Map<InjectableToken<T>, T>): T {
    switch (binding.lifecycle) {
      case Lifecycle.Singleton: {
        return (binding.singleton ??= this.resolveProvider(binding.provider, requestResolutions));
      }

      case Lifecycle.Request: {
        let instance = requestResolutions.get(binding.token);

        if (typeof instance === "undefined") {
          instance = this.resolveProvider(binding.provider, requestResolutions);
          requestResolutions.set(binding.token, instance);
        }

        return instance;
      }

      case Lifecycle.Transient: {
        return this.resolveProvider(binding.provider, requestResolutions);
      }

      // No default
    }
  }

  /**
   * Resolves the requested Provider based on its type.
   *
   * @param provider Provider to be resolved.
   * @param requestResolutions Mapping of the Request-scoped resolved instances.
   * @returns Resolved instance.
   * @throws {ResolutionError} Attempted to resolve an invalid provider.
   * @throws {TokenNotRegisteredError} The Token is not registered at the Container.
   */
  private resolveProvider<T>(provider: Provider<T>, requestResolutions: Map<InjectableToken<T>, T>): T {
    switch (true) {
      case isClassProvider<T>(provider): {
        return this.construct(provider.useClass, requestResolutions);
      }

      case isFactoryProvider<T>(provider): {
        return this.resolveFactory<T>(provider.useFactory, provider.inject, requestResolutions);
      }

      case isTokenProvider<T>(provider): {
        return this.resolveToken(provider.useToken, requestResolutions);
      }

      case isValueProvider<T>(provider): {
        return provider.useValue;
      }

      /* istanbul ignore next */
      default: {
        throw new ResolutionError("Failed to resolve an invalid Provider.");
      }
    }
  }

  /**
   * Creates a new instance of the requested Constructor with all its dependencies resolved.
   *
   * @param class_ Constructor to be instantiated.
   * @param requestResolutions Mapping of the Request-scoped resolved instances.
   * @returns Resolved instance.
   * @throws {ResolutionError} Attempted to resolve an invalid provider.
   * @throws {TokenNotRegisteredError} The Token is not registered at the Container.
   */
  private construct<T>(
    class_: AbstractConstructor<T> | Constructor<T>,
    requestResolutions: Map<InjectableToken<T>, T>,
  ): T {
    const resolvedParamDependencies = this.resolveConstructorDependencies(class_, requestResolutions);

    const instance = Reflect.construct(class_, resolvedParamDependencies) as T;

    this.resolvePropertiesDependencies(class_, requestResolutions);
    this.resolvePropertiesDependencies(instance as object, requestResolutions);

    return instance;
  }

  /**
   * Resolves the dependencies of the constructor of the provided class.
   *
   * @param class_ Constructor to be instantiated.
   * @param requestResolutions Mapping of the Request-scoped resolved instances.
   * @returns Resolved constructor parameters of the provided class.
   * @throws {ResolutionError} Attempted to resolve an invalid provider.
   * @throws {TokenNotRegisteredError} The Token is not registered at the Container.
   */
  private resolveConstructorDependencies<T>(
    class_: AbstractConstructor<T> | Constructor<T>,
    requestResolutions: Map<InjectableToken<T>, T>,
  ): unknown[] {
    const paramTypeDescriptors = Reflect.getMetadata(PARAM_TYPES, class_) as TokenDescriptor[];

    if (!Array.isArray(paramTypeDescriptors)) {
      throw new ResolutionError(`Failed to resolve the dependencies of the class "${class_.name}".`);
    }

    return paramTypeDescriptors.map((descriptor) => this.resolveTokenDescriptor(descriptor, requestResolutions));
  }

  /**
   * Resolves the dependencies of the properties of the provided class or instance.
   *
   * @param classOrInstance Constructor or instance to be resolved.
   * @param requestResolutions Mapping of the Request-scoped resolved instances.
   * @returns Resolved properties of the provided class or instance.
   * @throws {TokenNotRegisteredError} The Token is not registered at the Container.
   * @throws {InvalidProviderError} Attempted to resolve an invalid provider.
   */
  private resolvePropertiesDependencies<T>(
    classOrInstance: object | AbstractConstructor<T> | Constructor<T>,
    requestResolutions: Map<InjectableToken<T>, T>,
  ): void {
    const propTokens = TokenDescriptor.getByTarget(PROP_TOKENS, classOrInstance);

    propTokens.forEach((descriptor, property) => {
      const value = this.resolveTokenDescriptor(descriptor, requestResolutions);

      if (typeof value === "undefined") {
        return;
      }

      Reflect.set(classOrInstance, property, value);
    });
  }

  /**
   * Resolves the provided Factory.
   *
   * @param factory Factory to be resolved.
   * @param inject Injectable Tokens or Token Descriptors to be injected in the resolution of the Factory.
   * @param requestResolutions Mapping of the Request-scoped resolved instances.
   * @returns Resolved factory.
   * @throws {ResolutionError} Attempted to resolve an invalid provider.
   * @throws {TokenNotRegisteredError} The Token is not registered at the Container.
   */
  private resolveFactory<T>(
    factory: Factory<T>,
    inject: (InjectableToken | TokenDescriptor)[],
    requestResolutions: Map<InjectableToken<T>, T>,
  ): T {
    const descriptors = inject.map<TokenDescriptor>((value) =>
      isInjectableToken(value) ? { multiple: false, optional: false, token: value } : value,
    );

    const args = descriptors.map((descriptor) => this.resolveTokenDescriptor(descriptor, requestResolutions));

    return factory(...args);
  }

  /**
   * Resolves the provided Token Descriptor.
   *
   * @param descriptor Token Descriptor to be resolved.
   * @param requestResolutions Mapping of the Request-scoped resolved instances.
   * @returns Resolved Token Descriptor.
   * @throws {ResolutionError} Attempted to resolve an invalid provider.
   * @throws {TokenNotRegisteredError} The Token is not registered at the Container.
   */
  private resolveTokenDescriptor<T>(
    descriptor: TokenDescriptor<T>,
    requestResolutions: Map<InjectableToken<T>, T>,
  ): T | T[] | undefined {
    const { multiple, optional, token } = descriptor;

    if (!this.registry.has(token) && optional) {
      return;
    }

    return multiple ? this.resolveAllTokens(token, requestResolutions) : this.resolveToken(token, requestResolutions);
  }
}
