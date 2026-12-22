import {
  DependencyInjectionContainer,
  isClassProvider,
  isFactoryProvider,
  isTokenProvider,
  isValueProvider,
} from "@avarin/dependency-injection";
import type { InjectableToken, Provider } from "@avarin/dependency-injection";
import { Functions } from "@avarin/primitives/functions";
import { Strings } from "@avarin/primitives/strings";
import type { AbstractConstructor, Constructor } from "@avarin/primitives/types";

import { IdentityProvider } from "../http/identity-provider.ts";
import { ConsoleLogger } from "../loggers/console/console.logger.ts";
import { Logger } from "../loggers/logger.ts";
import type { IdentityProviderFactoryEntry } from "./identity-provider-factory.entry.ts";

/**
 * Factory used to configure and to instantiate an Identity Provider.
 */
export class IdentityProviderFactory {
  /**
   * Dependency Injection Container of the Identity Provider.
   */
  public readonly container: DependencyInjectionContainer = new DependencyInjectionContainer();

  /**
   * Instantiates a new Identity Provider Factory.
   */
  public constructor() {
    this.container.bind(DependencyInjectionContainer).toSelf().asSingleton();

    this.addDefaultEntries();
  }

  /**
   * Adds the provided Logger to the Identity Provider.
   *
   * @param logger Logger to be added.
   * @returns Identity Provider Factory.
   * @throws {TypeError} The provided Logger is invalid.
   */
  public addLogger(logger: IdentityProviderFactoryEntry<Logger>): this {
    this.container.delete(Logger);
    this.addContainerProvider(Logger, this.createProviderFromEntry(logger));
    return this;
  }

  /**
   * Adds the provided Provider under the provided Token to the Identity Provider.
   *
   * @param token Token of the Provider.
   * @param provider Provider to be added.
   * @returns Identity Provider Factory.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public add<T>(token: InjectableToken<T>, provider?: Provider<T>): this {
    this.container.delete(token);
    this.addContainerProvider(token, provider);
    return this;
  }

  /**
   * Creates a new Identity Provider instance.
   *
   * @param provider Identity Provider Constructor.
   * @returns Instance of the provided Identity Provider;
   */
  public create<T extends IdentityProvider>(provider?: Constructor<T>): T {
    this.container.delete(IdentityProvider);

    this.container
      .bind(IdentityProvider)
      .toClass(provider ?? IdentityProvider)
      .asSingleton();

    return this.container.resolve(IdentityProvider) as T;
  }

  /**
   * Adds the provided Provider under the provided Token to the Identity Provider.
   *
   * @param token Token of the Provider.
   * @param provider Provider to be added.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  private addContainerProvider<T>(token: InjectableToken<T>, provider?: Provider<T>): void {
    if (!Strings.isNonEmpty(token) && typeof token !== "symbol" && !Functions.isClass(token)) {
      throw new TypeError("The provided Token is invalid.");
    }

    const binding = this.container.bind(token);

    switch (true) {
      case typeof provider === "undefined": {
        if (!Functions.isClass(token)) {
          throw new TypeError(`The Token "${String(token)}" is not a valid class.`);
        }

        binding.toSelf().asSingleton();
        break;
      }

      case isClassProvider<T>(provider): {
        if (
          Functions.isClass(token) &&
          (token === provider.useClass || !this.inherits(provider.useClass.prototype, token))
        ) {
          throw new TypeError(`The class "${provider.useClass.name}" does not inherit from the Token "${token.name}".`);
        }

        binding.toClass(provider.useClass).asSingleton();
        break;
      }

      case isFactoryProvider<T>(provider): {
        binding.toFactory(provider.useFactory, provider.inject);
        break;
      }

      case isTokenProvider<T>(provider): {
        binding.toToken(provider.useToken).asSingleton();
        break;
      }

      case isValueProvider<T>(provider): {
        if (Functions.isClass(token) && !this.inherits(provider.useValue, token)) {
          throw new TypeError(
            `The object "${provider.useValue?.constructor?.name}" does not inherit from the Token "${token.name}".`,
          );
        }

        binding.toValue(provider.useValue);
        break;
      }

      // No default
    }
  }

  /**
   * Adds the Default Entries for the necessary dependencies of the Identity Provider where an out-of-the-box
   * implementation is provided.
   */
  private addDefaultEntries(): void {
    this.container.bind(Logger).toClass(ConsoleLogger).asSingleton();
  }

  private createProviderFromEntry<T>(entry: IdentityProviderFactoryEntry<T>): Provider<T> {
    switch (true) {
      case isFactoryProvider<T>(entry): {
        return entry;
      }

      case Functions.isClass(entry): {
        return { useClass: entry };
      }

      default: {
        return { useValue: entry };
      }
    }
  }

  private inherits<T>(entry: T, token: AbstractConstructor<T> | Constructor<T>): boolean {
    return entry === token || entry instanceof token;
  }
}
