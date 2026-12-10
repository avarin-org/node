import { Functions } from "@avarin/primitives/functions";
import type { AbstractConstructor, Constructor } from "@avarin/primitives/types";

import type { TokenDescriptor } from "../../metadata/token-descriptor/token-descriptor.ts";
import type { Factory } from "../../providers/factory/factory.provider.ts";
import type { InjectableToken } from "../../tokens/injectable-token/injectable-token.ts";
import type { Binding } from "../binding/binding.ts";
import { LifecycleBinding } from "../lifecycle/lifecycle.binding.ts";

/**
 * Binding Configuration used to define the Provider of the Token.
 */
export class ProviderBinding<T> {
  /**
   * Instantiates a wrapper to define the Provider of the Binding.
   *
   * @param binding Binding to be configured.
   */
  public constructor(private readonly binding: Binding<T>) {}

  /**
   * Binds a class constructor to the Token.
   *
   * @param target Class constructor to be bound to the Token.
   * @returns Lifecycle Binding.
   */
  public toClass(target: AbstractConstructor<T> | Constructor<T>): LifecycleBinding<T> {
    this.binding.provider = { useClass: target };
    return new LifecycleBinding(this.binding);
  }

  /**
   * Binds a factory to the Token.
   *
   * @param factory Factory to be bound to the Token.
   * @param tokens Injectable Tokens to be injected into the Factory during resolution.
   */
  public toFactory(factory: Factory<T>, tokens: (TokenDescriptor | InjectableToken)[]): void {
    this.binding.provider = { inject: tokens, useFactory: factory };
  }

  /**
   * Defines an alias to the Token.
   *
   * @param token Token to be aliased.
   * @returns Lifecycle Binding.
   */
  public toToken(token: InjectableToken<T>): LifecycleBinding<T> {
    this.binding.provider = { useToken: token };
    return new LifecycleBinding(this.binding);
  }

  /**
   * Binds a value to the Token.
   *
   * @param value Value to be bound to the Token.
   */
  public toValue(value: T): void {
    this.binding.provider = { useValue: value };
  }

  /**
   * Binds a Constructor Token to itself.
   *
   * @returns Lifecycle Binding.
   */
  public toSelf(): LifecycleBinding<T> {
    if (!Functions.isClass(this.binding.token)) {
      throw new TypeError(`The Token "${this.binding.token.toString()}" is not a valid Constructor.`);
    }

    return this.toClass(this.binding.token);
  }
}
