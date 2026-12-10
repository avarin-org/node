import type { InjectableToken } from "../injectable-token/injectable-token.ts";

/**
 * Reflect's Methods used to create a Proxy Handler.
 */
const reflectMethods: (keyof ProxyHandler<object>)[] = [
  "apply",
  "construct",
  "defineProperty",
  "deleteProperty",
  "get",
  "getOwnPropertyDescriptor",
  "getPrototypeOf",
  "has",
  "isExtensible",
  "ownKeys",
  "preventExtensions",
  "set",
  "setPrototypeOf",
];

/**
 * Wrapper class used to delay the resolution of an Injectable Token.
 *
 * This class is used when there is the possibility of circular dependency between two classes.
 *
 * In order to avoid a Runtime Error due to a circular dependency, this class returns a Proxy that acts in lieu of the
 * original Injectable Token.
 */
export class LazyToken<T> {
  /**
   * Wraps a Constructor Injectable Token to delay its resolution.
   *
   * @param wrappedToken Wrapped Injectable Token.
   */
  public constructor(private readonly wrappedToken: () => InjectableToken<T>) {}

  /**
   * Resolves the wrapped Injectable Token.
   *
   * @param resolver Resolver function used to resolve the Injectable Token.
   * @returns Proxy that acts in lieu of the wrapped Injectable Token.
   */
  public resolve(resolver: (lazyToken: InjectableToken<T>) => T): T {
    const callbackResolver = (): T => resolver(this.wrappedToken());
    return new Proxy({}, this.createHandler(callbackResolver)) as T;
  }

  /**
   * Resolves all the instances of the wrapped Injectable Token.
   *
   * @param resolver Resolver function used to resolve the Injectable Token.
   * @returns Proxies that act in lieu of the wrapped Injectable Token instances.
   */
  public resolveAll(resolver: (lazyToken: InjectableToken<T>) => T[]): T[] {
    const callbackResolver = (): T[] => resolver(this.wrappedToken());
    return new Proxy([], this.createHandler(callbackResolver)) as T[];
  }

  /**
   * Returns the String representation of the Lazy Token.
   *
   * @returns String representation of the Lazy Token.
   */
  public toString(): string {
    return `LazyToken(${this.wrappedToken.toString()})`;
  }

  /**
   * Creates a Proxy Handler for the wrapped Injectable Token's Proxy object.
   *
   * @param callbackResolver Callback containing the Injectable Token resolver.
   * @returns Proxy Handler of the wrapped Injectable Token.
   */
  private createHandler<U>(callbackResolver: () => U): ProxyHandler<object> {
    const handler: ProxyHandler<object> = {};

    reflectMethods.forEach((method) => {
      Reflect.set(handler, method, (...args: unknown[]): object =>
        (Reflect[method] as (...args: unknown[]) => object)(callbackResolver(), ...args.slice(1)),
      );
    });

    return handler;
  }
}
