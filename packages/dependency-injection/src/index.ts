if (Reflect == null || !("getMetadata" in Reflect)) {
  throw new Error("@guarani/di requires a Reflect Metadata polyfill.");
}

// #region Bindings
export { Lifecycle } from "./bindings/lifecycle/lifecycle.enum.ts";
// #endregion

// #region Container
export { DependencyInjectionContainer } from "./container/dependency-injection.container.ts";
// #endregion

// #region Decorators
export { Inject } from "./decorators/inject/inject.decorator.ts";
export { InjectAll } from "./decorators/inject-all/inject-all.decorator.ts";
export { Injectable } from "./decorators/injectable/injectable.decorator.ts";
export { LazyInject } from "./decorators/lazy-inject/lazy-inject.decorator.ts";
export { LazyInjectAll } from "./decorators/lazy-inject-all/lazy-inject-all.decorator.ts";
export { Optional } from "./decorators/optional/optional.decorator.ts";
// #endregion

// #region Errors
export { DependencyInjectionError } from "./errors/dependency-injection.error.ts";
export { ResolutionError } from "./errors/resolution/resolution.error.ts";
export { TokenNotRegisteredError } from "./errors/token-not-registered/token-not-registered.error.ts";
// #endregion

// #region Tokens
export type { InjectableToken } from "./tokens/injectable-token/injectable-token.ts";
// #endregion
