if (Reflect == null || !("getMetadata" in Reflect)) {
  throw new Error("@avarin/dependency-injection requires a Reflect Metadata polyfill.");
}

// #region Bindings
export { Binding } from "./bindings/binding/binding.ts";
export { Lifecycle } from "./bindings/lifecycle/lifecycle.enum.ts";
export { LifecycleBinding } from "./bindings/lifecycle/lifecycle.binding.ts";
export { ProviderBinding } from "./bindings/provider/provider.ts";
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

// #region Metadata
export { TokenDescriptor } from "./metadata/token-descriptor/token-descriptor.ts";
// #endregion

// #region Providers
export type { ClassProvider } from "./providers/class/class.provider.ts";
export { isClassProvider } from "./providers/class/class.provider.ts";
export type { Factory, FactoryProvider } from "./providers/factory/factory.provider.ts";
export { isFactoryProvider } from "./providers/factory/factory.provider.ts";
export type { TokenProvider } from "./providers/token/token.provider.ts";
export { isTokenProvider } from "./providers/token/token.provider.ts";
export type { ValueProvider } from "./providers/value/value.provider.ts";
export { isValueProvider } from "./providers/value/value.provider.ts";
export type { Provider, ProviderType } from "./providers/provider.ts";
export { isProvider } from "./providers/provider.ts";
// #endregion

// #region Tokens
export type { InjectableToken } from "./tokens/injectable-token/injectable-token.ts";
export { LazyToken } from "./tokens/lazy-token/lazy-token.ts";
// #endregion
