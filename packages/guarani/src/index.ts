if (Reflect == null || !("getMetadata" in Reflect)) {
  throw new Error("@avarin/guarani requires a Reflect Metadata polyfill.");
}

// #region Endpoints
export type { EndpointName } from "./endpoints/endpoint-name.type.ts";
export { Endpoint } from "./endpoints/endpoint.ts";
// #endregion

// #region Errors
export type { ErrorCode } from "./errors/error-code.type.ts";
export type { IdentityProviderErrorOptions } from "./errors/identity-provider.error.options.ts";
export { IdentityProviderError } from "./errors/identity-provider.error.ts";
export { InvalidRequestError } from "./errors/invalid-request/invalid-request.error.ts";
export { MethodNotAllowedError } from "./errors/method-not-allowed/method-not-allowed.error.ts";
export { NotFoundError } from "./errors/not-found/not-found.error.ts";
export { ServerErrorError } from "./errors/server-error/server-error.error.ts";
export { UnsupportedMediaTypeError } from "./errors/unsupported-media-type/unsupported-media-type.error.ts";
// #endregion

// #region Factory
export type { IdentityProviderFactoryEntry } from "./factory/identity-provider-factory.entry.ts";
export { IdentityProviderFactory } from "./factory/identity-provider.factory.ts";
// #endregion

// #region Http
export { IdentityProvider } from "./http/identity-provider.ts";
export { HttpRequestMethod } from "./http/request/http-request-method.enum.ts";
export type { HttpRequestParameters } from "./http/request/http-request.parameters.ts";
export { HttpRequest } from "./http/request/http-request.ts";
export { HttpResponseStatus } from "./http/response/http-response-status.enum.ts";
export { HttpResponse } from "./http/response/http-response.ts";
export type { HttpRouteHandler } from "./http/route/http-route.handler.ts";
export type { HttpRoute } from "./http/route/http-route.ts";
// #endregion

// #region Loggers
export { ConsoleLogger } from "./loggers/console/console.logger.ts";
export { LoggerLevel } from "./loggers/logger-level.enum.ts";
export { LOGGER_LEVEL } from "./loggers/logger-level.token.ts";
export { Logger } from "./loggers/logger.ts";
// #endregion

// #region Responses
export type { ErrorResponse } from "./responses/error/error-response.ts";
// #endregion

// #region Utilities
export { asIdentityProviderError } from "./utils/as-identity-provider-error/as-identity-provider-error.ts";
// #endregion
