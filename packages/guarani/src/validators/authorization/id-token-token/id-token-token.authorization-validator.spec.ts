import { Buffer } from "node:buffer";
import { URL } from "node:url";

import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { Objects } from "@avarin/primitives/objects";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { IdTokenTokenAuthorizationContext } from "../../../contexts/authorization/id-token-token/id-token-token.authorization-context.ts";
import { DataAccess } from "../../../data-access/data-access.ts";
import { Display } from "../../../displays/display.ts";
import type { AuthorizationTicket } from "../../../entities/authorization-ticket.ts";
import type { Client } from "../../../entities/client.ts";
import type { Session } from "../../../entities/session.ts";
import { InvalidRequestError } from "../../../errors/invalid-request/invalid-request.error.ts";
import { ScopeHandler } from "../../../handlers/scope/scope.handler.ts";
import { HttpRequestMethod } from "../../../http/request/http-request-method.enum.ts";
import { HttpRequest } from "../../../http/request/http-request.ts";
import { Logger } from "../../../loggers/logger.ts";
import type { IdTokenTokenAuthorizationRequest } from "../../../requests/authorization/id-token-token/id-token-token.authorization-request.ts";
import type { ResponseModeName } from "../../../response-modes/response-mode-name.type.ts";
import { ResponseMode } from "../../../response-modes/response-mode.ts";
import type { ResponseTypeName } from "../../../response-types/response-type-name.type.ts";
import { ResponseType } from "../../../response-types/response-type.ts";
import type { CookiesSettings } from "../../../settings/cookies/cookies-settings.ts";
import { Settings } from "../../../settings/settings.ts";
import { addParametersToUrl } from "../../../utils/add-parameters-to-url/add-parameters-to-url.ts";
import type { FailedValidationResult, SuccessfulValidationResult } from "../../validation-result.type.ts";
import { AuthorizationValidator } from "../authorization-validator.ts";
import { IdTokenTokenAuthorizationValidator } from "./id-token-token.authorization-validator.ts";

const invalidNonces: any[] = [undefined, ""];

describe("ID Token & Token Authorization Validator", () => {
  let validator: IdTokenTokenAuthorizationValidator;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();
  const dataAccessMock = createMock<DataAccess>();

  const settingsMock = createMock<Settings>({
    acrValues: ["urn:guarani:acr:1fa", "urn:guarani:acr:2fa"],
    cookies: createMock<CookiesSettings>({ session: "_session" }),
    idTokenSignatureAlgorithms: ["ES256"],
    minimumMaxAge: 300,
    scopes: ["openid", "foo", "bar", "baz", "qux"],
    uiLocales: ["en-US"],
  });

  const scopeHandlerMock = createMock<ScopeHandler>();
  const responseTypeMock = createMock<ResponseType>({ defaultResponseMode: "fragment", name: "id_token token" });
  const responseModeMock = createMock<ResponseMode>({ name: "form_post" });
  const displayMock = createMock<Display>({ name: "popup" });

  const client: Client = createMock<Client>({
    id: "client_id",
    redirectUris: [new URL("https://client.example.com/oidc/callback")],
    responseTypes: ["id_token token"],
    scopes: settingsMock.scopes,
  });

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(DataAccess).toValue(dataAccessMock);
    container.bind(Settings).toValue(settingsMock);
    container.bind(ScopeHandler).toValue(scopeHandlerMock);
    container.bind(ResponseType).toValue(responseTypeMock);
    container.bind(ResponseMode).toValue(responseModeMock);
    container.bind(Display).toValue(displayMock);
    container.bind(IdTokenTokenAuthorizationValidator).toSelf().asSingleton();

    validator = container.resolve(IdTokenTokenAuthorizationValidator);
  });

  afterEach(() => {
    container.clear();
    vi.resetAllMocks();
  });

  describe("name", () => {
    it('should have "id_token token" as its value.', () => {
      expect(validator.name).toBe<ResponseTypeName>("id_token token");
    });
  });

  describe("forbiddenResponseModes", () => {
    it('should have ["query"] as its value.', () => {
      expect(validator["forbiddenResponseModes"]).toStrictEqual<ResponseModeName[]>(["query"]);
    });
  });

  describe("constructor", () => {
    it("should be an instance of the Authorization Validator.", () => {
      expect(Object.getPrototypeOf(IdTokenTokenAuthorizationValidator)).toBe(AuthorizationValidator);
    });
  });

  describe("validate()", () => {
    let parameters: IdTokenTokenAuthorizationRequest;

    const contextFactory = (data: Partial<IdTokenTokenAuthorizationRequest> = {}): IdTokenTokenAuthorizationContext => {
      Objects.removeNullishValues<IdTokenTokenAuthorizationRequest>(Object.assign(parameters, data));

      return {
        client,
        parameters,
        redirectUri: new URL(parameters.redirect_uri),
        request: new HttpRequest({
          body: Buffer.alloc(0),
          cookies: {},
          headers: {},
          method: HttpRequestMethod.GET,
          url: addParametersToUrl("https://provider.example.com/oidc/authorization", parameters, "search"),
        }),
        responseMode: responseModeMock as ResponseMode,
        responseType: responseTypeMock as ResponseType,
      } as IdTokenTokenAuthorizationContext;
    };

    beforeEach(() => {
      parameters = {
        acr_values: "urn:guarani:acr:2fa urn:guarani:acr:1fa",
        client_id: "client_id",
        display: "popup",
        id_token_hint: "id_token_hint",
        login_hint: "login_hint",
        max_age: "300",
        nonce: "client_nonce",
        prompt: "consent",
        redirect_uri: "https://client.example.com/oidc/callback",
        response_mode: "form_post",
        response_type: "id_token token",
        scope: "openid foo bar baz",
        state: "client_state",
        ui_locales: "en-US",
      };
    });

    it('should return a Failed Validation Result when the provied parameter "scope" is missing the Scope "openid".', async () => {
      const context = contextFactory({ scope: "foo bar baz" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Missing required Scope "openid".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[IdTokenTokenAuthorizationValidator] Missing required Scope "openid"',
        "decd0878-ba7e-4bb3-a44a-b400d00a85ad",
        { client, parameters },
        error,
      );
    });

    it.each(invalidNonces)(
      'should return a Failed Validation Result when the provied parameter "nonce" is invalid.',
      async (nonce) => {
        const context = contextFactory({ nonce });

        scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

        const error = new InvalidRequestError('Invalid parameter "nonce".');

        await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
          error,
          isValid: false,
        });

        expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
          '[IdTokenTokenAuthorizationValidator] Invalid parameter "nonce"',
          "feba356d-1666-4803-b016-528e439582cd",
          { parameters },
          error,
        );
      },
    );

    it("should return a Successful Validation Result.", async () => {
      const context = contextFactory();
      context.request.cookies[settingsMock.cookies.session] = "session_id";

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        client,
        expiresAt: new Date(Date.now() + 86_400),
        id: "authorization_ticket_id",
        parameters,
      });

      const session: Session = createMock<Session>({ authorizationTicket, id: "session_id" });

      dataAccessMock.sessionRepository.findById.mockResolvedValueOnce(session);
      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      await expect(validator.validate(context)).resolves.toMatchObject<
        SuccessfulValidationResult<IdTokenTokenAuthorizationContext>
      >({
        context: {
          acrValues: ["urn:guarani:acr:2fa", "urn:guarani:acr:1fa"],
          client,
          display: displayMock,
          idTokenHint: "id_token_hint",
          loginHint: "login_hint",
          maxAge: 300,
          nonce: "client_nonce",
          parameters,
          prompts: ["consent"],
          redirectUri: client.redirectUris[0]!,
          request: context.request,
          responseMode: responseModeMock,
          responseType: responseTypeMock,
          scopes: parameters.scope.split(" "),
          session,
          state: "client_state",
          uiLocales: ["en-US"],
        },
        isValid: true,
      });
    });
  });
});
