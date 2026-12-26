import { Buffer } from "node:buffer";
import { URL } from "node:url";

import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { Objects } from "@avarin/primitives/objects";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";

import type { CodeTokenAuthorizationContext } from "../../../contexts/authorization/code-token/code-token.authorization-context.ts";
import { DataAccess } from "../../../data-access/data-access.ts";
import { Display } from "../../../displays/display.ts";
import type { AuthorizationTicket } from "../../../entities/authorization-ticket.ts";
import type { Client } from "../../../entities/client.ts";
import type { Session } from "../../../entities/session.ts";
import { IdentityProviderError } from "../../../errors/identity-provider.error.ts";
import { InvalidRequestError } from "../../../errors/invalid-request/invalid-request.error.ts";
import { ScopeHandler } from "../../../handlers/scope/scope.handler.ts";
import { HttpRequestMethod } from "../../../http/request/http-request-method.enum.ts";
import { HttpRequest } from "../../../http/request/http-request.ts";
import { Logger } from "../../../loggers/logger.ts";
import type { PKCEName } from "../../../pkces/pkce-name.type.ts";
import { PKCE } from "../../../pkces/pkce.ts";
import type { CodeTokenAuthorizationRequest } from "../../../requests/authorization/code-token/code-token.authorization-request.ts";
import type { ResponseModeName } from "../../../response-modes/response-mode-name.type.ts";
import { ResponseMode } from "../../../response-modes/response-mode.ts";
import type { ResponseTypeName } from "../../../response-types/response-type-name.type.ts";
import { ResponseType } from "../../../response-types/response-type.ts";
import type { CookiesSettings } from "../../../settings/cookies/cookies-settings.ts";
import { Settings } from "../../../settings/settings.ts";
import { addParametersToUrl } from "../../../utils/add-parameters-to-url/add-parameters-to-url.ts";
import type { FailedValidationResult, SuccessfulValidationResult } from "../../validation-result.type.ts";
import { AuthorizationValidator } from "../authorization-validator.ts";
import { CodeTokenAuthorizationValidator } from "./code-token.authorization-validator.ts";

const invalidCodeChallenges: any[] = [undefined, ""];

describe("Code & Token Authorization Validator", () => {
  let validator: CodeTokenAuthorizationValidator;
  const container = new DependencyInjectionContainer();

  let superValidateSpy: MockInstance<AuthorizationValidator["validate"]>;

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

  const responseTypeMock = createMock<ResponseType>({ defaultResponseMode: "fragment", name: "code token" });
  const responseModeMock = createMock<ResponseMode>({ name: "form_post" });
  const displayMock = createMock<Display>({ name: "popup" });
  const pkceMock = createMock<PKCE>({ name: "S256" });

  const client: Client = createMock<Client>({
    id: "client_id",
    redirectUris: [new URL("https://client.example.com/oidc/callback")],
    responseTypes: ["code token"],
    scopes: settingsMock.scopes,
  });

  beforeEach(() => {
    superValidateSpy = vi.spyOn(AuthorizationValidator.prototype, "validate");

    container.bind(Logger).toValue(loggerMock);
    container.bind(DataAccess).toValue(dataAccessMock);
    container.bind(Settings).toValue(settingsMock);
    container.bind(ScopeHandler).toValue(scopeHandlerMock);
    container.bind(ResponseType).toValue(responseTypeMock);
    container.bind(ResponseMode).toValue(responseModeMock);
    container.bind(Display).toValue(displayMock);
    container.bind(PKCE).toValue(pkceMock);
    container.bind(CodeTokenAuthorizationValidator).toSelf().asSingleton();

    validator = container.resolve(CodeTokenAuthorizationValidator);
  });

  afterEach(() => {
    container.clear();

    vi.resetAllMocks();
    vi.restoreAllMocks();
  });

  describe("name", () => {
    it('should have "code token" as its value.', () => {
      expect(validator.name).toBe<ResponseTypeName>("code token");
    });
  });

  describe("forbiddenResponseModes", () => {
    it('should have ["query"] as its value.', () => {
      expect(validator["forbiddenResponseModes"]).toStrictEqual<ResponseModeName[]>(["query"]);
    });
  });

  describe("constructor", () => {
    it("should be an instance of the Authorization Validator.", () => {
      expect(Object.getPrototypeOf(CodeTokenAuthorizationValidator)).toBe(AuthorizationValidator);
    });
  });

  describe("validate()", () => {
    let parameters: CodeTokenAuthorizationRequest;

    const contextFactory = (data: Partial<CodeTokenAuthorizationRequest> = {}): CodeTokenAuthorizationContext => {
      Objects.removeNullishValues<CodeTokenAuthorizationRequest>(Object.assign(parameters, data));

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
      } as CodeTokenAuthorizationContext;
    };

    beforeEach(() => {
      parameters = {
        acr_values: "urn:guarani:acr:2fa urn:guarani:acr:1fa",
        client_id: "client_id",
        code_challenge: "qoJXAtQ-gjzfDmoMrHt1a2AFVe1Tn3-HX0VC2_UtezA",
        code_challenge_method: "S256",
        display: "popup",
        id_token_hint: "id_token_hint",
        login_hint: "login_hint",
        max_age: "300",
        nonce: "client_nonce",
        prompt: "consent",
        redirect_uri: "https://client.example.com/oidc/callback",
        response_mode: "form_post",
        response_type: "code token",
        scope: "openid foo bar baz",
        state: "client_state",
        ui_locales: "en-US",
      };
    });

    it("should return a Failed Validation Result when the AuthorizationValidator's result is not valid.", async () => {
      const context = contextFactory();

      const error = new IdentityProviderError("identity_provider_error", "Identity Provider Error.");
      superValidateSpy.mockResolvedValueOnce({ error, isValid: false });

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });
    });

    it.each(invalidCodeChallenges)(
      'should return a Failed Validation Result when the provided parameter "code_challenge" is invalid.',
      async (codeChallenge) => {
        const context = contextFactory({ code_challenge: codeChallenge });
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

        const error = new InvalidRequestError('Invalid parameter "code_challenge".');

        await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
          error,
          isValid: false,
        });

        expect(superValidateSpy).toHaveBeenCalledExactlyOnceWith(context);

        expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
          '[CodeTokenAuthorizationValidator] Invalid parameter "code_challenge"',
          "592795d1-a515-4678-bc22-f67af8b48e5c",
          { parameters },
          error,
        );
      },
    );

    it('should return a Failed Validation Result when the provided parameter "code_challenge_method" is invalid.', async () => {
      const context = contextFactory({ code_challenge_method: "" as PKCEName });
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

      const error = new InvalidRequestError('Invalid parameter "code_challenge_method".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(superValidateSpy).toHaveBeenCalledExactlyOnceWith(context);

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CodeTokenAuthorizationValidator] Invalid parameter "code_challenge_method"',
        "636cfb68-5d28-425d-b93e-d7065f46f10a",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when the provided parameter "code_challenge_method" is unsupported.', async () => {
      const context = contextFactory({ code_challenge_method: "unknown" as PKCEName });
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

      const error = new InvalidRequestError('Unsupported Code Challenge Method "unknown".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(superValidateSpy).toHaveBeenCalledExactlyOnceWith(context);

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CodeTokenAuthorizationValidator] Unsupported Code Challenge Method "unknown"',
        "8bcbcb76-f177-4cc5-89f9-fed0d15efe79",
        { parameters },
        error,
      );
    });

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
        SuccessfulValidationResult<CodeTokenAuthorizationContext>
      >({
        context: {
          acrValues: ["urn:guarani:acr:2fa", "urn:guarani:acr:1fa"],
          client,
          codeChallenge: "qoJXAtQ-gjzfDmoMrHt1a2AFVe1Tn3-HX0VC2_UtezA",
          codeChallengeMethod: pkceMock,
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

    it("should return a Successful Validation Result with the default PKCE.", async () => {
      const context = contextFactory({ code_challenge_method: undefined as any });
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
        SuccessfulValidationResult<CodeTokenAuthorizationContext>
      >({
        context: {
          acrValues: ["urn:guarani:acr:2fa", "urn:guarani:acr:1fa"],
          client,
          codeChallenge: "qoJXAtQ-gjzfDmoMrHt1a2AFVe1Tn3-HX0VC2_UtezA",
          codeChallengeMethod: pkceMock,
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
