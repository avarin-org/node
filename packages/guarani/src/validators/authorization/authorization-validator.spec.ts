import { Buffer } from "node:buffer";
import qs from "node:querystring";
import { URL } from "node:url";

import { DependencyInjectionContainer, Inject, InjectAll, Injectable } from "@avarin/dependency-injection";
import { Objects } from "@avarin/primitives/objects";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { AuthorizationContext } from "../../contexts/authorization/authorization-context.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import type { DisplayName } from "../../displays/display-name.type.ts";
import { Display } from "../../displays/display.ts";
import type { AuthorizationTicket } from "../../entities/authorization-ticket.ts";
import type { Client } from "../../entities/client.ts";
import type { Session } from "../../entities/session.ts";
import { AccessDeniedError } from "../../errors/access-denied/access-denied.error.ts";
import { InvalidRequestError } from "../../errors/invalid-request/invalid-request.error.ts";
import { InvalidScopeError } from "../../errors/invalid-scope/invalid-scope.error.ts";
import { ScopeHandler } from "../../handlers/scope/scope.handler.ts";
import { HttpRequestMethod } from "../../http/request/http-request-method.enum.ts";
import { HttpRequest } from "../../http/request/http-request.ts";
import { Logger } from "../../loggers/logger.ts";
import type { AuthorizationRequest } from "../../requests/authorization/authorization-request.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import { ResponseMode } from "../../response-modes/response-mode.ts";
import type { ResponseTypeName } from "../../response-types/response-type-name.type.ts";
import { ResponseType } from "../../response-types/response-type.ts";
import type { CookiesSettings } from "../../settings/cookies/cookies-settings.ts";
import { Settings } from "../../settings/settings.ts";
import { addParametersToUrl } from "../../utils/add-parameters-to-url/add-parameters-to-url.ts";
import type { FailedValidationResult, SuccessfulValidationResult } from "../validation-result.type.ts";
import { AuthorizationValidator } from "./authorization-validator.ts";

@Injectable()
class CustomAuthorizationValidator extends AuthorizationValidator {
  public readonly name: ResponseTypeName = "code";
  protected readonly forbiddenResponseModes: ResponseModeName[] = ["fragment"];
  public constructor(
    @Inject(Logger) logger: Logger,
    @Inject(DataAccess) dataAccess: DataAccess,
    @Inject(Settings) settings: Settings,
    @Inject(ScopeHandler) scopeHandler: ScopeHandler,
    @InjectAll(ResponseType) responseTypes: ResponseType[],
    @InjectAll(ResponseMode) responseModes: ResponseMode[],
    @InjectAll(Display) displays: Display[],
  ) {
    super(logger, dataAccess, settings, scopeHandler, responseTypes, responseModes, displays);
  }
}

const invalidScopes: any[] = [undefined, ""];
const invalidMaxAges: any[] = ["", "a", "0x12", "07", "-1", "-0x12", "-07"];

const invalidSessionIds: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  "",
];

const mismatchingClientIds: string[] = ["other_client_id", "id_client"];

describe("Authorization Validator", () => {
  let validator: CustomAuthorizationValidator;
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

  const responseTypeMocks = [
    createMock<ResponseType>({ defaultResponseMode: "query", name: "code" }),
    createMock<ResponseType>({ defaultResponseMode: "fragment", name: "code token" }),
  ];

  const responseModeMocks = [
    createMock<ResponseMode>({ name: "form_post" }),
    createMock<ResponseMode>({ name: "fragment" }),
    createMock<ResponseMode>({ name: "query" }),
  ];

  const displayMocks = [createMock<Display>({ name: "page" }), createMock<Display>({ name: "popup" })];

  const client: Client = createMock<Client>({
    id: "client_id",
    redirectUris: [new URL("https://client.example.com/oidc/callback")],
    responseTypes: ["code"],
    scopes: settingsMock.scopes,
  });

  const tokenClient: Client = createMock<Client>({
    id: "client_id",
    redirectUris: [new URL("https://client.example.com/oidc/callback")],
    responseTypes: ["code token"],
    scopes: settingsMock.scopes,
  });

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(DataAccess).toValue(dataAccessMock);
    container.bind(Settings).toValue(settingsMock);
    container.bind(ScopeHandler).toValue(scopeHandlerMock);
    responseTypeMocks.forEach((responseTypeMock) => container.bind(ResponseType).toValue(responseTypeMock));
    responseModeMocks.forEach((responseModeMock) => container.bind(ResponseMode).toValue(responseModeMock));
    displayMocks.forEach((displayMock) => container.bind(Display).toValue(displayMock));
    container.bind(CustomAuthorizationValidator).toSelf().asSingleton();

    validator = container.resolve(CustomAuthorizationValidator);
  });

  afterEach(() => {
    container.clear();
    vi.resetAllMocks();
  });

  describe("validate()", () => {
    let parameters: AuthorizationRequest;

    const contextFactory = (data: Partial<AuthorizationRequest> = {}): AuthorizationContext => {
      Objects.removeNullishValues<AuthorizationRequest>(Object.assign(parameters, data));

      const responseTypeMock = responseTypeMocks.find(
        (responseTypeMock) => responseTypeMock.name === parameters.response_type,
      )!;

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
        responseMode: responseModeMocks.find(
          (responseModeMock) =>
            responseModeMock.name === (parameters.response_mode ?? responseTypeMock.defaultResponseMode),
        )! as ResponseMode,
        responseType: responseTypeMock as ResponseType,
      } as AuthorizationContext;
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
        response_type: "code",
        scope: "openid foo bar baz",
        state: "client_state",
        ui_locales: "en-US",
      };
    });

    it.each(invalidScopes)(
      'should return a Failed Validation Result when the provided parameter "scope" is invalid.',
      async (scope) => {
        const context = {
          client,
          parameters: { ...parameters, scope },
          redirectUri: new URL(parameters.redirect_uri),
          request: new HttpRequest({
            body: Buffer.from(qs.stringify(Objects.removeNullishValues({ ...parameters, scope }))),
            cookies: {},
            headers: { "content-type": "application/x-www-form-urlencoded" },
            method: HttpRequestMethod.POST,
            url: new URL("https://provider.example.com/oidc/authorization"),
          }),
          responseMode: responseModeMocks.find(
            (responseModeMock) => responseModeMock.name === parameters.response_mode,
          )! as ResponseMode,
          responseType: responseTypeMocks.find(
            (responseTypeMock) => responseTypeMock.name === parameters.response_type,
          )! as ResponseType,
        } as AuthorizationContext;

        const error = new InvalidRequestError('Invalid parameter "scope".');

        await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
          error,
          isValid: false,
        });

        expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
          '[CustomAuthorizationValidator] Invalid parameter "scope"',
          "73f82992-2002-4283-b63e-53c50e8cae6d",
          { client, parameters: { ...parameters, scope } },
          error,
        );
      },
    );

    it("should return a Failed Validation Result when failing to check the requested Scopes.", async () => {
      const context = contextFactory();

      const error = new InvalidScopeError('Unsupported Scope "foo".');

      scopeHandlerMock.checkRequestedScopes.mockThrowOnce(error);

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(scopeHandlerMock.checkRequestedScopes).toHaveBeenCalledExactlyOnceWith(parameters.scope.split(" "));
    });

    it("should return a Failed Validation Result when the Client is not allowed to use the requested Scopes.", async () => {
      const context = contextFactory();

      const error = new AccessDeniedError('The Client is not allowed to request the Scope "foo".');

      scopeHandlerMock.getAllowedScopes.mockThrowOnce(error);

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(scopeHandlerMock.checkRequestedScopes).toHaveBeenCalledExactlyOnceWith(parameters.scope.split(" "));
      expect(scopeHandlerMock.getAllowedScopes).toHaveBeenCalledExactlyOnceWith(client, parameters.scope.split(" "));
    });

    it('should return a Failed Validation Result when the provided parameter "state" is invalid.', async () => {
      const context = contextFactory({ state: "" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Invalid parameter "state".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] Invalid parameter "state"',
        "ef2ba2e4-3845-4741-9212-195d5f423435",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when the provided parameter "nonce" is invalid.', async () => {
      const context = contextFactory({ nonce: "" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Invalid parameter "nonce".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] Invalid parameter "nonce"',
        "29c978fa-715b-4b97-bba2-41da9a8ef260",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when the provided parameter "display" is invalid.', async () => {
      const context = contextFactory({ display: "" as DisplayName });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Invalid parameter "display".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] Invalid parameter "display"',
        "c79671f1-b7b3-42f2-b4fc-f9e1e2c88c5a",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when the provided parameter "display" is unsupported.', async () => {
      const context = contextFactory({ display: "unknown" as DisplayName });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Unsupported Display "unknown".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] Unsupported Display "unknown"',
        "739cd367-963d-4e9c-841b-43647f3520f8",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when the provided parameter "prompt" is invalid.', async () => {
      const context = contextFactory({ prompt: "" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Invalid parameter "prompt".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] Invalid parameter "prompt"',
        "1334c26c-89d2-4595-9355-faf21f340c9d",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when the provided parameter "prompt" is unsupported.', async () => {
      const context = contextFactory({ prompt: "login unknown consent" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Unsupported Prompt "unknown".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] Unsupported Prompt "unknown"',
        "1e94b0f2-ba3d-4bda-80cc-be274446a2c6",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when not requesting the Prompt "none" by itself.', async () => {
      const context = contextFactory({ prompt: "login none" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('The Prompt "none" must be used by itself.');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] The Prompt "none" must be used by itself',
        "c41b5e53-b4fb-4aef-80c4-14b989fc72ae",
        { parameters, prompts: ["login", "none"] },
        error,
      );
    });

    it('should return a Failed Validation Result when requesting the Prompts "create" and "login" together.', async () => {
      const context = contextFactory({ prompt: "create login" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('The Prompts "create" and "login" cannot be used together.');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] The Prompts "create" and "login" cannot be used together',
        "68dc7d50-1ce6-43fd-b96b-98c51427fa00",
        { parameters, prompts: ["create", "login"] },
        error,
      );
    });

    it('should return a Failed Validation Result when requesting the Prompts "create" and "select_account" together.', async () => {
      const context = contextFactory({ prompt: "create select_account" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('The Prompts "create" and "select_account" cannot be used together.');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] The Prompts "create" and "select_account" cannot be used together',
        "68479db2-699b-4995-9b3e-3539bab00be1",
        { parameters, prompts: ["create", "select_account"] },
        error,
      );
    });

    it('should return a Failed Validation Result when requesting the Prompts "login" and "select_account" together.', async () => {
      const context = contextFactory({ prompt: "login select_account" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('The Prompts "login" and "select_account" cannot be used together.');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] The Prompts "login" and "select_account" cannot be used together',
        "4320e86d-d99d-45f4-a93e-48def43ff4b9",
        { parameters, prompts: ["login", "select_account"] },
        error,
      );
    });

    it.each(invalidMaxAges)(
      'should return a Failed Validation Result when the provided parameter "max_age" is invalid.',
      async (maxAge) => {
        const context = contextFactory({ max_age: maxAge });

        scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

        const error = new InvalidRequestError('Invalid parameter "max_age".');

        await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
          error,
          isValid: false,
        });

        expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
          '[CustomAuthorizationValidator] Invalid parameter "max_age"',
          "73706208-2ad3-4568-8801-23289008a6db",
          { parameters },
          error,
        );
      },
    );

    it("should return a Failed Validation Result when the provided Max Age is smaller than the allowed by the Identity Provider.", async () => {
      const context = contextFactory({ max_age: "1" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError(
        "The provided Max Age is smaller than the allowed by the Identity Provider.",
      );

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        "[CustomAuthorizationValidator] The provided Max Age is smaller than the allowed by the Identity Provider",
        "05a81fec-1ffb-4b07-8aa6-342e09b6ae8b",
        { parameters },
        error,
      );
    });

    it("should return a Failed Validation Result when the provided Max Age is smaller than the default allowed by the Identity Provider.", async () => {
      const context = contextFactory({ max_age: "1" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError(
        "The provided Max Age is smaller than the allowed by the Identity Provider.",
      );

      Reflect.deleteProperty(settingsMock, "minimumMaxAge");

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });
      Reflect.set(settingsMock, "minimumMaxAge", 300);

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        "[CustomAuthorizationValidator] The provided Max Age is smaller than the allowed by the Identity Provider",
        "05a81fec-1ffb-4b07-8aa6-342e09b6ae8b",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when the provided parameter "ui_locales" is invalid.', async () => {
      const context = contextFactory({ ui_locales: "" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Invalid parameter "ui_locales".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] Invalid parameter "ui_locales"',
        "57d51d19-e2ba-4e21-a852-17c454985d9d",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when the provided parameter "ui_locales" is unsupported.', async () => {
      const context = contextFactory({ ui_locales: "en-US unknown" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Unsupported UI Locale "unknown".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] Unsupported UI Locale "unknown"',
        "f53991a0-2891-4155-ac41-dec761a4d6ca",
        { parameters },
        error,
      );
    });

    it("should return a Failed Validation Result when the Identity Provider does not support ID Tokens.", async () => {
      const context = contextFactory({ id_token_hint: "id_token_hint" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      settingsMock.idTokenSignatureAlgorithms.length = 0;

      const error = new InvalidRequestError("The Identity Provider does not support ID Tokens.");

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      settingsMock.idTokenSignatureAlgorithms.push("ES256");

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        "[CustomAuthorizationValidator] The Identity Provider does not support ID Tokens",
        "d29a78a7-d4be-46ff-a80e-7d877910110e",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when the provided parameter "id_token_hint" is invalid.', async () => {
      const context = contextFactory({ id_token_hint: "" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Invalid parameter "id_token_hint".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] Invalid parameter "id_token_hint"',
        "85e4ddc3-7d7a-415e-b541-d2390fc95c8a",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when the provided parameter "login_hint" is invalid.', async () => {
      const context = contextFactory({ login_hint: "" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Invalid parameter "login_hint".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] Invalid parameter "login_hint"',
        "e9ced8cc-cf96-4030-b64b-ea8db978e373",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when the provided parameter "acr_values" is invalid.', async () => {
      const context = contextFactory({ acr_values: "" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Invalid parameter "acr_values".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] Invalid parameter "acr_values"',
        "867e564f-2ce6-44b7-86f7-12bf02dd81c4",
        { parameters },
        error,
      );
    });

    it('should return a Failed Validation Result when the provided parameter "acr_values" is unsupported.', async () => {
      const context = contextFactory({ acr_values: "urn:guarani:acr:2fa unknown" });

      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError('Unsupported Authentication Context Class Reference "unknown".');

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[CustomAuthorizationValidator] Unsupported Authentication Context Class Reference "unknown"',
        "7e7b042d-417d-4398-bbd7-0c6bb19898f6",
        { parameters },
        error,
      );
    });

    it.each(invalidSessionIds)(
      "should return a Failed Validation Result when the Session Id in the Cookies is invalid.",
      async (sessionId) => {
        const context = contextFactory();
        context.request.cookies[settingsMock.cookies.session] = sessionId;

        scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

        const error = new InvalidRequestError("Failed to authenticate the Client.");

        await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
          error,
          isValid: false,
        });

        expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
          `[CustomAuthorizationValidator] The Cookie "${settingsMock.cookies.session}" must be a non-empty string`,
          "91c667dc-17f2-4cd8-8810-04b72382d109",
          { cookies: context.request.cookies },
          error,
        );
      },
    );

    it.each(mismatchingClientIds)(
      "should return a Failed Validation Result when the Client Id and the Authorization Ticket's Client Id do not match.",
      async (clientId) => {
        const context = contextFactory();
        context.request.cookies[settingsMock.cookies.session] = "session_id";

        const authorizationTicketClient: Client = createMock<Client>({ id: clientId });

        const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
          client: authorizationTicketClient,
          id: "authorization_ticket_id",
        });

        const session: Session = createMock<Session>({ authorizationTicket, id: "session_id" });

        dataAccessMock.sessionRepository.findById.mockResolvedValueOnce(session);
        scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

        const error = new InvalidRequestError("Invalid Authorization Ticket.");

        await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
          error,
          isValid: false,
        });

        expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
          "[CustomAuthorizationValidator] Invalid Authorization Ticket",
          "2fb222ee-bc9c-4d8f-9d5c-92582e56ec7d",
          { authorization_ticket: authorizationTicket, client, parameters },
          error,
        );

        expect(dataAccessMock.authorizationTicketRepository.remove).toHaveBeenCalledExactlyOnceWith(
          authorizationTicket,
        );
      },
    );

    it("should return a Failed Validation Result when the Authorization Ticket is expired.", async () => {
      const context = contextFactory();
      context.request.cookies[settingsMock.cookies.session] = "session_id";

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        client,
        expiresAt: new Date(Date.now() - 86_400),
        id: "authorization_ticket_id",
      });

      const session: Session = createMock<Session>({ authorizationTicket, id: "session_id" });

      dataAccessMock.sessionRepository.findById.mockResolvedValueOnce(session);
      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError("Expired Authorization Ticket.");

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        "[CustomAuthorizationValidator] Expired Authorization Ticket",
        "b4efe738-033e-4041-9d87-2921f2185276",
        { authorization_ticket: authorizationTicket, client, parameters },
        error,
      );

      expect(dataAccessMock.authorizationTicketRepository.remove).toHaveBeenCalledExactlyOnceWith(authorizationTicket);
    });

    it("should return a Failed Validation Result when the Authorization Request Parameters of the Authorization Ticket do not match the provided Authorization Request Parameters.", async () => {
      const context = contextFactory();
      context.request.cookies[settingsMock.cookies.session] = "session_id";

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        client,
        expiresAt: new Date(Date.now() + 86_400),
        id: "authorization_ticket_id",
        parameters: { ...parameters, nonce: "another_nonce" },
      });

      const session: Session = createMock<Session>({ authorizationTicket, id: "session_id" });

      dataAccessMock.sessionRepository.findById.mockResolvedValueOnce(session);
      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(parameters.scope.split(" "));

      const error = new InvalidRequestError("One or more parameters changed since the initial Authorization Request.");

      await expect(validator.validate(context)).resolves.toStrictEqual<FailedValidationResult>({
        error,
        isValid: false,
      });

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        "[CustomAuthorizationValidator] One or more parameters changed since the initial Authorization Request",
        "80670caa-b8b3-4bd9-84bf-0b4a496c4169",
        { authorization_ticket: authorizationTicket, client, parameters },
        error,
      );

      expect(dataAccessMock.authorizationTicketRepository.remove).toHaveBeenCalledExactlyOnceWith(authorizationTicket);
    });

    it('should return a Successful Validation Result without the "offline_access" Scope if not requested together with the "consent" Prompt.', async () => {
      const context = contextFactory({ prompt: undefined as any });

      const scopes = ["openid", "foo", "bar", "baz", "offline_access"];

      dataAccessMock.sessionRepository.findById.mockResolvedValueOnce(null);
      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(scopes);

      await expect(validator.validate(context)).resolves.toMatchObject<
        SuccessfulValidationResult<AuthorizationContext>
      >({
        context: {
          acrValues: ["urn:guarani:acr:2fa", "urn:guarani:acr:1fa"],
          client,
          display: displayMocks[1]!,
          idTokenHint: "id_token_hint",
          loginHint: "login_hint",
          maxAge: 300,
          nonce: "client_nonce",
          parameters,
          prompts: [],
          redirectUri: client.redirectUris[0]!,
          request: context.request,
          responseMode: responseModeMocks[0]!,
          responseType: responseTypeMocks[0]!,
          scopes: scopes.filter((scope) => scope !== "offline_access"),
          session: null,
          state: "client_state",
          uiLocales: ["en-US"],
        },
        isValid: true,
      });

      expect(loggerMock.debug).toHaveBeenCalledWith(
        '[CustomAuthorizationValidator] Removing "offline_access" scope',
        "72b2b93c-21bb-449c-a032-dfde4ecfd007",
        { prompts: [], response_type: responseTypeMocks[0]!.name, scopes },
      );
    });

    it('should return a Successful Validation Result without the "offline_access" Scope if not requested together with the Response Type "code".', async () => {
      const context = contextFactory({ response_type: "code token" });

      context.request.cookies[settingsMock.cookies.session] = "session_id";
      context.client = tokenClient;

      const scopes = ["openid", "foo", "bar", "baz", "offline_access"];

      dataAccessMock.sessionRepository.findById.mockResolvedValueOnce(null);
      scopeHandlerMock.getAllowedScopes.mockReturnValueOnce(scopes);

      await expect(validator.validate(context)).resolves.toMatchObject<
        SuccessfulValidationResult<AuthorizationContext>
      >({
        context: {
          acrValues: ["urn:guarani:acr:2fa", "urn:guarani:acr:1fa"],
          client: tokenClient,
          display: displayMocks[1]!,
          idTokenHint: "id_token_hint",
          loginHint: "login_hint",
          maxAge: 300,
          nonce: "client_nonce",
          parameters,
          prompts: ["consent"],
          redirectUri: client.redirectUris[0]!,
          request: context.request,
          responseMode: responseModeMocks[0]!,
          responseType: responseTypeMocks[1]!,
          scopes: scopes.filter((scope) => scope !== "offline_access"),
          session: null,
          state: "client_state",
          uiLocales: ["en-US"],
        },
        isValid: true,
      });

      expect(loggerMock.debug).toHaveBeenCalledWith(
        '[CustomAuthorizationValidator] Removing "offline_access" scope',
        "72b2b93c-21bb-449c-a032-dfde4ecfd007",
        { prompts: ["consent"], response_type: responseTypeMocks[1]!.name, scopes },
      );
    });

    it("should return a Successful Validation Result with default values for parameters not provided.", async () => {
      const context = contextFactory({
        acr_values: undefined as any,
        display: undefined as any,
        id_token_hint: undefined as any,
        login_hint: undefined as any,
        max_age: undefined as any,
        nonce: undefined as any,
        prompt: undefined as any,
        response_mode: undefined as any,
        state: undefined as any,
        ui_locales: undefined as any,
      });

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
        SuccessfulValidationResult<AuthorizationContext>
      >({
        context: {
          acrValues: [],
          client,
          display: displayMocks[0]!,
          idTokenHint: null,
          loginHint: null,
          maxAge: null,
          nonce: null,
          parameters,
          prompts: [],
          redirectUri: client.redirectUris[0]!,
          request: context.request,
          responseMode: responseModeMocks[2]!,
          responseType: responseTypeMocks[0]!,
          scopes: parameters.scope.split(" "),
          session,
          state: null,
          uiLocales: [],
        },
        isValid: true,
      });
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
        SuccessfulValidationResult<AuthorizationContext>
      >({
        context: {
          acrValues: ["urn:guarani:acr:2fa", "urn:guarani:acr:1fa"],
          client,
          display: displayMocks[1]!,
          idTokenHint: "id_token_hint",
          loginHint: "login_hint",
          maxAge: 300,
          nonce: "client_nonce",
          parameters,
          prompts: ["consent"],
          redirectUri: client.redirectUris[0]!,
          request: context.request,
          responseMode: responseModeMocks[0]!,
          responseType: responseTypeMocks[0]!,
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
