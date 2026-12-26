import { Buffer } from "node:buffer";
import qs from "node:querystring";
import { URL } from "node:url";

import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { Objects } from "@avarin/primitives/objects";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DataAccess } from "../../data-access/data-access.ts";
import type { Display } from "../../displays/display.ts";
import type { AuthorizationTicket } from "../../entities/authorization-ticket.ts";
import type { Client } from "../../entities/client.ts";
import type { Login } from "../../entities/login.ts";
import type { Session } from "../../entities/session.ts";
import { AccessDeniedError } from "../../errors/access-denied/access-denied.error.ts";
import { IdentityProviderError } from "../../errors/identity-provider.error.ts";
import { InvalidClientError } from "../../errors/invalid-client/invalid-client.error.ts";
import { InvalidRequestError } from "../../errors/invalid-request/invalid-request.error.ts";
import { LoginRequiredError } from "../../errors/login-required/login-required.error.ts";
import { UnauthorizedClientError } from "../../errors/unauthorized-client/unauthorized-client.error.ts";
import { UnsupportedResponseTypeError } from "../../errors/unsupported-response-type/unsupported-response-type.error.ts";
import { IdTokenHandler } from "../../handlers/id-token/id-token.handler.ts";
import { HttpRequestMethod } from "../../http/request/http-request-method.enum.ts";
import { HttpRequest } from "../../http/request/http-request.ts";
import { HttpResponseStatus } from "../../http/response/http-response-status.enum.ts";
import { HttpResponse } from "../../http/response/http-response.ts";
import type { HttpRoute } from "../../http/route/http-route.ts";
import { Logger } from "../../loggers/logger.ts";
import type { AuthorizationRequest } from "../../requests/authorization/authorization-request.ts";
import { ResponseMode } from "../../response-modes/response-mode.ts";
import { ResponseType } from "../../response-types/response-type.ts";
import type { CookiesSettings } from "../../settings/cookies/cookies-settings.ts";
import type { InteractionsSettings } from "../../settings/interactions/interactions-settings.ts";
import { Settings } from "../../settings/settings.ts";
import { addParametersToUrl } from "../../utils/add-parameters-to-url/add-parameters-to-url.ts";
import { AuthorizationValidator } from "../../validators/authorization/authorization-validator.ts";
import { AuthorizationEndpoint } from "./authorization.endpoint.ts";

const invalidClientIds: any[] = [undefined, ""];
const invalidRedirectUris: any[] = [undefined, "", "a"];
const invalidResponseTypes: any[] = [undefined, ""];

const expiredLoginPromptAndInteractions: any[] = [
  ["create", ["create"]],
  ["select_account", ["select_account"]],
  ["login", ["login"]],
  [undefined, []],
];

const loginExpirationDates: any[] = [null, new Date(Date.now() + 86_400_000)];

const ancientLoginPromptAndInteractionsAndLoginExpirationDates: any[] = loginExpirationDates.flatMap((expiresAt) =>
  expiredLoginPromptAndInteractions.map((x) => [...x, expiresAt]),
);

describe("Authorization Endpoint", () => {
  let endpoint: AuthorizationEndpoint;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();
  const dataAccessMock = createMock<DataAccess>();

  const settingsMock = createMock<Settings>({
    cookies: createMock<CookiesSettings>({ session: "session" }),
    enableAuthorizationResponseIssuerIdentifier: false,
    interactions: createMock<InteractionsSettings>({
      accountSelectionUrl: new URL("https://provider.example.com/oidc/account-selection"),
      consentUrl: new URL("https://provider.example.com/oidc/consent"),
      errorUrl: new URL("https://provider.example.com/oidc/error"),
      loginUrl: new URL("https://provider.example.com/oidc/login"),
      registrationUrl: new URL("https://provider.example.com/oidc/registration"),
    }),
    issuer: new URL("https://provider.example.com"),
  });

  const idTokenHandlerMock = createMock<IdTokenHandler>();
  const validatorMock = createMock<AuthorizationValidator>({ name: "id_token" });

  const responseTypeMock = createMock<ResponseType>({
    defaultResponseMode: "fragment",
    forbiddenResponseModes: ["query"],
    name: "id_token",
  });

  const responseModeMocks = [
    createMock<ResponseMode>({ name: "fragment" }),
    createMock<ResponseMode>({ name: "query" }),
  ];

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(DataAccess).toValue(dataAccessMock);
    container.bind(Settings).toValue(settingsMock);
    container.bind(IdTokenHandler).toValue(idTokenHandlerMock);
    container.bind(AuthorizationValidator).toValue(validatorMock);
    container.bind(ResponseType).toValue(responseTypeMock);
    responseModeMocks.forEach((responseModeMock) => container.bind(ResponseMode).toValue(responseModeMock));
    container.bind(AuthorizationEndpoint).toSelf().asSingleton();

    endpoint = container.resolve(AuthorizationEndpoint);
  });

  afterEach(() => {
    container.clear();
    vi.resetAllMocks();
  });

  describe("name", () => {
    it('should have "authorization" as its value.', () => {
      expect(endpoint.name).toBe("authorization");
    });
  });

  describe("path", () => {
    it('should have "/oidc/authorization" as its value.', () => {
      expect(endpoint.path).toBe("/oidc/authorization");
    });
  });

  describe("routes", () => {
    it('should have a "GET" and a "POST" routes', () => {
      expect(endpoint.routes).toStrictEqual<HttpRoute[]>(
        expect.arrayContaining<HttpRoute>([
          { handler: expect.any(Function), method: HttpRequestMethod.GET },
          { handler: expect.any(Function), method: HttpRequestMethod.POST },
        ]),
      );

      expect(endpoint.routes).toSatisfy((routes: HttpRoute[]) =>
        routes.every((route) => route.handler.name === "bound authorize"),
      );
    });
  });

  describe("authorize()", () => {
    let parameters: AuthorizationRequest;

    let client: Client;

    const requestFactory = (data: Partial<AuthorizationRequest> = {}): HttpRequest => {
      Objects.removeNullishValues<AuthorizationRequest>(Object.assign(parameters, data));

      return new HttpRequest({
        body: Buffer.alloc(0),
        cookies: {},
        headers: {},
        method: HttpRequestMethod.GET,
        url: addParametersToUrl("https://provider.example.com/oidc/authorization", parameters, "search"),
      });
    };

    const displayMock = createMock<Display>();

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
        response_mode: "fragment",
        response_type: "id_token",
        scope: "openid foo bar baz",
        state: "client_state",
        ui_locales: "en-US",
      };

      client = createMock<Client>({
        id: "client_id",
        redirectUris: [new URL("https://client.example.com/oidc/callback")],
        responseTypes: ["id_token"],
      });

      responseModeMocks[0]!.createHttpResponse.mockImplementationOnce(async (context, parameters) =>
        new HttpResponse().redirect(addParametersToUrl(context.redirectUri, parameters, "hash")),
      );

      displayMock.createHttpResponse.mockImplementationOnce((redirectUri, parameters) =>
        new HttpResponse().redirect(addParametersToUrl(redirectUri, parameters, "search")),
      );
    });

    it.each(invalidClientIds)(
      'should return an Error Response when the provided parameter "client_id" is invalid.',
      async (clientId) => {
        const request = new HttpRequest({
          body: Buffer.from(qs.stringify(Objects.removeNullishValues({ ...parameters, client_id: clientId })), "utf8"),
          cookies: {},
          headers: { "content-type": "application/x-www-form-urlencoded" },
          method: HttpRequestMethod.POST,
          url: new URL("https://provider.example.com/oidc/authorization"),
        });

        const error = new InvalidRequestError('Invalid parameter "client_id".', { fatal: true });
        const location = addParametersToUrl(settingsMock.interactions.errorUrl, error.toJSON(), "search");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
          '[AuthorizationEndpoint] Invalid parameter "client_id"',
          "354773d7-7a99-444e-ad50-35169865970e",
          { parameters: Objects.removeNullishValues({ ...parameters, client_id: clientId }) },
          error,
        );
      },
    );

    it("should return an Error Response when failing to authenticate the Client.", async () => {
      const request = requestFactory();

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(null);

      const error = new InvalidClientError("Failed to authenticate the Client.", { fatal: true });
      const location = addParametersToUrl(settingsMock.interactions.errorUrl, error.toJSON(), "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        "[AuthorizationEndpoint] Failed to authenticate the Client",
        "d38c51c7-35d0-4c3a-8667-af25e4184991",
        { parameters },
        error,
      );
    });

    it.each(invalidRedirectUris)(
      'should return an Error Response when the provided parameter "redirect_uri" is invalid.',
      async (redirectUri) => {
        const request = requestFactory({ redirect_uri: redirectUri });

        dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

        const error = new InvalidRequestError('Invalid parameter "redirect_uri".', { fatal: true });
        const location = addParametersToUrl(settingsMock.interactions.errorUrl, error.toJSON(), "search");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
          '[AuthorizationEndpoint] Invalid parameter "redirect_uri"',
          "2640d903-baf0-47e7-a420-56972f111aa2",
          { client, parameters },
          error,
        );
      },
    );

    it('should return an Error Response when the provided parameter "redirect_uri" has a fragment component.', async () => {
      const request = requestFactory({ redirect_uri: "https://client.example.com/oidc/callback#foo=bar" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      const error = new InvalidRequestError("The Redirect URI must not have a fragment component.", { fatal: true });
      const location = addParametersToUrl(settingsMock.interactions.errorUrl, error.toJSON(), "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        "[AuthorizationEndpoint] The Redirect URI must not have a fragment component",
        "eb620184-39a8-4af4-ba60-7b4dace21448",
        { client, parameters },
        error,
      );
    });

    it("should return an Error Response when the Client is not allowed to use the provided Redirect URI.", async () => {
      const request = requestFactory({ redirect_uri: "https://client.example.org/oidc/callback" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      const error = new AccessDeniedError("Invalid Redirect URI.", { fatal: true });
      const location = addParametersToUrl(settingsMock.interactions.errorUrl, error.toJSON(), "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        "[AuthorizationEndpoint] Invalid Redirect URI",
        "484f7e9a-dbab-4d47-b2c7-1d7c4351f2e9",
        { client, parameters },
        error,
      );
    });

    it.each(invalidResponseTypes)(
      'should return an Error Response when the provided parameter "response_type" is invalid.',
      async (responseType) => {
        const request = requestFactory({ response_type: responseType });

        dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

        const error = new InvalidRequestError('Invalid parameter "response_type".', { fatal: true });
        const location = addParametersToUrl(settingsMock.interactions.errorUrl, error.toJSON(), "search");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
          '[AuthorizationEndpoint] Invalid parameter "response_type"',
          "41df9486-e8d2-44ca-afaa-341e27c1cf25",
          { client, parameters },
          error,
        );
      },
    );

    it("should return an Error Response when the provided Response Type is unsupported.", async () => {
      const request = requestFactory({ response_type: "unknown" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      const error = new UnsupportedResponseTypeError('Unsupported Response Type "unknown".', { fatal: true });
      const location = addParametersToUrl(settingsMock.interactions.errorUrl, error.toJSON(), "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[AuthorizationEndpoint] Unsupported Response Type "unknown"',
        "a63cff49-a503-42fb-a53f-c4fac3ce465b",
        { client, parameters },
        error,
      );
    });

    it("should return an Error Response when the Client is not allowed to request the provided Response Type.", async () => {
      const request = requestFactory();

      client.responseTypes = ["token"];

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      const error = new UnauthorizedClientError('The Client is not allowed to request the Response Type "id_token".', {
        fatal: true,
      });

      const location = addParametersToUrl(settingsMock.interactions.errorUrl, error.toJSON(), "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[AuthorizationEndpoint] The Client is not allowed to request the Response Type "id_token"',
        "abfa0812-dd05-4784-9c52-d8c1ed2c9be2",
        { client, parameters },
        error,
      );
    });

    it('should return an Error Response when the provided parameter "response_mode" is invalid.', async () => {
      const request = requestFactory({ response_mode: "" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      const error = new InvalidRequestError('Invalid parameter "response_mode".', { fatal: true });
      const location = addParametersToUrl(settingsMock.interactions.errorUrl, error.toJSON(), "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[AuthorizationEndpoint] Invalid parameter "response_mode"',
        "da4f691c-0b44-4f0e-b8b5-38c85eeb5526",
        { parameters, response_type: "id_token" },
        error,
      );
    });

    it("should return an Error Response when the provided Response Mode is unsupported.", async () => {
      const request = requestFactory({ response_mode: "unknown" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      const error = new InvalidRequestError('Unsupported Response Mode "unknown".', { fatal: true });
      const location = addParametersToUrl(settingsMock.interactions.errorUrl, error.toJSON(), "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[AuthorizationEndpoint] Unsupported Response Mode "unknown"',
        "f7d16e6e-6bcf-4717-93da-4a5c3a414e8e",
        { parameters, response_type: "id_token" },
        error,
      );
    });

    it("should return an Error Response when requesting a forbidden Response Mode for the requested Response Type.", async () => {
      const request = requestFactory({ response_mode: "query" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      const error = new InvalidRequestError('Invalid Response Mode "query" for Response Type "id_token".', {
        fatal: true,
      });

      const location = addParametersToUrl(settingsMock.interactions.errorUrl, error.toJSON(), "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(loggerMock.error).toHaveBeenCalledExactlyOnceWith(
        '[AuthorizationEndpoint] Invalid Response Mode "query" for Response Type "id_token"',
        "646bfec8-899d-4dd3-a3ce-8e602f5b1fcf",
        { parameters, response_type: "id_token" },
        error,
      );
    });

    it("should return an Error Response when the Authorization Validator fails the Request validation.", async () => {
      const request = requestFactory();

      const error = new IdentityProviderError("validation_error", "Validation Error.");

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);
      validatorMock.validate.mockResolvedValueOnce({ error, isValid: false });

      const location = addParametersToUrl(parameters.redirect_uri, error.toJSON(), "hash");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );
    });

    it("should reload the Authorization Endpoint when no Session is found.", async () => {
      const request = requestFactory();

      const session: Session = createMock<Session>({ id: "session_id" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.session = null;
        return { context, isValid: true };
      });

      dataAccessMock.sessionRepository.create.mockResolvedValueOnce(session);

      const location = addParametersToUrl("https://provider.example.com/oidc/authorization", parameters, "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: { [settingsMock.cookies.session]: session.id },
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).toHaveBeenCalledExactlyOnceWith();
    });

    it('should return a Redirect Response to the Registration Page when the prompt "create" is requested without an Authorization Ticket.', async () => {
      const request = requestFactory({ prompt: "create" });

      const session: Session = createMock<Session>({ authorizationTicket: null, id: "session_id" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.display = displayMock;
        context.prompts = ["create"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
      const location = addParametersToUrl(settingsMock.interactions.registrationUrl, authorizationResponse, "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

      expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
        parameters,
        client,
        session,
      );

      expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
    });

    it('should return a Redirect Response to the Registration Page when the prompt "create" is requested with an Authorization Ticket.', async () => {
      const request = requestFactory({ prompt: "create" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      const session: Session = createMock<Session>({ authorizationTicket, id: "session_id" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.display = displayMock;
        context.prompts = ["create"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
      const location = addParametersToUrl(settingsMock.interactions.registrationUrl, authorizationResponse, "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).not.toHaveBeenCalled();
      expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
    });

    it('should return an Error Response when the prompt "select_account" is requested without an Authorization Ticket and no Logins are found at the Session.', async () => {
      const request = requestFactory({ prompt: "select_account" });

      const session: Session = createMock<Session>({ authorizationTicket: null, id: "session_id", logins: [] });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.prompts = ["select_account"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const error = new LoginRequiredError("No Login found for Account Selection.");
      const location = addParametersToUrl(parameters.redirect_uri, error.toJSON(), "hash");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

      expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
        parameters,
        client,
        session,
      );

      expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
    });

    it('should return an Error Response when the prompt "select_account" is requested with an Authorization Ticket and no Logins are found at the Session.', async () => {
      const request = requestFactory({ prompt: "select_account" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      const session: Session = createMock<Session>({ authorizationTicket, id: "session_id", logins: [] });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.prompts = ["select_account"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const error = new LoginRequiredError("No Login found for Account Selection.");
      const location = addParametersToUrl(parameters.redirect_uri, error.toJSON(), "hash");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).not.toHaveBeenCalled();
      expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
    });

    it('should return a Redirect Response to the Account Selection Page when the prompt "select_account" is requested without an Authorization Ticket.', async () => {
      const request = requestFactory({ prompt: "select_account" });

      const login: Login = createMock<Login>({ id: "login_id" });
      const session: Session = createMock<Session>({ authorizationTicket: null, id: "session_id", logins: [login] });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.display = displayMock;
        context.prompts = ["select_account"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };

      const location = addParametersToUrl(
        settingsMock.interactions.accountSelectionUrl,
        authorizationResponse,
        "search",
      );

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

      expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
        parameters,
        client,
        session,
      );

      expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
    });

    it('should return a Redirect Response to the Account Selection Page when the prompt "select_account" is requested with an Authorization Ticket.', async () => {
      const request = requestFactory({ prompt: "select_account" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      const login: Login = createMock<Login>({ id: "login_id" });
      const session: Session = createMock<Session>({ authorizationTicket, id: "session_id", logins: [login] });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.display = displayMock;
        context.prompts = ["select_account"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };

      const location = addParametersToUrl(
        settingsMock.interactions.accountSelectionUrl,
        authorizationResponse,
        "search",
      );

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).not.toHaveBeenCalled();
      expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
    });

    it('should return an Error Response when the prompt "none" is requested without an Authorization Ticket and no Active Login.', async () => {
      const request = requestFactory({ prompt: "none" });

      const session: Session = createMock<Session>({ activeLogin: null, authorizationTicket: null, id: "session_id" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.prompts = ["none"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const error = new LoginRequiredError("No Login found.");
      const location = addParametersToUrl(parameters.redirect_uri, error.toJSON(), "hash");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

      expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
        parameters,
        client,
        session,
      );

      expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
      expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
    });

    // In theory this never happens.
    it('should return an Error Response when the prompt "none" is requested with an Authorization Ticket and no Active Login.', async () => {
      const request = requestFactory({ prompt: "none" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      const session: Session = createMock<Session>({ activeLogin: null, authorizationTicket, id: "session_id" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.prompts = ["none"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const error = new LoginRequiredError("No Login found.");
      const location = addParametersToUrl(parameters.redirect_uri, error.toJSON(), "hash");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).not.toHaveBeenCalled();
      expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
    });

    it('should return a Redirect Response to the Login Page when the prompt "login" is requested without an Authorization Ticket and no Active Login.', async () => {
      const request = requestFactory({ prompt: "login" });

      const session: Session = createMock<Session>({ activeLogin: null, authorizationTicket: null, id: "session_id" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.display = displayMock;
        context.prompts = ["login"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
      const location = addParametersToUrl(settingsMock.interactions.loginUrl, authorizationResponse, "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

      expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
        parameters,
        client,
        session,
      );

      expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
      expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
    });

    it('should return a Redirect Response to the Login Page when the prompt "login" is requested with an Authorization Ticket and no Active Login.', async () => {
      const request = requestFactory({ prompt: "login" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      const session: Session = createMock<Session>({ activeLogin: null, authorizationTicket, id: "session_id" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.display = displayMock;
        context.prompts = ["login"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
      const location = addParametersToUrl(settingsMock.interactions.loginUrl, authorizationResponse, "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).not.toHaveBeenCalled();
      expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
    });

    it('should return a Redirect Response to the Login Page when the prompt "login" is requested without an Authorization Ticket and with an Active Login.', async () => {
      const request = requestFactory({ prompt: "login" });

      const login: Login = createMock<Login>({ id: "login_id" });
      const session: Session = createMock<Session>({ activeLogin: login, authorizationTicket: null, id: "session_id" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.display = displayMock;
        context.prompts = ["login"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
      const location = addParametersToUrl(settingsMock.interactions.loginUrl, authorizationResponse, "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

      expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
        parameters,
        client,
        session,
      );

      expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
      expect(dataAccessMock.sessionRepository.inactivateActiveLogin).toHaveBeenCalledExactlyOnceWith(session);
    });

    it('should return a Redirect Response to the Login Page when the prompt "login" is requested with an Authorization Ticket and an Active Login.', async () => {
      const request = requestFactory({ prompt: "login" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      const login: Login = createMock<Login>({ id: "login_id" });
      const session: Session = createMock<Session>({ activeLogin: login, authorizationTicket, id: "session_id" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.display = displayMock;
        context.prompts = ["login"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
      const location = addParametersToUrl(settingsMock.interactions.loginUrl, authorizationResponse, "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).not.toHaveBeenCalled();
      expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.inactivateActiveLogin).toHaveBeenCalledExactlyOnceWith(session);
    });

    it('should return a Redirect Response to the Login Page when the prompt "login" is not requested without an Authorization Ticket and no Active Login.', async () => {
      const request = requestFactory();

      const session: Session = createMock<Session>({ activeLogin: null, authorizationTicket: null, id: "session_id" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.display = displayMock;
        context.prompts = [];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
      const location = addParametersToUrl(settingsMock.interactions.loginUrl, authorizationResponse, "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

      expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
        parameters,
        client,
        session,
      );

      expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
      expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
    });

    it('should return a Redirect Response to the Login Page when the prompt "login" is not requested with an Authorization Ticket and no Active Login.', async () => {
      const request = requestFactory();

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      const session: Session = createMock<Session>({ activeLogin: null, authorizationTicket, id: "session_id" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.display = displayMock;
        context.prompts = [];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
      const location = addParametersToUrl(settingsMock.interactions.loginUrl, authorizationResponse, "search");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).not.toHaveBeenCalled();
      expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
    });

    it('should return an Error Response when the prompt "none" is requested without an Authorization Ticket and with an expired Active Login.', async () => {
      const request = requestFactory({ prompt: "none" });

      const login: Login = createMock<Login>({ expiresAt: new Date(Date.now() - 86_400_000), id: "login_id" });
      const session: Session = createMock<Session>({ activeLogin: login, authorizationTicket: null, id: "session_id" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.prompts = ["none"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const error = new LoginRequiredError("Login expired.");
      const location = addParametersToUrl(parameters.redirect_uri, error.toJSON(), "hash");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

      expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
        parameters,
        client,
        session,
      );

      expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
      expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
    });

    it('should return an Error Response when the prompt "none" is requested with an Authorization Ticket and an expired Active Login.', async () => {
      const request = requestFactory({ prompt: "none" });

      const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
        authenticationChallenge: "authentication_challenge",
        id: "authorization_ticket_id",
        interactions: [],
      });

      const login: Login = createMock<Login>({ expiresAt: new Date(Date.now() - 86_400_000), id: "login_id" });
      const session: Session = createMock<Session>({ activeLogin: login, authorizationTicket, id: "session_id" });

      dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

      validatorMock.validate.mockImplementationOnce(async (context) => {
        context.prompts = ["none"];
        context.session = session;

        return { context, isValid: true };
      });

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

      const error = new LoginRequiredError("Login expired.");
      const location = addParametersToUrl(parameters.redirect_uri, error.toJSON(), "hash");

      await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
        expect.objectContaining<Partial<HttpResponse>>({
          body: Buffer.alloc(0),
          cookies: {},
          headers: { location: location.href },
          status: HttpResponseStatus.SeeOther,
        }),
      );

      expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.atomic).not.toHaveBeenCalled();
      expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
      expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
    });

    it.each(expiredLoginPromptAndInteractions)(
      "should return a Redirect Response to the Login Page when an Authentication Prompt is requested without an Authorization Ticket and with an expired Active Login.",
      async (prompt, interactions) => {
        const request = requestFactory({ prompt });

        const login: Login = createMock<Login>({ expiresAt: new Date(Date.now() - 86_400_000), id: "login_id" });

        const session: Session = createMock<Session>({
          activeLogin: login,
          authorizationTicket: null,
          id: "session_id",
          logins: [login],
        });

        const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
          authenticationChallenge: "authentication_challenge",
          id: "authorization_ticket_id",
          interactions,
        });

        dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

        validatorMock.validate.mockImplementationOnce(async (context) => {
          context.display = displayMock;
          context.prompts = interactions;
          context.session = session;

          return { context, isValid: true };
        });

        dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
        dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

        const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
        const location = addParametersToUrl(settingsMock.interactions.loginUrl, authorizationResponse, "search");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

        expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
          parameters,
          client,
          session,
        );

        expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
        expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
      },
    );

    it.each(expiredLoginPromptAndInteractions)(
      "should return a Redirect Response to the Login Page when an Authentication Prompt is requested with an Authorization Ticket and an expired Active Login.",
      async (prompt, interactions) => {
        const request = requestFactory({ prompt });

        const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
          authenticationChallenge: "authentication_challenge",
          id: "authorization_ticket_id",
          interactions,
        });

        const login: Login = createMock<Login>({ expiresAt: new Date(Date.now() - 86_400_000), id: "login_id" });

        const session: Session = createMock<Session>({
          activeLogin: login,
          authorizationTicket,
          id: "session_id",
          logins: [login],
        });

        dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

        validatorMock.validate.mockImplementationOnce(async (context) => {
          context.display = displayMock;
          context.prompts = interactions;
          context.session = session;

          return { context, isValid: true };
        });

        dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
        dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

        const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
        const location = addParametersToUrl(settingsMock.interactions.loginUrl, authorizationResponse, "search");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.atomic).not.toHaveBeenCalled();
        expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
        expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
      },
    );

    it.each(loginExpirationDates)(
      'should return an Error Response when the parameter "max_age" is 0 and the prompt "none" is requested without an Authorization Ticket.',
      async (expiresAt) => {
        const request = requestFactory({ max_age: "0", prompt: "none" });

        const login: Login = createMock<Login>({ expiresAt, id: "login_id" });

        const session: Session = createMock<Session>({
          activeLogin: login,
          authorizationTicket: null,
          id: "session_id",
          logins: [login],
        });

        const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
          authenticationChallenge: "authentication_challenge",
          id: "authorization_ticket_id",
          interactions: [],
        });

        dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

        validatorMock.validate.mockImplementationOnce(async (context) => {
          context.maxAge = 0;
          context.prompts = ["none"];
          context.session = session;

          return { context, isValid: true };
        });

        dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
        dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

        const error = new LoginRequiredError("Login is too old.");
        const location = addParametersToUrl(parameters.redirect_uri, error.toJSON(), "hash");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

        expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
          parameters,
          client,
          session,
        );

        expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
        expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
      },
    );

    it.each(loginExpirationDates)(
      'should return an Error Response when the parameter "max_age" is 0 and the prompt "none" is requested with an Authorization Ticket.',
      async (expiresAt) => {
        const request = requestFactory({ max_age: "0", prompt: "none" });

        const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
          authenticationChallenge: "authentication_challenge",
          id: "authorization_ticket_id",
          interactions: [],
        });

        const login: Login = createMock<Login>({ expiresAt, id: "login_id" });

        const session: Session = createMock<Session>({
          activeLogin: login,
          authorizationTicket,
          id: "session_id",
          logins: [login],
        });

        dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

        validatorMock.validate.mockImplementationOnce(async (context) => {
          context.maxAge = 0;
          context.prompts = ["none"];
          context.session = session;

          return { context, isValid: true };
        });

        dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
        dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

        const error = new LoginRequiredError("Login is too old.");
        const location = addParametersToUrl(parameters.redirect_uri, error.toJSON(), "hash");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.atomic).not.toHaveBeenCalled();
        expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
        expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
      },
    );

    it.each(loginExpirationDates)(
      'should return an Error Response when the parameter "max_age" is not 0 and the prompt "none" is requested without an Authorization Ticket and with an ancient Active Login.',
      async (expiresAt) => {
        const request = requestFactory({ prompt: "none" });

        const login: Login = createMock<Login>({
          createdAt: new Date(Date.now() - 86_400_000),
          expiresAt,
          id: "login_id",
        });

        const session: Session = createMock<Session>({
          activeLogin: login,
          authorizationTicket: null,
          id: "session_id",
          logins: [login],
        });

        const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
          authenticationChallenge: "authentication_challenge",
          id: "authorization_ticket_id",
          interactions: [],
        });

        dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

        validatorMock.validate.mockImplementationOnce(async (context) => {
          context.maxAge = Number.parseInt(parameters.max_age!, 10);
          context.prompts = ["none"];
          context.session = session;

          return { context, isValid: true };
        });

        dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
        dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

        const error = new LoginRequiredError("Login is too old.");
        const location = addParametersToUrl(parameters.redirect_uri, error.toJSON(), "hash");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

        expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
          parameters,
          client,
          session,
        );

        expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
        expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
      },
    );

    it.each(loginExpirationDates)(
      'should return an Error Response when the parameter "max_age" is not 0 and the prompt "none" is requested with an Authorization Ticket and an ancient Active Login.',
      async (expiresAt) => {
        const request = requestFactory({ prompt: "none" });

        const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
          authenticationChallenge: "authentication_challenge",
          id: "authorization_ticket_id",
          interactions: [],
        });

        const login: Login = createMock<Login>({
          createdAt: new Date(Date.now() - 86_400_000),
          expiresAt,
          id: "login_id",
        });

        const session: Session = createMock<Session>({
          activeLogin: login,
          authorizationTicket,
          id: "session_id",
          logins: [login],
        });

        dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

        validatorMock.validate.mockImplementationOnce(async (context) => {
          context.maxAge = Number.parseInt(parameters.max_age!, 10);
          context.prompts = ["none"];
          context.session = session;

          return { context, isValid: true };
        });

        dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
        dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

        const error = new LoginRequiredError("Login is too old.");
        const location = addParametersToUrl(parameters.redirect_uri, error.toJSON(), "hash");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.atomic).not.toHaveBeenCalled();
        expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
        expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
      },
    );

    it.each(ancientLoginPromptAndInteractionsAndLoginExpirationDates)(
      'should return a Redirect Response to the Login Page when the parameter "max_age" is 0 and an Authentication Prompt is requested without an Authorization Ticket and with an ancient Active Login.',
      async (prompt, interactions, expiresAt) => {
        const request = requestFactory({ max_age: "0", prompt });

        const login: Login = createMock<Login>({
          createdAt: new Date(Date.now() - 86_400_000),
          expiresAt,
          id: "login_id",
        });

        const session: Session = createMock<Session>({
          activeLogin: login,
          authorizationTicket: null,
          id: "session_id",
          logins: [login],
        });

        const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
          authenticationChallenge: "authentication_challenge",
          id: "authorization_ticket_id",
          interactions,
        });

        dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

        validatorMock.validate.mockImplementationOnce(async (context) => {
          context.display = displayMock;
          context.maxAge = 0;
          context.prompts = interactions;
          context.session = session;

          return { context, isValid: true };
        });

        dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
        dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

        const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
        const location = addParametersToUrl(settingsMock.interactions.loginUrl, authorizationResponse, "search");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

        expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
          parameters,
          client,
          session,
        );

        expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
        expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
      },
    );

    it.each(ancientLoginPromptAndInteractionsAndLoginExpirationDates)(
      'should return a Redirect Response to the Login Page when the parameter "max_age" is 0 and an Authentication Prompt is requested with an Authorization Ticket and an ancient Active Login.',
      async (prompt, interactions, expiresAt) => {
        const request = requestFactory({ max_age: "0", prompt });

        const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
          authenticationChallenge: "authentication_challenge",
          id: "authorization_ticket_id",
          interactions,
        });

        const login: Login = createMock<Login>({
          createdAt: new Date(Date.now() - 86_400_000),
          expiresAt,
          id: "login_id",
        });

        const session: Session = createMock<Session>({
          activeLogin: login,
          authorizationTicket,
          id: "session_id",
          logins: [login],
        });

        dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

        validatorMock.validate.mockImplementationOnce(async (context) => {
          context.display = displayMock;
          context.maxAge = 0;
          context.prompts = interactions;
          context.session = session;

          return { context, isValid: true };
        });

        dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
        dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

        const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
        const location = addParametersToUrl(settingsMock.interactions.loginUrl, authorizationResponse, "search");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.atomic).not.toHaveBeenCalled();
        expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
        expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
      },
    );

    it.each(ancientLoginPromptAndInteractionsAndLoginExpirationDates)(
      'should return a Redirect Response to the Login Page when the parameter "max_age" is not 0 and an Authentication Prompt is requested without an Authorization Ticket and with an ancient Active Login.',
      async (prompt, interactions, expiresAt) => {
        const request = requestFactory({ prompt });

        const login: Login = createMock<Login>({
          createdAt: new Date(Date.now() - 86_400_000),
          expiresAt,
          id: "login_id",
        });

        const session: Session = createMock<Session>({
          activeLogin: login,
          authorizationTicket: null,
          id: "session_id",
          logins: [login],
        });

        const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
          authenticationChallenge: "authentication_challenge",
          id: "authorization_ticket_id",
          interactions,
        });

        dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

        validatorMock.validate.mockImplementationOnce(async (context) => {
          context.display = displayMock;
          context.maxAge = Number.parseInt(parameters.max_age!, 10);
          context.prompts = interactions;
          context.session = session;

          return { context, isValid: true };
        });

        dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
        dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

        const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
        const location = addParametersToUrl(settingsMock.interactions.loginUrl, authorizationResponse, "search");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.atomic).toHaveBeenCalledOnce();

        expect(dataAccessMock.authorizationTicketRepository.create).toHaveBeenCalledExactlyOnceWith(
          parameters,
          client,
          session,
        );

        expect(dataAccessMock.sessionRepository.save).toHaveBeenCalledExactlyOnceWith(session);
        expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
      },
    );

    it.each(ancientLoginPromptAndInteractionsAndLoginExpirationDates)(
      'should return a Redirect Response to the Login Page when the parameter "max_age" is not 0 and an Authentication Prompt is requested with an Authorization Ticket and an ancient Active Login.',
      async (prompt, interactions, expiresAt) => {
        const request = requestFactory({ prompt });

        const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
          authenticationChallenge: "authentication_challenge",
          id: "authorization_ticket_id",
          interactions,
        });

        const login: Login = createMock<Login>({
          createdAt: new Date(Date.now() - 86_400_000),
          expiresAt,
          id: "login_id",
        });

        const session: Session = createMock<Session>({
          activeLogin: login,
          authorizationTicket,
          id: "session_id",
          logins: [login],
        });

        dataAccessMock.clientRepository.findById.mockResolvedValueOnce(client);

        validatorMock.validate.mockImplementationOnce(async (context) => {
          context.display = displayMock;
          context.maxAge = Number.parseInt(parameters.max_age!, 10);
          context.prompts = interactions;
          context.session = session;

          return { context, isValid: true };
        });

        dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
        dataAccessMock.authorizationTicketRepository.create.mockResolvedValueOnce(authorizationTicket);

        const authorizationResponse: NodeJS.Dict<string> = { authentication_challenge: "authentication_challenge" };
        const location = addParametersToUrl(settingsMock.interactions.loginUrl, authorizationResponse, "search");

        await expect(endpoint.authorize(request)).resolves.toStrictEqual<Partial<HttpResponse>>(
          expect.objectContaining<Partial<HttpResponse>>({
            body: Buffer.alloc(0),
            cookies: {},
            headers: { location: location.href },
            status: HttpResponseStatus.SeeOther,
          }),
        );

        expect(dataAccessMock.sessionRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.atomic).not.toHaveBeenCalled();
        expect(dataAccessMock.authorizationTicketRepository.create).not.toHaveBeenCalled();
        expect(dataAccessMock.sessionRepository.save).not.toHaveBeenCalled();
        expect(dataAccessMock.sessionRepository.inactivateActiveLogin).not.toHaveBeenCalled();
      },
    );
  });
});
