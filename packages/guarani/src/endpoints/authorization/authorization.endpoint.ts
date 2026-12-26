import { URL } from "node:url";

import { Inject, InjectAll, Injectable } from "@avarin/dependency-injection";
import { Strings } from "@avarin/primitives/strings";

import type { AuthorizationContext } from "../../contexts/authorization/authorization-context.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import type { Display } from "../../displays/display.ts";
import type { AuthorizationTicket } from "../../entities/authorization-ticket.ts";
import type { Client } from "../../entities/client.ts";
import type { Session } from "../../entities/session.ts";
import { AccessDeniedError } from "../../errors/access-denied/access-denied.error.ts";
import { InvalidClientError } from "../../errors/invalid-client/invalid-client.error.ts";
import { InvalidRequestError } from "../../errors/invalid-request/invalid-request.error.ts";
import { LoginRequiredError } from "../../errors/login-required/login-required.error.ts";
import { UnauthorizedClientError } from "../../errors/unauthorized-client/unauthorized-client.error.ts";
import { UnsupportedResponseTypeError } from "../../errors/unsupported-response-type/unsupported-response-type.error.ts";
import { IdTokenHandler } from "../../handlers/id-token/id-token.handler.ts";
import { HttpRequestMethod } from "../../http/request/http-request-method.enum.ts";
import type { HttpRequest } from "../../http/request/http-request.ts";
import { HttpResponse } from "../../http/response/http-response.ts";
import type { HttpRoute } from "../../http/route/http-route.ts";
import type { InteractionTypeName } from "../../interaction-types/interaction-type-name.type.ts";
import { Logger } from "../../loggers/logger.ts";
import type { AuthorizationRequest } from "../../requests/authorization/authorization-request.ts";
import { ResponseMode } from "../../response-modes/response-mode.ts";
import { ResponseType } from "../../response-types/response-type.ts";
import { Settings } from "../../settings/settings.ts";
import { addParametersToUrl } from "../../utils/add-parameters-to-url/add-parameters-to-url.ts";
import { asIdentityProviderError } from "../../utils/as-identity-provider-error/as-identity-provider-error.ts";
import { includeAdditionalParameters } from "../../utils/include-additional-parameters/include-additional-parameters.ts";
import { AuthorizationValidator } from "../../validators/authorization/authorization-validator.ts";
import type { EndpointName } from "../endpoint-name.type.ts";
import { Endpoint } from "../endpoint.ts";

/**
 * Implementation of the **Authorization** Endpoint.
 *
 * This endpoint is used to provide an Authorization Grant for the requesting Client on behalf of the End User.
 */
@Injectable()
export class AuthorizationEndpoint extends Endpoint {
  /**
   * Name of the Endpoint.
   */
  public readonly name: EndpointName = "authorization";

  /**
   * Path of the Endpoint.
   */
  public readonly path: string = "/oidc/authorization";

  /**
   * Http Routes of the Endpoint.
   */
  public readonly routes: HttpRoute[] = [
    { handler: this.authorize.bind(this), method: HttpRequestMethod.GET },
    { handler: this.authorize.bind(this), method: HttpRequestMethod.POST },
  ];

  /**
   * Authentication Prompts.
   */
  readonly #authenticationInteractions: InteractionTypeName[] = ["create", "login", "select_account"];

  /**
   * Instantiates a new Authorization Endpoint.
   *
   * @param logger Logger of the Identity Provider.
   * @param dataAccess Data Access of the Identity Provider.
   * @param settings Settings of the Identity Provider.
   * @param idTokenHandler ID Token Handler of the Identity Provider.
   * @param validators Authorization Validators of the Identity Provider.
   * @param responseTypes Response Types of the Identity Provider.
   * @param responseModes Response Modes of the Identity Provider.
   */
  public constructor(
    @Inject(Logger) private readonly logger: Logger,
    @Inject(DataAccess) private readonly dataAccess: DataAccess,
    @Inject(Settings) private readonly settings: Settings,
    @Inject(IdTokenHandler) private readonly idTokenHandler: IdTokenHandler,
    @InjectAll(AuthorizationValidator) private readonly validators: AuthorizationValidator[],
    @InjectAll(ResponseType) private readonly responseTypes: ResponseType[],
    @InjectAll(ResponseMode) private readonly responseModes: ResponseMode[],
  ) {
    super();
  }

  /**
   * Creates an Http Redirect Authorization Response.
   *
   * Any Error is safely redirected to the Redirect URI provided by the Client in the Authorization Request, or to the
   * Identity Provider's Error Endpoint, should the Error not be returned to the Client's Redirect URI.
   *
   * If the Authorization Flow of the Grant results in a Successful Response, it will redirect the User-Agent to the
   * Redirect URI provided by the Client.
   *
   * @param request Http Request.
   * @returns Http Response.
   */
  public async authorize(request: HttpRequest): Promise<HttpResponse> {
    this.logger.debug(`[${this.constructor.name}] Called authorize()`, "972ebd8a-4540-413c-9ce4-1c808f877162", {
      request,
    });

    const context = {
      parameters: (request.method === HttpRequestMethod.GET ? request.query : request.form()) as AuthorizationRequest,
      request,
    } as AuthorizationContext;

    try {
      context.client = await this.getClient(context.parameters);
      context.redirectUri = this.getRedirectUri(context.parameters, context.client);
      context.responseType = this.getResponseType(context.parameters, context.client);
      context.responseMode = this.getResponseMode(context.parameters, context.responseType);
    } catch (error: unknown) {
      const response = this.redirectToErrorPage(error);

      this.logger.debug(`[${this.constructor.name}] Failed authorize()`, "942251bd-b3a6-4577-bb54-4f9bdf9a1a41", {
        request,
        response,
      });

      return response;
    }

    const validator = this.validators.find((validator) => validator.name === context.responseType.name)!;
    const validationResult = await validator.validate(context);

    if (!validationResult.isValid) {
      const response = await context.responseMode.createHttpResponse(context, validationResult.error.toJSON());

      this.logger.debug(`[${this.constructor.name}] Failed authorize()`, "8c7d2ebe-96e5-43fa-a797-9949825a0bc8", {
        request,
        response,
      });

      return response;
    }

    const { client, display, maxAge, parameters, prompts, responseMode, state } = context;

    try {
      // #region Authentication
      if (context.session === null) {
        context.session = await this.dataAccess.sessionRepository.create();
        return this.reloadAuthorizationEndpoint(parameters, context.session);
      }

      if (context.session.authorizationTicket === null) {
        await this.dataAccess.atomic(async () => {
          context.session!.authorizationTicket = await this.dataAccess.authorizationTicketRepository.create(
            parameters,
            client,
            context.session!,
          );

          await this.dataAccess.sessionRepository.save(context.session!);
        });
      }

      const session = context.session;
      const authorizationTicket = context.session.authorizationTicket!;
      let login = context.session.activeLogin;

      if (prompts.includes("create") && !authorizationTicket.interactions.includes("create")) {
        return this.redirectToRegistrationPage(authorizationTicket, display);
      }

      if (prompts.includes("select_account")) {
        if (session.logins.length === 0) {
          throw new LoginRequiredError("No Login found for Account Selection.");
        }

        if (!authorizationTicket.interactions.includes("select_account")) {
          return this.redirectToAccountSelectionPage(authorizationTicket, display);
        }
      }

      if (login !== null && prompts.includes("login") && !authorizationTicket.interactions.includes("login")) {
        await this.dataAccess.sessionRepository.inactivateActiveLogin(session);
        login = null;
      }

      if (login === null) {
        if (prompts.includes("none")) {
          throw new LoginRequiredError("No Login found.");
        }

        return this.redirectToLoginPage(authorizationTicket, display);
      }

      const now = new Date();

      const loginExpiresAt = login.expiresAt;

      if (loginExpiresAt instanceof Date && now > loginExpiresAt) {
        await this.dataAccess.loginRepository.remove(login);

        if (prompts.includes("none")) {
          throw new LoginRequiredError("Login expired.");
        }

        return this.redirectToLoginPage(authorizationTicket, display);
      }

      const loginCreatedAt = login.createdAt;

      if (
        maxAge !== null &&
        ((maxAge === 0 &&
          !authorizationTicket.interactions.some((x) => this.#authenticationInteractions.includes(x))) ||
          now >= new Date(loginCreatedAt.getTime() + maxAge * 1000))
      ) {
        await this.dataAccess.loginRepository.remove(login);

        if (prompts.includes("none")) {
          throw new LoginRequiredError("Login is too old.");
        }

        return this.redirectToLoginPage(authorizationTicket, display);
      }
      // #endregion
    } catch (error: unknown) {
      const identityProviderError = asIdentityProviderError(error);

      const errorResponse = includeAdditionalParameters(identityProviderError.toJSON(), {
        iss: this.settings.enableAuthorizationResponseIssuerIdentifier ? this.settings.issuer.href : null,
        state,
      });

      const response = await responseMode.createHttpResponse(context, errorResponse);

      await this.dataAccess.authorizationTicketRepository.remove(context.session!.authorizationTicket!);

      this.logger.error(
        `[${this.constructor.name}] Failed handle()`,
        "a47f5be3-65c0-405e-b352-fc95ede23549",
        { request, response },
        identityProviderError,
      );

      return response;
    }
  }

  /**
   * Fetches a Client from the application's storage based on the provided Client Identifier.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns Client based on the provided Client Identifier.
   * @throws {InvalidClientError} Failed to find a Client with the provided Client Identifier.
   * @throws {InvalidRequestError} The provided parameter "client_id" is invalid.
   */
  private async getClient(parameters: AuthorizationRequest): Promise<Client> {
    this.logger.debug(`[${this.constructor.name}] Called getClient()`, "451fa840-de32-45cb-b389-e268e40a5a4a", {
      parameters,
    });

    if (!Strings.isNonEmpty(parameters.client_id)) {
      const error = new InvalidRequestError('Invalid parameter "client_id".', { fatal: true });

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "client_id"`,
        "354773d7-7a99-444e-ad50-35169865970e",
        { parameters },
        error,
      );

      throw error;
    }

    const client = await this.dataAccess.clientRepository.findById(parameters.client_id);

    if (client === null) {
      const error = new InvalidClientError("Failed to authenticate the Client.", { fatal: true });

      this.logger.error(
        `[${this.constructor.name}] Failed to authenticate the Client`,
        "d38c51c7-35d0-4c3a-8667-af25e4184991",
        { parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(`[${this.constructor.name}] Completed getClient()`, "baa138ec-e496-473d-8075-383a0e3c0b36", {
      client,
      parameters,
    });

    return client;
  }

  /**
   * Parses and validates the Redirect URI provided by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @param client Client requesting authorization.
   * @returns Parsed and validated Redirect URI.
   * @throws {AccessDeniedError} The Client is not allowed to use the provided Redirect URI.
   * @throws {InvalidRequestError} The provided parameter "redirect_uri" is invalid.
   */
  private getRedirectUri(parameters: AuthorizationRequest, client: Client): URL {
    this.logger.debug(`[${this.constructor.name}] Called getRedirectUri()`, "ef6568e0-4fb0-48a7-a5ee-dd502f6a420f", {
      client,
      parameters,
    });

    if (!Strings.isNonEmpty(parameters.redirect_uri) || !URL.canParse(parameters.redirect_uri)) {
      const error = new InvalidRequestError('Invalid parameter "redirect_uri".', { fatal: true });

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "redirect_uri"`,
        "2640d903-baf0-47e7-a420-56972f111aa2",
        { client, parameters },
        error,
      );

      throw error;
    }

    const redirectUri = new URL(parameters.redirect_uri);

    if (Strings.isNonEmpty(redirectUri.hash)) {
      const error = new InvalidRequestError("The Redirect URI must not have a fragment component.", { fatal: true });

      this.logger.error(
        `[${this.constructor.name}] The Redirect URI must not have a fragment component`,
        "eb620184-39a8-4af4-ba60-7b4dace21448",
        { client, parameters },
        error,
      );

      throw error;
    }

    if (!client.redirectUris.some((clientRedirectUri) => Strings.compare(clientRedirectUri.href, redirectUri.href))) {
      const error = new AccessDeniedError("Invalid Redirect URI.", { fatal: true });

      this.logger.error(
        `[${this.constructor.name}] Invalid Redirect URI`,
        "484f7e9a-dbab-4d47-b2c7-1d7c4351f2e9",
        { client, parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(`[${this.constructor.name}] Completed getRedirectUri()`, "40887ea5-a47a-4e1b-bec9-198606e8d1cb", {
      client,
      parameters,
      redirect_uri: redirectUri.href,
    });

    return redirectUri;
  }

  /**
   * Retrieves the Response Type requested by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @param client Client requesting authorization.
   * @returns Response Type.
   * @throws {UnauthorizedClientError} The Client is not allowed to request the provided Response Type.
   */
  private getResponseType(parameters: AuthorizationRequest, client: Client): ResponseType {
    this.logger.debug(`[${this.constructor.name}] Called getResponseType()`, "cde50a8f-8b94-4e10-8124-cee957cf51c2", {
      client,
      parameters,
    });

    if (!Strings.isNonEmpty(parameters.response_type)) {
      const error = new InvalidRequestError('Invalid parameter "response_type".', { fatal: true });

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "response_type"`,
        "41df9486-e8d2-44ca-afaa-341e27c1cf25",
        { client, parameters },
        error,
      );

      throw error;
    }

    const responseTypeName = parameters.response_type.split(" ").toSorted().join(" ");
    const responseType = this.responseTypes.find((responseType) => responseType.name === responseTypeName)!;

    if (typeof responseType === "undefined") {
      const error = new UnsupportedResponseTypeError(`Unsupported Response Type "${responseTypeName}".`, {
        fatal: true,
      });

      this.logger.error(
        `[${this.constructor.name}] Unsupported Response Type "${responseTypeName}"`,
        "a63cff49-a503-42fb-a53f-c4fac3ce465b",
        { client, parameters },
        error,
      );

      throw error;
    }

    if (!client.responseTypes.includes(responseType.name)) {
      const error = new UnauthorizedClientError(
        `The Client is not allowed to request the Response Type "${responseType.name}".`,
        { fatal: true },
      );

      this.logger.error(
        `[${this.constructor.name}] The Client is not allowed to request the Response Type "${responseType.name}"`,
        "abfa0812-dd05-4784-9c52-d8c1ed2c9be2",
        { client, parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(
      `[${this.constructor.name}] Completed getResponseType()`,
      "5f1b6a8b-c1e2-4628-9a6f-01ab31078d0c",
      { client, parameters, response_type: responseType.name },
    );

    return responseType;
  }

  /**
   * Retrieves the Response Mode requested by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @param responseType Response Type requested by the Client.
   * @returns Response Mode.
   * @throws {InvalidRequestError} The provided parameter "response_mode" is invalid.
   */
  private getResponseMode(parameters: AuthorizationRequest, responseType: ResponseType): ResponseMode {
    this.logger.debug(`[${this.constructor.name}] Called getResponseMode()`, "7dc16e70-9574-4f56-9148-338c3afc3675", {
      parameters,
      response_type: responseType.name,
    });

    if ("response_mode" in parameters && !Strings.isNonEmpty(parameters.response_mode)) {
      const error = new InvalidRequestError('Invalid parameter "response_mode".', { fatal: true });

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "response_mode"`,
        "da4f691c-0b44-4f0e-b8b5-38c85eeb5526",
        { parameters, response_type: responseType.name },
        error,
      );

      throw error;
    }

    const responseModeName = parameters.response_mode ?? responseType.defaultResponseMode;
    const responseMode = this.responseModes.find((responseMode) => responseMode.name === responseModeName);

    if (typeof responseMode === "undefined") {
      const error = new InvalidRequestError(`Unsupported Response Mode "${responseModeName}".`, { fatal: true });

      this.logger.error(
        `[${this.constructor.name}] Unsupported Response Mode "${responseModeName}"`,
        "f7d16e6e-6bcf-4717-93da-4a5c3a414e8e",
        { parameters, response_type: responseType.name },
        error,
      );

      throw error;
    }

    if (responseType.forbiddenResponseModes.includes(responseModeName)) {
      const error = new InvalidRequestError(
        `Invalid Response Mode "${responseModeName}" for Response Type "${responseType.name}".`,
        { fatal: true },
      );

      this.logger.error(
        `[${this.constructor.name}] Invalid Response Mode "${responseModeName}" for Response Type "${responseType.name}"`,
        "646bfec8-899d-4dd3-a3ce-8e602f5b1fcf",
        { parameters, response_type: responseType.name },
        error,
      );

      throw error;
    }

    this.logger.debug(
      `[${this.constructor.name}] Completed getResponseMode()`,
      "bacd9b7b-39c2-4ea0-b816-7978cecf2e05",
      { parameters, response_mode: responseMode.name, response_type: responseType.name },
    );

    return responseMode;
  }

  /**
   * Redirects the User-Agent to the Identity Provider's Error Page to display a Fatal Error.
   *
   * @param error Fatal Error.
   * @returns Http Redirect Response to the Error Page.
   */
  private redirectToErrorPage(error: unknown): HttpResponse {
    this.logger.debug(
      `[${this.constructor.name}] Called redirectToErrorPage()`,
      "cd814f48-50bf-49f1-b98e-15cce7cb82bd",
      { error },
    );

    const identityProviderError = asIdentityProviderError(error);

    const location = addParametersToUrl(
      this.settings.interactions.errorUrl.href,
      identityProviderError.toJSON(),
      "search",
    );

    const response = new HttpResponse()
      .setStatus(identityProviderError.status)
      .setHeaders(identityProviderError.headers)
      .redirect(location);

    this.logger.debug(
      `[${this.constructor.name}] Completed redirectToErrorPage()`,
      "4ce2c952-8071-46b8-9087-c831c6d95738",
      { error, response },
    );

    return response;
  }

  /**
   * Sets the Session Cookie and reloads the Authorization Endpoint to continue the Authorization Process.
   *
   * @param parameters Parameters of the Authorization Request.
   * @param session Session of the Request.
   * @returns Redirect Response to the Authorization Endpoint with the Session Cookie set.
   */
  private reloadAuthorizationEndpoint(parameters: AuthorizationRequest, session: Session): HttpResponse {
    this.logger.debug(
      `[${this.constructor.name}] Called reloadAuthorizationEndpoint()`,
      "182fed4d-63d9-4aab-8334-27d480f542b6",
      { parameters, session },
    );

    const url = addParametersToUrl(new URL(this.path, this.settings.issuer), parameters, "search");
    const response = new HttpResponse().redirect(url).setCookie(this.settings.cookies.session, session.id);

    this.logger.debug(
      `[${this.constructor.name}] Completed reloadAuthorizationEndpoint()`,
      "8fe4f4c7-8700-42ae-96cf-0f4a6e8b8015",
      { parameters, response, session },
    );

    return response;
  }

  /**
   * Redirects the User-Agent to the Identity Provider's User Registration Page for the User to create an Account in
   * order to proceed with the Authorization Process.
   *
   * @param authorizationTicket Authorization Ticket of the Request.
   * @param display Display of the Request.
   * @returns Http Redirect Response to the User Registration Page.
   */
  private redirectToRegistrationPage(authorizationTicket: AuthorizationTicket, display: Display): HttpResponse {
    this.logger.debug(
      `[${this.constructor.name}] Called redirectToRegistrationPage()`,
      "3b05610a-7007-434c-8e1c-5382a18e9010",
      { authorization_ticket: authorizationTicket, display },
    );

    const parameters: NodeJS.Dict<string> = { authentication_challenge: authorizationTicket.authenticationChallenge };
    const response = display.createHttpResponse(this.settings.interactions.registrationUrl, parameters);

    this.logger.debug(
      `[${this.constructor.name}] Completed redirectToRegistrationPage()`,
      "d48b83ab-62d6-4c1a-b8c8-4cf7468ad9b9",
      { authorization_ticket: authorizationTicket, display, response },
    );

    return response;
  }

  /**
   * Redirects the User-Agent to the Identity Provider's Account Selection Page for the User to select an Account in
   * order to proceed with the Authorization Process.
   *
   * @param authorizationTicket Authorization Ticket of the Request.
   * @param display Display of the Request.
   * @returns Http Redirect Response to the Account Selection Page.
   */
  private redirectToAccountSelectionPage(authorizationTicket: AuthorizationTicket, display: Display): HttpResponse {
    this.logger.debug(
      `[${this.constructor.name}] Called redirectToAccountSelectionPage()`,
      "6ac731ce-2634-4bee-9416-4f33a2f69bc0",
      { authorization_ticket: authorizationTicket, display },
    );

    const parameters: NodeJS.Dict<string> = { authentication_challenge: authorizationTicket.authenticationChallenge };
    const response = display.createHttpResponse(this.settings.interactions.accountSelectionUrl, parameters);

    this.logger.debug(
      `[${this.constructor.name}] Completed redirectToAccountSelectionPage()`,
      "c2f6e08d-e13e-403b-9031-fcba0a093867",
      { authorization_ticket: authorizationTicket, display, response },
    );

    return response;
  }

  /**
   * Redirects the User-Agent to the Identity Provider's Login Page for it to Authenticate the User.
   *
   * @param authorizationTicket Authorization Ticket of the Request.
   * @param display Display of the Request.
   * @returns Http Redirect Response to the Login Page.
   */
  private redirectToLoginPage(authorizationTicket: AuthorizationTicket, display: Display): HttpResponse {
    this.logger.debug(
      `[${this.constructor.name}] Called redirectToLoginPage()`,
      "4d48832f-d67b-4462-a368-d70cb3742a39",
      { authorization_ticket: authorizationTicket, display },
    );

    const parameters: NodeJS.Dict<string> = { authentication_challenge: authorizationTicket.authenticationChallenge };
    const response = display.createHttpResponse(this.settings.interactions.loginUrl, parameters);

    this.logger.debug(
      `[${this.constructor.name}] Completed redirectToLoginPage()`,
      "5bdf73e2-ed2e-4b0b-b6d1-788e4fa0a4d3",
      { authorization_ticket: authorizationTicket, display, response },
    );

    return response;
  }
}
