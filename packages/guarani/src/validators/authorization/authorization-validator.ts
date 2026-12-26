import { isDeepStrictEqual } from "node:util";

import { Strings } from "@avarin/primitives/strings";

import type { AuthorizationContext } from "../../contexts/authorization/authorization-context.ts";
import type { DataAccess } from "../../data-access/data-access.ts";
import type { Display } from "../../displays/display.ts";
import type { AuthorizationTicket } from "../../entities/authorization-ticket.ts";
import type { Client } from "../../entities/client.ts";
import type { Session } from "../../entities/session.ts";
import { InvalidRequestError } from "../../errors/invalid-request/invalid-request.error.ts";
import type { ScopeHandler } from "../../handlers/scope/scope.handler.ts";
import type { Logger } from "../../loggers/logger.ts";
import type { AuthorizationRequest } from "../../requests/authorization/authorization-request.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { ResponseMode } from "../../response-modes/response-mode.ts";
import type { ResponseTypeName } from "../../response-types/response-type-name.type.ts";
import type { ResponseType } from "../../response-types/response-type.ts";
import type { Settings } from "../../settings/settings.ts";
import type { Prompt } from "../../types/prompt.type.ts";
import type { ValidationResult } from "../validation-result.type.ts";
import { Validator } from "../validator.ts";

/**
 * Validator for the Authorization Endpoint Http Request.
 *
 * It parses the Parameters of the Authorization Request and populates its actors.
 */
export abstract class AuthorizationValidator<
  TContext extends AuthorizationContext = AuthorizationContext,
> extends Validator<TContext> {
  /**
   * Name of the Response Type that uses this Validator.
   */
  public abstract readonly name: ResponseTypeName;

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  protected abstract readonly forbiddenResponseModes: ResponseModeName[];

  /**
   * Supported Prompts.
   */
  readonly #supportedPrompts: Prompt[] = ["consent", "create", "login", "none", "select_account"];

  /**
   * Instantiates a new Authorization Validator.
   *
   * @param logger Logger of the Identity Provider.
   * @param dataAccess Data Access of the Identity Provider.
   * @param settings Settings of the Identity Provider.
   * @param scopeHandler Scope Handler of the Identity Provider.
   * @param responseTypes Response Types of the Identity Provider.
   * @param responseModes Response Modes of the Identity Provider.
   * @param displays Displays of the Identity Provider.
   */
  public constructor(
    protected readonly logger: Logger,
    protected readonly dataAccess: DataAccess,
    protected readonly settings: Settings,
    protected readonly scopeHandler: ScopeHandler,
    protected readonly responseTypes: ResponseType[],
    protected readonly responseModes: ResponseMode[],
    protected readonly displays: Display[],
  ) {
    super();
  }

  /**
   * Validates the Http Request and returns the actors of the Authorization Context.
   *
   * @param context Authorization Context.
   * @returns Authorization Context.
   */
  public async validate(context: TContext): Promise<ValidationResult<TContext>> {
    this.logger.debug(`[${this.constructor.name}] Called validate()`, "806b99fd-832c-41e4-9f0b-2c52b08c6f5b", {
      context,
    });

    let result: ValidationResult<TContext>;

    try {
      context.scopes = this.getScopes(context.parameters, context.client);
      context.state = this.getState(context.parameters);
      context.nonce = this.getNonce(context.parameters);
      context.display = this.getDisplay(context.parameters);
      context.prompts = this.getPrompts(context.parameters);
      context.maxAge = this.getMaxAge(context.parameters);
      context.uiLocales = this.getUiLocales(context.parameters);
      context.idTokenHint = this.getIdTokenHint(context.parameters);
      context.loginHint = this.getLoginHint(context.parameters);
      context.acrValues = this.getAcrValues(context.parameters);
      context.session = await this.findSession(context.request.cookies);

      context.scopes = this.checkOfflineAccessScope(context.scopes, context.prompts, context.responseType);

      if (context.session?.authorizationTicket != null) {
        await this.checkAuthorizationTicket(context.session.authorizationTicket, context.client, context.parameters);
      }

      result = this.createSuccessfulValidationResult(context);
    } catch (error: unknown) {
      result = this.createFailedValidationResult(error);
    }

    this.logger.debug(`[${this.constructor.name}] Completed validate()`, "aa6338b1-d940-4d2b-9322-cd0d1daf8e04", {
      context,
      result,
    });

    return result;
  }

  /**
   * Checks if the provided scope is supported by the Identity Provider and if the Client is allowed to request it, then
   * return the granted scopes for further processing.
   *
   * @param parameters Parameters of the Authorization Request.
   * @param client Client requesting authorization.
   * @returns Scopes granted to the Client.
   * @throws {AccessDeniedError} The Client is not allowed to request the provided Scope.
   * @throws {InvalidRequestError} The provided parameter "scope" is invalid.
   * @throws {InvalidScopeError} The Client requested an unsupported Scope.
   */
  protected getScopes(parameters: AuthorizationRequest, client: Client): string[] {
    this.logger.debug(`[${this.constructor.name}] Called getScopes()`, "3d805d51-5e4a-4bfb-ad41-5c1d75aa286a", {
      client,
      parameters,
    });

    if (!Strings.isNonEmpty(parameters.scope)) {
      const error = new InvalidRequestError('Invalid parameter "scope".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "scope"`,
        "73f82992-2002-4283-b63e-53c50e8cae6d",
        { client, parameters },
        error,
      );

      throw error;
    }

    const scopes = parameters.scope.split(" ");
    this.scopeHandler.checkRequestedScopes(scopes);
    const allowedScopes = this.scopeHandler.getAllowedScopes(client, scopes);

    this.logger.debug(`[${this.constructor.name}] Completed getScopes()`, "3d9e2615-27f4-4770-9279-4a63eec109f5", {
      allowed_scopes: allowedScopes,
      client,
      parameters,
    });

    return allowedScopes;
  }

  /**
   * Checks and returns the State provided by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns State provided by the Client.
   * @throws {InvalidRequestError} The provided parameter "state" is invalid.
   */
  protected getState(parameters: AuthorizationRequest): string | null {
    this.logger.debug(`[${this.constructor.name}] Called getState()`, "575c144a-7b34-47cd-a6da-3a52f3e97e7c", {
      parameters,
    });

    if ("state" in parameters && !Strings.isNonEmpty(parameters.state)) {
      const error = new InvalidRequestError('Invalid parameter "state".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "state"`,
        "ef2ba2e4-3845-4741-9212-195d5f423435",
        { parameters },
        error,
      );

      throw error;
    }

    const state = parameters.state ?? null;

    this.logger.debug(`[${this.constructor.name}] Completed getState()`, "95b4376e-6ddf-409a-93dc-279ef0e3a15f", {
      parameters,
      state,
    });

    return state;
  }

  /**
   * Checks and returns the Nonce provided by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns Nonce provided by the Client.
   * @throws {InvalidRequestError} The provided parameter "nonce" is invalid.
   */
  protected getNonce(parameters: AuthorizationRequest): string | null {
    this.logger.debug(`[${this.constructor.name}] Called getNonce()`, "d5021d0e-6084-481b-a6df-5b7820e42d8a", {
      parameters,
    });

    if ("nonce" in parameters && !Strings.isNonEmpty(parameters.nonce)) {
      const error = new InvalidRequestError('Invalid parameter "nonce".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "nonce"`,
        "29c978fa-715b-4b97-bba2-41da9a8ef260",
        { parameters },
        error,
      );

      throw error;
    }

    const nonce = parameters.nonce ?? null;

    this.logger.debug(`[${this.constructor.name}] Completed getNonce()`, "83d1d346-6dc1-45fd-94b9-216eb0d49835", {
      nonce,
      parameters,
    });

    return nonce;
  }

  /**
   * Retrieves the Display requested by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns Display.
   * @throws {InvalidRequestError} The provided parameter "display" is invalid.
   */
  protected getDisplay(parameters: AuthorizationRequest): Display {
    this.logger.debug(`[${this.constructor.name}] Called getDisplay()`, "87bfc15a-28db-4a10-a416-91f7539d8e3c", {
      parameters,
    });

    if ("display" in parameters && !Strings.isNonEmpty(parameters.display)) {
      const error = new InvalidRequestError('Invalid parameter "display".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "display"`,
        "c79671f1-b7b3-42f2-b4fc-f9e1e2c88c5a",
        { parameters },
        error,
      );

      throw error;
    }

    const displayName = parameters.display ?? "page";
    const display = this.displays.find((display) => display.name === displayName);

    if (typeof display === "undefined") {
      const error = new InvalidRequestError(`Unsupported Display "${displayName}".`);

      this.logger.error(
        `[${this.constructor.name}] Unsupported Display "${displayName}"`,
        "739cd367-963d-4e9c-841b-43647f3520f8",
        { parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(`[${this.constructor.name}] Completed getDisplay()`, "4fa2e5ea-3688-4512-80e7-938bc01f7b32", {
      display: display.name,
      parameters,
    });

    return display;
  }

  /**
   * Returns the Prompts requested by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns Prompts requested by the Client.
   * @throws {InvalidRequestError} The provided parameter "prompt" is invalid.
   */
  protected getPrompts(parameters: AuthorizationRequest): Prompt[] {
    this.logger.debug(`[${this.constructor.name}] Called getPrompts()`, "55bf11a9-ee75-463b-9fd0-d660cc3da3ae", {
      parameters,
    });

    if ("prompt" in parameters && !Strings.isNonEmpty(parameters.prompt)) {
      const error = new InvalidRequestError('Invalid parameter "prompt".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "prompt"`,
        "1334c26c-89d2-4595-9355-faf21f340c9d",
        { parameters },
        error,
      );

      throw error;
    }

    const prompts = (parameters.prompt?.split(" ") ?? []) as Prompt[];

    prompts.forEach((prompt) => {
      if (!this.#supportedPrompts.includes(prompt)) {
        const error = new InvalidRequestError(`Unsupported Prompt "${prompt}".`);

        this.logger.error(
          `[${this.constructor.name}] Unsupported Prompt "${prompt}"`,
          "1e94b0f2-ba3d-4bda-80cc-be274446a2c6",
          { parameters },
          error,
        );

        throw error;
      }
    });

    if (prompts.includes("none") && prompts.length !== 1) {
      const error = new InvalidRequestError('The Prompt "none" must be used by itself.');

      this.logger.error(
        `[${this.constructor.name}] The Prompt "none" must be used by itself`,
        "c41b5e53-b4fb-4aef-80c4-14b989fc72ae",
        { parameters, prompts },
        error,
      );

      throw error;
    }

    if (prompts.includes("create") && prompts.includes("login")) {
      const error = new InvalidRequestError('The Prompts "create" and "login" cannot be used together.');

      this.logger.error(
        `[${this.constructor.name}] The Prompts "create" and "login" cannot be used together`,
        "68dc7d50-1ce6-43fd-b96b-98c51427fa00",
        { parameters, prompts },
        error,
      );

      throw error;
    }

    if (prompts.includes("create") && prompts.includes("select_account")) {
      const error = new InvalidRequestError('The Prompts "create" and "select_account" cannot be used together.');

      this.logger.error(
        `[${this.constructor.name}] The Prompts "create" and "select_account" cannot be used together`,
        "68479db2-699b-4995-9b3e-3539bab00be1",
        { parameters, prompts },
        error,
      );

      throw error;
    }

    if (prompts.includes("login") && prompts.includes("select_account")) {
      const error = new InvalidRequestError('The Prompts "login" and "select_account" cannot be used together.');

      this.logger.error(
        `[${this.constructor.name}] The Prompts "login" and "select_account" cannot be used together`,
        "4320e86d-d99d-45f4-a93e-48def43ff4b9",
        { parameters, prompts },
        error,
      );

      throw error;
    }

    this.logger.debug(`[${this.constructor.name}] Completed getPrompts()`, "f618392c-84f2-4677-abfb-cf43bff8a33d", {
      parameters,
      prompts,
    });

    return prompts;
  }

  /**
   * Checks and returns the parsed Max Age provided by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns Parsed Max Age.
   * @throws {InvalidRequestError} The provided parameter "max_age" is invalid.
   */
  protected getMaxAge(parameters: AuthorizationRequest): number | null {
    this.logger.debug(`[${this.constructor.name}] Called getMaxAge()`, "086f9fb3-6bc4-4c1c-b5f4-34d03036ea3d", {
      parameters,
    });

    if (!("max_age" in parameters)) {
      this.logger.debug(`[${this.constructor.name}] Completed getMaxAge()`, "d66e4421-1525-402c-adf9-75b518c81aa6", {
        max_age: null,
        parameters,
      });

      return null;
    }

    if (!/^(0|[1-9]\d*)$/gu.test(parameters.max_age)) {
      const error = new InvalidRequestError('Invalid parameter "max_age".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "max_age"`,
        "73706208-2ad3-4568-8801-23289008a6db",
        { parameters },
        error,
      );

      throw error;
    }

    const maxAge = Number.parseInt(parameters.max_age, 10);
    const minimumMaxAge = this.settings.minimumMaxAge;

    if (maxAge !== 0 && maxAge < minimumMaxAge) {
      const error = new InvalidRequestError(
        "The provided Max Age is smaller than the allowed by the Identity Provider.",
      );

      this.logger.error(
        `[${this.constructor.name}] The provided Max Age is smaller than the allowed by the Identity Provider`,
        "05a81fec-1ffb-4b07-8aa6-342e09b6ae8b",
        { parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(`[${this.constructor.name}] Completed getMaxAge()`, "0159bd86-ab4e-4e23-af2f-0579f4d69cf7", {
      max_age: maxAge,
      parameters,
    });

    return maxAge;
  }

  /**
   * Checks and returns the UI Locales requested by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns UI Locales requested by the Client.
   * @throws {InvalidRequestError} The provided parameter "ui_locales" is invalid.
   */
  protected getUiLocales(parameters: AuthorizationRequest): string[] {
    this.logger.debug(`[${this.constructor.name}] Called getUiLocales()`, "0a521a8a-963e-48b4-99ce-c98a92a25cdd", {
      parameters,
    });

    if ("ui_locales" in parameters && !Strings.isNonEmpty(parameters.ui_locales)) {
      const error = new InvalidRequestError('Invalid parameter "ui_locales".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "ui_locales"`,
        "57d51d19-e2ba-4e21-a852-17c454985d9d",
        { parameters },
        error,
      );

      throw error;
    }

    const uiLocales = parameters.ui_locales?.split(" ") ?? [];

    uiLocales.forEach((uiLocale) => {
      if (!this.settings.uiLocales.includes(uiLocale)) {
        const error = new InvalidRequestError(`Unsupported UI Locale "${uiLocale}".`);

        this.logger.error(
          `[${this.constructor.name}] Unsupported UI Locale "${uiLocale}"`,
          "f53991a0-2891-4155-ac41-dec761a4d6ca",
          { parameters },
          error,
        );

        throw error;
      }
    });

    this.logger.debug(`[${this.constructor.name}] Completed getUiLocales()`, "0e319c2e-15c3-4f14-9f32-12e6d748274d", {
      parameters,
      ui_locales: uiLocales,
    });

    return uiLocales;
  }

  /**
   * Checks and returns the ID Token Hint provided by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns ID Token Hint provided by the Client.
   * @throws {InvalidRequestError} The provided parameter "id_token_hint" is invalid.
   */
  protected getIdTokenHint(parameters: AuthorizationRequest): string | null {
    this.logger.debug(`[${this.constructor.name}] Called getIdTokenHint()`, "960de523-3e1f-4c04-a91d-ff5456ba31b7", {
      parameters,
    });

    if ("id_token_hint" in parameters) {
      if (this.settings.idTokenSignatureAlgorithms.length === 0) {
        const error = new InvalidRequestError("The Identity Provider does not support ID Tokens.");

        this.logger.error(
          `[${this.constructor.name}] The Identity Provider does not support ID Tokens`,
          "d29a78a7-d4be-46ff-a80e-7d877910110e",
          { parameters },
          error,
        );

        throw error;
      }

      if (!Strings.isNonEmpty(parameters.id_token_hint)) {
        const error = new InvalidRequestError('Invalid parameter "id_token_hint".');

        this.logger.error(
          `[${this.constructor.name}] Invalid parameter "id_token_hint"`,
          "85e4ddc3-7d7a-415e-b541-d2390fc95c8a",
          { parameters },
          error,
        );

        throw error;
      }
    }

    const idTokenHint = parameters.id_token_hint ?? null;

    this.logger.debug(`[${this.constructor.name}] Completed getIdTokenHint()`, "8280bf7e-19bf-4f77-a6de-668535c2a3a2", {
      id_token_hint: idTokenHint,
      parameters,
    });

    return idTokenHint;
  }

  /**
   * Checks and returns the Login Hint provided by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns Login Hint provided by the Client.
   * @throws {InvalidRequestError} The provided parameter "login_hint" is invalid.
   */
  protected getLoginHint(parameters: AuthorizationRequest): string | null {
    this.logger.debug(`[${this.constructor.name}] Called getLoginHint()`, "41b11092-ef91-4a3e-b8d7-468fa61bedcd", {
      parameters,
    });

    if ("login_hint" in parameters && !Strings.isNonEmpty(parameters.login_hint)) {
      const error = new InvalidRequestError('Invalid parameter "login_hint".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "login_hint"`,
        "e9ced8cc-cf96-4030-b64b-ea8db978e373",
        { parameters },
        error,
      );

      throw error;
    }

    const loginHint = parameters.login_hint ?? null;

    this.logger.debug(`[${this.constructor.name}] Completed getLoginHint()`, "9f4009e8-f66e-4339-944e-a489b90b8b4d", {
      login_hint: loginHint,
      parameters,
    });

    return loginHint;
  }

  /**
   * Checks and returns the Authentication Context Class References requested by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns Authentication Context Class References requested by the Client.
   * @throws {InvalidRequestError} The provided parameter "acr_values" is invalid.
   */
  protected getAcrValues(parameters: AuthorizationRequest): string[] {
    this.logger.debug(`[${this.constructor.name}] Called getAcrValues()`, "320cbdff-bca2-4795-9d6b-59ce9e3a277c", {
      parameters,
    });

    if ("acr_values" in parameters && !Strings.isNonEmpty(parameters.acr_values)) {
      const error = new InvalidRequestError('Invalid parameter "acr_values".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "acr_values"`,
        "867e564f-2ce6-44b7-86f7-12bf02dd81c4",
        { parameters },
        error,
      );

      throw error;
    }

    const acrValues = parameters.acr_values?.split(" ") ?? [];

    acrValues.forEach((acrValue) => {
      if (!this.settings.acrValues.includes(acrValue)) {
        const error = new InvalidRequestError(`Unsupported Authentication Context Class Reference "${acrValue}".`);

        this.logger.error(
          `[${this.constructor.name}] Unsupported Authentication Context Class Reference "${acrValue}"`,
          "7e7b042d-417d-4398-bbd7-0c6bb19898f6",
          { parameters },
          error,
        );

        throw error;
      }
    });

    this.logger.debug(`[${this.constructor.name}] Completed getAcrValues()`, "ef1e7a3d-73a1-422c-9509-aec0a9f4b64a", {
      acr_values: acrValues,
      parameters,
    });

    return acrValues;
  }

  /**
   * Searches the application's storage for a Session based on the Identifier in the Cookies of the Http Request.
   *
   * @param cookies Cookies of the Authorization Request.
   * @returns Session based on the Cookies.
   * @throws {InvalidRequestError} The provided Session Cookie is invalid.
   */
  protected async findSession(cookies: NodeJS.Dict<unknown>): Promise<Session | null> {
    this.logger.debug(`[${this.constructor.name}] Called findSession()`, "807c761b-6b06-4880-ad16-990e92676903", {
      cookies,
    });

    const { session: sessionCookie } = this.settings.cookies;

    if (!(sessionCookie in cookies)) {
      this.logger.debug(`[${this.constructor.name}] Completed findSession()`, "74bc16ac-b0f2-4623-9a00-48122ad328ec", {
        cookies,
        session_id: null,
      });

      return null;
    }

    if (!Strings.isNonEmpty(cookies[sessionCookie])) {
      const error = new InvalidRequestError("Failed to authenticate the Client.");

      this.logger.error(
        `[${this.constructor.name}] The Cookie "${sessionCookie}" must be a non-empty string`,
        "91c667dc-17f2-4cd8-8810-04b72382d109",
        { cookies },
        error,
      );

      throw error;
    }

    const sessionId = cookies[sessionCookie];
    const session = await this.dataAccess.sessionRepository.findById(sessionId);

    this.logger.debug(`[${this.constructor.name}] Completed findSession()`, "82c262b5-4df7-49dc-996a-bc565f0c584d", {
      cookies,
      session,
    });

    return session;
  }

  /**
   * Checks the offline_access Scope conditions for the Authorization Request.
   *
   * @param scopes Scopes requested by the Client.
   * @param prompts Prompts requested by the Client.
   * @param responseType Response Type requested by the Client.
   * @returns Allowed Scopes after checking for Offline Access conditions.
   */
  protected checkOfflineAccessScope(scopes: string[], prompts: Prompt[], responseType: ResponseType): string[] {
    this.logger.debug(
      `[${this.constructor.name}] Called checkOfflineAccessScope()`,
      "260f1547-beeb-4b21-adc9-59273d5a5eed",
      { prompts, response_type: responseType.name, scopes },
    );

    if (scopes.includes("offline_access") && (!prompts.includes("consent") || responseType.name !== "code")) {
      this.logger.debug(
        `[${this.constructor.name}] Removing "offline_access" scope`,
        "72b2b93c-21bb-449c-a032-dfde4ecfd007",
        { prompts, response_type: responseType.name, scopes },
      );

      scopes = scopes.filter((scope) => scope !== "offline_access");
    }

    this.logger.debug(
      `[${this.constructor.name}] Completed checkOfflineAccessScope()`,
      "5d86c126-4efe-4057-9111-079fff17f3ec",
      { prompts, response_type: responseType.name, scopes },
    );

    return scopes;
  }

  /**
   * Checks if the provided Authorization Ticket is valid.
   *
   * @param authorizationTicket Authorization Ticket of the Request.
   * @param client Client requesting authorization.
   * @param parameters Parameters of the Authorization Request.
   * @throws {InvalidRequestError} The provided Authorization Ticket is invalid.
   */
  protected async checkAuthorizationTicket(
    authorizationTicket: AuthorizationTicket,
    client: Client,
    parameters: AuthorizationRequest,
  ): Promise<void> {
    this.logger.debug(
      `[${this.constructor.name}] Called checkAuthorizationTicket()`,
      "63571aea-2c2f-4a41-817c-15b57e976ad4",
      { authorization_ticket: authorizationTicket, client, parameters },
    );

    if (!Strings.compare(client.id, authorizationTicket.client.id)) {
      await this.dataAccess.authorizationTicketRepository.remove(authorizationTicket);

      const error = new InvalidRequestError("Invalid Authorization Ticket.");

      this.logger.error(
        `[${this.constructor.name}] Invalid Authorization Ticket`,
        "2fb222ee-bc9c-4d8f-9d5c-92582e56ec7d",
        { authorization_ticket: authorizationTicket, client, parameters },
        error,
      );

      throw error;
    }

    if (new Date() > authorizationTicket.expiresAt) {
      await this.dataAccess.authorizationTicketRepository.remove(authorizationTicket);

      const error = new InvalidRequestError("Expired Authorization Ticket.");

      this.logger.error(
        `[${this.constructor.name}] Expired Authorization Ticket`,
        "b4efe738-033e-4041-9d87-2921f2185276",
        { authorization_ticket: authorizationTicket, client, parameters },
        error,
      );

      throw error;
    }

    if (!isDeepStrictEqual(parameters, authorizationTicket.parameters, { skipPrototype: true })) {
      await this.dataAccess.authorizationTicketRepository.remove(authorizationTicket);

      const error = new InvalidRequestError("One or more parameters changed since the initial Authorization Request.");

      this.logger.error(
        `[${this.constructor.name}] One or more parameters changed since the initial Authorization Request`,
        "80670caa-b8b3-4bd9-84bf-0b4a496c4169",
        { authorization_ticket: authorizationTicket, client, parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(
      `[${this.constructor.name}] Completed checkAuthorizationTicket()`,
      "6ec4ca4b-358b-4b44-9676-b29c79ae32e1",
      { authorization_ticket: authorizationTicket, client, parameters },
    );
  }
}
