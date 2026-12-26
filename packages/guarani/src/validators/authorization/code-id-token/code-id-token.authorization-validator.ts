import { Inject, InjectAll, Injectable } from "@avarin/dependency-injection";
import { Strings } from "@avarin/primitives/strings";

import type { CodeIdTokenAuthorizationContext } from "../../../contexts/authorization/code-id-token/code-id-token.authorization-context.ts";
import { DataAccess } from "../../../data-access/data-access.ts";
import { Display } from "../../../displays/display.ts";
import type { Client } from "../../../entities/client.ts";
import { InvalidRequestError } from "../../../errors/invalid-request/invalid-request.error.ts";
import { ScopeHandler } from "../../../handlers/scope/scope.handler.ts";
import { Logger } from "../../../loggers/logger.ts";
import { PKCE } from "../../../pkces/pkce.ts";
import type { CodeIdTokenAuthorizationRequest } from "../../../requests/authorization/code-id-token/code-id-token.authorization-request.ts";
import type { ResponseModeName } from "../../../response-modes/response-mode-name.type.ts";
import { ResponseMode } from "../../../response-modes/response-mode.ts";
import type { ResponseTypeName } from "../../../response-types/response-type-name.type.ts";
import { ResponseType } from "../../../response-types/response-type.ts";
import { Settings } from "../../../settings/settings.ts";
import type { ValidationResult } from "../../validation-result.type.ts";
import { AuthorizationValidator } from "../authorization-validator.ts";

/**
 * Implementation of the **Code & ID Token** Authorization Validator.
 */
@Injectable()
export class CodeIdTokenAuthorizationValidator extends AuthorizationValidator<CodeIdTokenAuthorizationContext> {
  /**
   * Name of the Response Type that uses this Validator.
   */
  public readonly name: ResponseTypeName = "code id_token";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  protected readonly forbiddenResponseModes: ResponseModeName[] = ["query"];

  /**
   * Instantiates a new Code & ID Token Authorization Validator.
   *
   * @param logger Logger of the Identity Provider.
   * @param dataAccess Data Access of the Identity Provider.
   * @param settings Settings of the Identity Provider.
   * @param scopeHandler Scope Handler of the Identity Provider.
   * @param responseTypes Response Types of the Identity Provider.
   * @param responseModes Response Modes of the Identity Provider.
   * @param displays Displays of the Identity Provider.
   * @param pkces PKCEs of the Identity Provider.
   */
  public constructor(
    @Inject(Logger) protected override readonly logger: Logger,
    @Inject(DataAccess) protected override readonly dataAccess: DataAccess,
    @Inject(Settings) protected override readonly settings: Settings,
    @Inject(ScopeHandler) protected override readonly scopeHandler: ScopeHandler,
    @InjectAll(ResponseType) protected override readonly responseTypes: ResponseType[],
    @InjectAll(ResponseMode) protected override readonly responseModes: ResponseMode[],
    @InjectAll(Display) protected override readonly displays: Display[],
    @InjectAll(PKCE) protected readonly pkces: PKCE[],
  ) {
    super(logger, dataAccess, settings, scopeHandler, responseTypes, responseModes, displays);
  }

  /**
   * Validates the Http Authorization Request and returns the actors of the Authorization Context.
   *
   * @param context Authorization Context.
   * @returns Authorization Context.
   */
  public override async validate(
    context: CodeIdTokenAuthorizationContext,
  ): Promise<ValidationResult<CodeIdTokenAuthorizationContext>> {
    this.logger.debug(`[${this.constructor.name}] Called validate()`, "7925112d-8169-408c-a878-1be3a2656133", {
      context,
    });

    let result = await super.validate(context);

    if (!result.isValid) {
      return result;
    }

    try {
      result.context.codeChallenge = this.getCodeChallenge(result.context.parameters);
      result.context.codeChallengeMethod = this.getCodeChallengeMethod(result.context.parameters);
    } catch (error: unknown) {
      result = this.createFailedValidationResult(error);
    }

    this.logger.debug(`[${this.constructor.name}] Completed validate()`, "55ecd288-29fc-493c-b665-2b5c37200519", {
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
  protected override getScopes(parameters: CodeIdTokenAuthorizationRequest, client: Client): string[] {
    this.logger.debug(`[${this.constructor.name}] Called getScopes()`, "48be36c3-5c45-4dfd-829b-b6e40217db1e", {
      client,
      parameters,
    });

    const scopes = super.getScopes(parameters, client);

    if (!scopes.includes("openid")) {
      const error = new InvalidRequestError('Missing required Scope "openid".');

      this.logger.error(
        `[${this.constructor.name}] Missing required Scope "openid"`,
        "0519720b-d7c3-4edb-9860-4b52dfe24bb9",
        { client, parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(`[${this.constructor.name}] Completed getScopes()`, "2bf2594b-8964-4ba5-9474-0cd3f92c9cc1", {
      allowed_scopes: scopes,
      client,
      parameters,
    });

    return scopes;
  }

  /**
   * Checks and returns the Nonce provided by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns Nonce provided by the Client.
   * @throws {InvalidRequestError} The provided parameter "nonce" is invalid.
   */
  protected override getNonce(parameters: CodeIdTokenAuthorizationRequest): string {
    this.logger.debug(`[${this.constructor.name}] Called getNonce()`, "3707d474-55bc-408a-a6a2-bec72ebdefac", {
      parameters,
    });

    if (!("nonce" in parameters) || !Strings.isNonEmpty(parameters.nonce)) {
      const error = new InvalidRequestError('Invalid parameter "nonce".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "nonce"`,
        "43bac8b4-976b-4f64-b83d-9c24496d70d8",
        { parameters },
        error,
      );

      throw error;
    }

    const nonce = parameters.nonce;

    this.logger.debug(`[${this.constructor.name}] Completed getNonce()`, "2c7c66e4-ec4d-459c-9415-bb35f8592589", {
      nonce,
      parameters,
    });

    return nonce;
  }

  /**
   * Retrieves the Code Challenge provided by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns Code Challenge provided by the Client.
   * @throws {InvalidRequestError} The provided parameter "code_challenge" is invalid.
   */
  protected getCodeChallenge(parameters: CodeIdTokenAuthorizationRequest): string {
    this.logger.debug(`[${this.constructor.name}] Called getCodeChallenge()`, "68699f0c-b0af-4a32-a739-d38b5b3979b6", {
      parameters,
    });

    if (!Strings.isNonEmpty(parameters.code_challenge)) {
      const error = new InvalidRequestError('Invalid parameter "code_challenge".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "code_challenge"`,
        "167ff4fb-5c1b-4326-b1ac-8f88d166f80a",
        { parameters },
        error,
      );

      throw error;
    }

    const codeChallenge = parameters.code_challenge;

    this.logger.debug(
      `[${this.constructor.name}] Completed getCodeChallenge()`,
      "4b632c55-ed66-42e2-99ab-44da4c5d3773",
      { code_challenge: codeChallenge, parameters },
    );

    return codeChallenge;
  }

  /**
   * Retrieves the PKCE Method requested by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns PKCE Method requested by the Client.
   * @throws {InvalidRequestError} The provided parameter "code_challenge_method" is invalid.
   */
  protected getCodeChallengeMethod(parameters: CodeIdTokenAuthorizationRequest): PKCE {
    this.logger.debug(
      `[${this.constructor.name}] Called getCodeChallengeMethod()`,
      "0f32643f-5086-452c-af82-50169d57b37a",
      { parameters },
    );

    if ("code_challenge_method" in parameters && !Strings.isNonEmpty(parameters.code_challenge_method)) {
      const error = new InvalidRequestError('Invalid parameter "code_challenge_method".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "code_challenge_method"`,
        "76858191-8ba9-4c96-b078-0f90389557a6",
        { parameters },
        error,
      );

      throw error;
    }

    const codeChallengeMethodName = parameters.code_challenge_method ?? "S256";
    const codeChallengeMethod = this.pkces.find((pkceMethod) => pkceMethod.name === codeChallengeMethodName);

    if (typeof codeChallengeMethod === "undefined") {
      const error = new InvalidRequestError(`Unsupported Code Challenge Method "${codeChallengeMethodName}".`);

      this.logger.error(
        `[${this.constructor.name}] Unsupported Code Challenge Method "${codeChallengeMethodName}"`,
        "1d98304a-401c-48b5-a284-fc16446ec395",
        { parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(
      `[${this.constructor.name}] Completed getCodeChallengeMethod()`,
      "fe9875ea-11c4-42c6-8b8d-18fa701b8dc8",
      { code_challenge_method: codeChallengeMethod.name, parameters },
    );

    return codeChallengeMethod;
  }
}
