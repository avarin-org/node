import { Inject, InjectAll, Injectable } from "@avarin/dependency-injection";
import { Strings } from "@avarin/primitives/strings";

import type { CodeIdTokenTokenAuthorizationContext } from "../../../contexts/authorization/code-id-token-token/code-id-token-token.authorization-context.ts";
import { DataAccess } from "../../../data-access/data-access.ts";
import { Display } from "../../../displays/display.ts";
import type { Client } from "../../../entities/client.ts";
import { InvalidRequestError } from "../../../errors/invalid-request/invalid-request.error.ts";
import { ScopeHandler } from "../../../handlers/scope/scope.handler.ts";
import { Logger } from "../../../loggers/logger.ts";
import { PKCE } from "../../../pkces/pkce.ts";
import type { CodeIdTokenTokenAuthorizationRequest } from "../../../requests/authorization/code-id-token-token/code-id-token-token.authorization-request.ts";
import type { ResponseModeName } from "../../../response-modes/response-mode-name.type.ts";
import { ResponseMode } from "../../../response-modes/response-mode.ts";
import type { ResponseTypeName } from "../../../response-types/response-type-name.type.ts";
import { ResponseType } from "../../../response-types/response-type.ts";
import { Settings } from "../../../settings/settings.ts";
import type { ValidationResult } from "../../validation-result.type.ts";
import { AuthorizationValidator } from "../authorization-validator.ts";

/**
 * Implementation of the **Code & ID Token & Token** Authorization Validator.
 */
@Injectable()
export class CodeIdTokenTokenAuthorizationValidator extends AuthorizationValidator<CodeIdTokenTokenAuthorizationContext> {
  /**
   * Name of the Response Type that uses this Validator.
   */
  public readonly name: ResponseTypeName = "code id_token token";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  protected readonly forbiddenResponseModes: ResponseModeName[] = ["query"];

  /**
   * Instantiates a new Code & ID Token & Token Authorization Validator.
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
    context: CodeIdTokenTokenAuthorizationContext,
  ): Promise<ValidationResult<CodeIdTokenTokenAuthorizationContext>> {
    this.logger.debug(`[${this.constructor.name}] Called validate()`, "6fd747e2-a8d8-497b-b4a0-f19005d3b66a", {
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

    this.logger.debug(`[${this.constructor.name}] Completed validate()`, "a6615e1a-38b0-4e6c-b61d-25de850015bd", {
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
  protected override getScopes(parameters: CodeIdTokenTokenAuthorizationRequest, client: Client): string[] {
    this.logger.debug(`[${this.constructor.name}] Called getScopes()`, "7aa00897-4f42-4bd3-8742-32a29a02ae85", {
      client,
      parameters,
    });

    const scopes = super.getScopes(parameters, client);

    if (!scopes.includes("openid")) {
      const error = new InvalidRequestError('Missing required Scope "openid".');

      this.logger.error(
        `[${this.constructor.name}] Missing required Scope "openid"`,
        "df69b66b-5ccf-42d2-92fe-c4b37cf62cce",
        { client, parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(`[${this.constructor.name}] Completed getScopes()`, "112994ce-db54-4865-b29e-75fa438c2511", {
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
  protected override getNonce(parameters: CodeIdTokenTokenAuthorizationRequest): string {
    this.logger.debug(`[${this.constructor.name}] Called getNonce()`, "45a87702-7501-48a9-8f21-86211d93ba31", {
      parameters,
    });

    if (!("nonce" in parameters) || !Strings.isNonEmpty(parameters.nonce)) {
      const error = new InvalidRequestError('Invalid parameter "nonce".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "nonce"`,
        "54a7fb4a-fa79-4283-a5f7-a7ef190a5ee5",
        { parameters },
        error,
      );

      throw error;
    }

    const nonce = parameters.nonce;

    this.logger.debug(`[${this.constructor.name}] Completed getNonce()`, "1cd528c5-ae99-42e4-a510-4459cfceb696", {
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
  protected getCodeChallenge(parameters: CodeIdTokenTokenAuthorizationRequest): string {
    this.logger.debug(`[${this.constructor.name}] Called getCodeChallenge()`, "52dc2eff-2dc6-49d6-bfed-d11342ebb095", {
      parameters,
    });

    if (!Strings.isNonEmpty(parameters.code_challenge)) {
      const error = new InvalidRequestError('Invalid parameter "code_challenge".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "code_challenge"`,
        "799109fc-adc1-4a0b-b444-a6f9f155e6d2",
        { parameters },
        error,
      );

      throw error;
    }

    const codeChallenge = parameters.code_challenge;

    this.logger.debug(
      `[${this.constructor.name}] Completed getCodeChallenge()`,
      "677aadf8-3b90-49a5-affd-b658fc57f08b",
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
  protected getCodeChallengeMethod(parameters: CodeIdTokenTokenAuthorizationRequest): PKCE {
    this.logger.debug(
      `[${this.constructor.name}] Called getCodeChallengeMethod()`,
      "6b1bd0a9-4f2d-4a0f-b834-9cdda530d7d4",
      { parameters },
    );

    if ("code_challenge_method" in parameters && !Strings.isNonEmpty(parameters.code_challenge_method)) {
      const error = new InvalidRequestError('Invalid parameter "code_challenge_method".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "code_challenge_method"`,
        "d432637d-b084-485f-bf5e-b81419b2df6a",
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
        "916044ee-49d8-420c-8870-0c4fae9ba2ad",
        { parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(
      `[${this.constructor.name}] Completed getCodeChallengeMethod()`,
      "0b7e06eb-1cb4-4864-9eae-6bbc30932505",
      { code_challenge_method: codeChallengeMethod.name, parameters },
    );

    return codeChallengeMethod;
  }
}
