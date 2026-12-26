import { Inject, InjectAll, Injectable } from "@avarin/dependency-injection";
import { Strings } from "@avarin/primitives/strings";

import type { IdTokenTokenAuthorizationContext } from "../../../contexts/authorization/id-token-token/id-token-token.authorization-context.ts";
import { DataAccess } from "../../../data-access/data-access.ts";
import { Display } from "../../../displays/display.ts";
import type { Client } from "../../../entities/client.ts";
import { InvalidRequestError } from "../../../errors/invalid-request/invalid-request.error.ts";
import { ScopeHandler } from "../../../handlers/scope/scope.handler.ts";
import { Logger } from "../../../loggers/logger.ts";
import type { IdTokenTokenAuthorizationRequest } from "../../../requests/authorization/id-token-token/id-token-token.authorization-request.ts";
import type { ResponseModeName } from "../../../response-modes/response-mode-name.type.ts";
import { ResponseMode } from "../../../response-modes/response-mode.ts";
import type { ResponseTypeName } from "../../../response-types/response-type-name.type.ts";
import { ResponseType } from "../../../response-types/response-type.ts";
import { Settings } from "../../../settings/settings.ts";
import { AuthorizationValidator } from "../authorization-validator.ts";

/**
 * Implementation of the **ID Token & Token** Authorization Validator.
 */
@Injectable()
export class IdTokenTokenAuthorizationValidator extends AuthorizationValidator<IdTokenTokenAuthorizationContext> {
  /**
   * Name of the Response Type that uses this Validator.
   */
  public readonly name: ResponseTypeName = "id_token token";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  protected readonly forbiddenResponseModes: ResponseModeName[] = ["query"];

  /**
   * Instantiates a new ID Token & Token Authorization Validator.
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
    @Inject(Logger) protected override readonly logger: Logger,
    @Inject(DataAccess) protected override readonly dataAccess: DataAccess,
    @Inject(Settings) protected override readonly settings: Settings,
    @Inject(ScopeHandler) protected override readonly scopeHandler: ScopeHandler,
    @InjectAll(ResponseType) protected override readonly responseTypes: ResponseType[],
    @InjectAll(ResponseMode) protected override readonly responseModes: ResponseMode[],
    @InjectAll(Display) protected override readonly displays: Display[],
  ) {
    super(logger, dataAccess, settings, scopeHandler, responseTypes, responseModes, displays);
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
  protected override getScopes(parameters: IdTokenTokenAuthorizationRequest, client: Client): string[] {
    this.logger.debug(`[${this.constructor.name}] Called getScopes()`, "519764a2-03fa-4e97-8fd8-67111449da39", {
      client,
      parameters,
    });

    const scopes = super.getScopes(parameters, client);

    if (!scopes.includes("openid")) {
      const error = new InvalidRequestError('Missing required Scope "openid".');

      this.logger.error(
        `[${this.constructor.name}] Missing required Scope "openid"`,
        "decd0878-ba7e-4bb3-a44a-b400d00a85ad",
        { client, parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(`[${this.constructor.name}] Completed getScopes()`, "341a70eb-6e9e-4f11-8e30-e0c8249897c2", {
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
  protected override getNonce(parameters: IdTokenTokenAuthorizationRequest): string {
    this.logger.debug(`[${this.constructor.name}] Called getNonce()`, "cc9b3fb7-e7fb-46d5-8d87-32e37f796188", {
      parameters,
    });

    if (!("nonce" in parameters) || !Strings.isNonEmpty(parameters.nonce)) {
      const error = new InvalidRequestError('Invalid parameter "nonce".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "nonce"`,
        "feba356d-1666-4803-b016-528e439582cd",
        { parameters },
        error,
      );

      throw error;
    }

    const nonce = parameters.nonce;

    this.logger.debug(`[${this.constructor.name}] Completed getNonce()`, "ef501561-7eed-4acd-bc6e-3379263508f1", {
      nonce,
      parameters,
    });

    return nonce;
  }
}
