import { Inject, InjectAll, Injectable } from "@avarin/dependency-injection";
import { Strings } from "@avarin/primitives/strings";

import type { IdTokenAuthorizationContext } from "../../../contexts/authorization/id-token/id-token.authorization-context.ts";
import { DataAccess } from "../../../data-access/data-access.ts";
import { Display } from "../../../displays/display.ts";
import type { Client } from "../../../entities/client.ts";
import { InvalidRequestError } from "../../../errors/invalid-request/invalid-request.error.ts";
import { ScopeHandler } from "../../../handlers/scope/scope.handler.ts";
import { Logger } from "../../../loggers/logger.ts";
import type { IdTokenAuthorizationRequest } from "../../../requests/authorization/id-token/id-token.authorization-request.ts";
import type { ResponseModeName } from "../../../response-modes/response-mode-name.type.ts";
import { ResponseMode } from "../../../response-modes/response-mode.ts";
import type { ResponseTypeName } from "../../../response-types/response-type-name.type.ts";
import { ResponseType } from "../../../response-types/response-type.ts";
import { Settings } from "../../../settings/settings.ts";
import { AuthorizationValidator } from "../authorization-validator.ts";

/**
 * Implementation of the **ID Token** Authorization Validator.
 */
@Injectable()
export class IdTokenAuthorizationValidator extends AuthorizationValidator<IdTokenAuthorizationContext> {
  /**
   * Name of the Response Type that uses this Validator.
   */
  public readonly name: ResponseTypeName = "id_token";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  protected readonly forbiddenResponseModes: ResponseModeName[] = ["query"];

  /**
   * Instantiates a new ID Token Authorization Validator.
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
  protected override getScopes(parameters: IdTokenAuthorizationRequest, client: Client): string[] {
    this.logger.debug(`[${this.constructor.name}] Called getScopes()`, "89d9e34d-cdf3-4525-8999-976f2656bd3c", {
      client,
      parameters,
    });

    const scopes = super.getScopes(parameters, client);

    if (!scopes.includes("openid")) {
      const error = new InvalidRequestError('Missing required Scope "openid".');

      this.logger.error(
        `[${this.constructor.name}] Missing required Scope "openid"`,
        "a39eab70-3a5b-46f4-85ba-e0d15923b18c",
        { client, parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(`[${this.constructor.name}] Completed getScopes()`, "dac33f50-af06-4fe2-9fa6-b4a078d7041a", {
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
  protected override getNonce(parameters: IdTokenAuthorizationRequest): string {
    this.logger.debug(`[${this.constructor.name}] Called getNonce()`, "42bf3068-8a39-4291-8253-d4d26b3af5de", {
      parameters,
    });

    if (!("nonce" in parameters) || !Strings.isNonEmpty(parameters.nonce)) {
      const error = new InvalidRequestError('Invalid parameter "nonce".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "nonce"`,
        "b47df73e-909f-451d-a6f0-7a2113abe24d",
        { parameters },
        error,
      );

      throw error;
    }

    const nonce = parameters.nonce;

    this.logger.debug(`[${this.constructor.name}] Completed getNonce()`, "6cb3db8b-31e3-4013-b71b-01a42a126c1a", {
      nonce,
      parameters,
    });

    return nonce;
  }
}
