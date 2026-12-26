import { Inject, InjectAll, Injectable } from "@avarin/dependency-injection";

import type { TokenAuthorizationContext } from "../../../contexts/authorization/token/token.authorization-context.ts";
import { DataAccess } from "../../../data-access/data-access.ts";
import { Display } from "../../../displays/display.ts";
import { ScopeHandler } from "../../../handlers/scope/scope.handler.ts";
import { Logger } from "../../../loggers/logger.ts";
import type { ResponseModeName } from "../../../response-modes/response-mode-name.type.ts";
import { ResponseMode } from "../../../response-modes/response-mode.ts";
import type { ResponseTypeName } from "../../../response-types/response-type-name.type.ts";
import { ResponseType } from "../../../response-types/response-type.ts";
import { Settings } from "../../../settings/settings.ts";
import { AuthorizationValidator } from "../authorization-validator.ts";

/**
 * Implementation of the **Token** Authorization Validator.
 */
@Injectable()
export class TokenAuthorizationValidator extends AuthorizationValidator<TokenAuthorizationContext> {
  /**
   * Name of the Response Type that uses this Validator.
   */
  public readonly name: ResponseTypeName = "token";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  protected readonly forbiddenResponseModes: ResponseModeName[] = ["query"];

  /**
   * Instantiates a new Token Authorization Validator.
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
}
