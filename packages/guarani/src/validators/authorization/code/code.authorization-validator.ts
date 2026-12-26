import { Inject, InjectAll, Injectable } from "@avarin/dependency-injection";
import { Strings } from "@avarin/primitives/strings";

import type { CodeAuthorizationContext } from "../../../contexts/authorization/code/code.authorization-context.ts";
import { DataAccess } from "../../../data-access/data-access.ts";
import { Display } from "../../../displays/display.ts";
import { InvalidRequestError } from "../../../errors/invalid-request/invalid-request.error.ts";
import { ScopeHandler } from "../../../handlers/scope/scope.handler.ts";
import { Logger } from "../../../loggers/logger.ts";
import { PKCE } from "../../../pkces/pkce.ts";
import type { CodeAuthorizationRequest } from "../../../requests/authorization/code/code.authorization-request.ts";
import type { ResponseModeName } from "../../../response-modes/response-mode-name.type.ts";
import { ResponseMode } from "../../../response-modes/response-mode.ts";
import type { ResponseTypeName } from "../../../response-types/response-type-name.type.ts";
import { ResponseType } from "../../../response-types/response-type.ts";
import { Settings } from "../../../settings/settings.ts";
import type { ValidationResult } from "../../validation-result.type.ts";
import { AuthorizationValidator } from "../authorization-validator.ts";

/**
 * Implementation of the **Code** Authorization Validator.
 */
@Injectable()
export class CodeAuthorizationValidator extends AuthorizationValidator<CodeAuthorizationContext> {
  /**
   * Name of the Response Type that uses this Validator.
   */
  public readonly name: ResponseTypeName = "code";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  protected readonly forbiddenResponseModes: ResponseModeName[] = [];

  /**
   * Instantiates a new Code Authorization Validator.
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
    context: CodeAuthorizationContext,
  ): Promise<ValidationResult<CodeAuthorizationContext>> {
    this.logger.debug(`[${this.constructor.name}] Called validate()`, "6067ee3a-768c-4603-9ece-39942b144506", {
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

    this.logger.debug(`[${this.constructor.name}] Completed validate()`, "63363efb-6330-4b05-9805-348348388c69", {
      context,
      result,
    });

    return result;
  }

  /**
   * Retrieves the Code Challenge provided by the Client.
   *
   * @param parameters Parameters of the Authorization Request.
   * @returns Code Challenge provided by the Client.
   * @throws {InvalidRequestError} The provided parameter "code_challenge" is invalid.
   */
  protected getCodeChallenge(parameters: CodeAuthorizationRequest): string {
    this.logger.debug(`[${this.constructor.name}] Called getCodeChallenge()`, "67d2dbc9-9b68-455b-bc67-e05b18749d4c", {
      parameters,
    });

    if (!Strings.isNonEmpty(parameters.code_challenge)) {
      const error = new InvalidRequestError('Invalid parameter "code_challenge".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "code_challenge"`,
        "b3f1c7cb-74cc-480a-8d17-431a46d4f945",
        { parameters },
        error,
      );

      throw error;
    }

    const codeChallenge = parameters.code_challenge;

    this.logger.debug(
      `[${this.constructor.name}] Completed getCodeChallenge()`,
      "00680d07-ef6f-4321-8ba4-b9337c170350",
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
  protected getCodeChallengeMethod(parameters: CodeAuthorizationRequest): PKCE {
    this.logger.debug(
      `[${this.constructor.name}] Called getCodeChallengeMethod()`,
      "56628249-71ce-4cba-b8eb-67be0c99beef",
      { parameters },
    );

    if ("code_challenge_method" in parameters && !Strings.isNonEmpty(parameters.code_challenge_method)) {
      const error = new InvalidRequestError('Invalid parameter "code_challenge_method".');

      this.logger.error(
        `[${this.constructor.name}] Invalid parameter "code_challenge_method"`,
        "a33c36a2-c23c-4712-a75f-d21697c0315f",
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
        "815450a9-3c8c-400e-834c-734e696a838b",
        { parameters },
        error,
      );

      throw error;
    }

    this.logger.debug(
      `[${this.constructor.name}] Completed getCodeChallengeMethod()`,
      "5d1d4f02-13bb-4414-9a1c-f37cbdf98b2a",
      { code_challenge_method: codeChallengeMethod.name, parameters },
    );

    return codeChallengeMethod;
  }
}
