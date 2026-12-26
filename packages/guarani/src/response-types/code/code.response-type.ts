import { Inject, Injectable } from "@avarin/dependency-injection";

import type { CodeAuthorizationContext } from "../../contexts/authorization/code/code.authorization-context.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { CodeAuthorizationResponse } from "../../responses/authorization/code/code.authorization-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { ResponseType } from "../response-type.ts";

/**
 * Implementation of the **Code** Response Type.
 *
 * In this Response Type the Client obtains Consent from the User and receives an Authorization Code that has to be
 * exchanged at the Token Endpoint of the Identity Provider for an Access Token.
 *
 * The Authorization Code is returned at the Redirect URI of the Client.
 */
@Injectable()
export class CodeResponseType extends ResponseType {
  /**
   * Name of the Response Type.
   */
  public readonly name: ResponseTypeName = "code";

  /**
   * Default Response Mode of the Response Type.
   */
  public readonly defaultResponseMode: ResponseModeName = "query";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  public readonly forbiddenResponseModes: ResponseModeName[] = [];

  /**
   * Instantiates a new Code Response Type.
   *
   * @param logger Logger of the Identity Provider.
   * @param dataAccess Data Access of the Identity Provider.
   */
  public constructor(
    @Inject(Logger) private readonly logger: Logger,
    @Inject(DataAccess) private readonly dataAccess: DataAccess,
  ) {
    super();
  }

  /**
   * Creates the Code Authorization Response with an Authorization Code to be used by the Client to exchange it for an
   * Access Token at the Token Endpoint.
   *
   * In this part of the Authorization process the Identity Provider checks the Scopes requested by the Client and, if
   * authorized by the User, issues an Authorization Code as a temporary Authorization Grant to the Client.
   *
   * The format of the Authorization Response is as follows:
   *
   * ```json
   * {
   *   "code": "XUFJGWdzVCx8K153POB1XasJB-gUjeAj",
   *   "state": "VGLgcR2TLMhguh7t"
   * }
   * ```
   *
   * Both the Code Challenge and the PKCE used by the Client to generate the PKCE Code Challenge are registered at the
   * application's storage together with the issued Authorization Code for verification at the Token Endpoint.
   *
   * @param context Authorization Context.
   * @returns Authorization Response.
   */
  public async createAuthorizationResponse(context: CodeAuthorizationContext): Promise<CodeAuthorizationResponse> {
    this.logger.debug(
      `[${this.constructor.name}] Called createAuthorizationResponse()`,
      "34a9598e-ada6-47d7-aaa0-0f14bf2daf0f",
      { context },
    );

    const { parameters } = context;

    const login = context.session!.activeLogin!;
    const consent = context.session!.authorizationTicket!.consent!;

    const authorizationCode = await this.dataAccess.authorizationCodeRepository.create(parameters, login, consent);
    const response: CodeAuthorizationResponse = { code: authorizationCode.id };

    this.logger.debug(
      `[${this.constructor.name}] Completed createAuthorizationResponse()`,
      "e2a1dcf7-551f-40fb-a723-a5592d1e9041",
      { context, response },
    );

    return response;
  }
}
