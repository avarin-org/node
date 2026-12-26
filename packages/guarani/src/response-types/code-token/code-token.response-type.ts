import { Inject, Injectable } from "@avarin/dependency-injection";

import type { CodeTokenAuthorizationContext } from "../../contexts/authorization/code-token/code-token.authorization-context.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { CodeTokenAuthorizationResponse } from "../../responses/authorization/code-token/code-token.authorization-response.ts";
import { createTokenResponse } from "../../utils/create-token-response/create-token-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { ResponseType } from "../response-type.ts";

/**
 * Implementation of the **Code & Token** Response Type.
 *
 * In this Response Type the Client obtains Consent from the User and receives an Authorization Code that has to be
 * exchanged at the Token Endpoint of the Identity Provider for an Access Token, and an Access token directly from the
 * Authorization Endpoint.
 *
 * The Authorization Code and Access Token are returned at the Redirect URI of the Client.
 */
@Injectable()
export class CodeTokenResponseType extends ResponseType {
  /**
   * Name of the Response Type.
   */
  public readonly name: ResponseTypeName = "code token";

  /**
   * Default Response Mode of the Response Type.
   */
  public readonly defaultResponseMode: ResponseModeName = "fragment";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  public readonly forbiddenResponseModes: ResponseModeName[] = ["query"];

  /**
   * Instantiates a new Code & Token Response Type.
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
   * Creates and returns an Authorization Code & Access Token Response to the Client.
   *
   * @param context Authorization Context.
   * @returns Authorization Response.
   */
  public async createAuthorizationResponse(
    context: CodeTokenAuthorizationContext,
  ): Promise<CodeTokenAuthorizationResponse> {
    this.logger.debug(
      `[${this.constructor.name}] Called createAuthorizationResponse()`,
      "9f366a6e-267e-4830-b3bc-1ca9ec8c77ee",
      { context },
    );

    const { parameters } = context;

    const login = context.session!.activeLogin!;
    const consent = context.session!.authorizationTicket!.consent!;

    const { client, scopes, user } = consent;

    const [accessToken, authorizationCode] = await this.dataAccess.atomic(async () => {
      const accessToken = await this.dataAccess.accessTokenRepository.create(scopes, client, user, login, null);
      const authorizationCode = await this.dataAccess.authorizationCodeRepository.create(parameters, login, consent);

      return [accessToken, authorizationCode];
    });

    const response = createTokenResponse<CodeTokenAuthorizationResponse>(accessToken);
    response.code = authorizationCode.id;

    this.logger.debug(
      `[${this.constructor.name}] Completed createAuthorizationResponse()`,
      "66960b5c-90fa-425d-a4ec-44aae46bbdf9",
      { context, response },
    );

    return response;
  }
}
