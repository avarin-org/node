import { Inject, Injectable } from "@avarin/dependency-injection";
import { Objects } from "@avarin/primitives/objects";

import type { IdTokenTokenAuthorizationContext } from "../../contexts/authorization/id-token-token/id-token-token.authorization-context.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import type { GenerateIdTokenOptions } from "../../handlers/id-token/generate-id-token.options.ts";
import { IdTokenHandler } from "../../handlers/id-token/id-token.handler.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { IdTokenTokenAuthorizationResponse } from "../../responses/authorization/id-token-token/id-token-token.authorization-response.ts";
import { createTokenResponse } from "../../utils/create-token-response/create-token-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { ResponseType } from "../response-type.ts";

/**
 * Implementation of the **ID Token & Token** Response Type.
 *
 * In this Response Type the Client obtains Consent from the User and receives an ID Token and Access Token without the
 * need for a second visit to the Identity Provider.
 *
 * The ID Token and Access Token are returned at the Redirect URI of the Client.
 */
@Injectable()
export class IdTokenTokenResponseType extends ResponseType {
  /**
   * Name of the Response Type.
   */
  public readonly name: ResponseTypeName = "id_token token";

  /**
   * Default Response Mode of the Response Type.
   */
  public readonly defaultResponseMode: ResponseModeName = "fragment";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  public readonly forbiddenResponseModes: ResponseModeName[] = ["query"];

  /**
   * Instantiates a new ID Token & Token Response Type.
   *
   * @param logger Logger of the Identity Provider.
   * @param dataAccess Data Access of the Identity Provider.
   * @param idTokenHandler ID Token Handler of the Identity Provider.
   */
  public constructor(
    @Inject(Logger) private readonly logger: Logger,
    @Inject(DataAccess) private readonly dataAccess: DataAccess,
    @Inject(IdTokenHandler) private readonly idTokenHandler: IdTokenHandler,
  ) {
    super();
  }

  /**
   * Creates and returns the ID Token & Token Authorization Response to the Client.
   *
   * @param context Authorization Context.
   * @returns Authorization Response.
   */
  public async createAuthorizationResponse(
    context: IdTokenTokenAuthorizationContext,
  ): Promise<IdTokenTokenAuthorizationResponse> {
    this.logger.debug(
      `[${this.constructor.name}] Called createAuthorizationResponse()`,
      "0efbb644-c6a6-491a-92b9-7c897af32e32",
      { context },
    );

    const { maxAge, nonce } = context;

    const login = context.session!.activeLogin!;
    const consent = context.session!.authorizationTicket!.consent!;

    const { client, scopes, user } = consent;

    const [accessToken, idToken] = await this.dataAccess.atomic(async () => {
      const generateIdTokenOptions = Objects.removeNullishValues<GenerateIdTokenOptions>({
        maxAge: maxAge ?? undefined!,
        nonce: nonce ?? undefined!,
      });

      const accessToken = await this.dataAccess.accessTokenRepository.create(scopes, client, user, login, null);
      const idToken = await this.idTokenHandler.generateIdToken(login, consent, {
        accessToken,
        ...generateIdTokenOptions,
      });

      return [accessToken, idToken];
    });

    const response = createTokenResponse<IdTokenTokenAuthorizationResponse>(accessToken);
    response.id_token = idToken;

    this.logger.debug(
      `[${this.constructor.name}] Completed createAuthorizationResponse()`,
      "0151fb29-98be-4e0a-9678-466023e4ee03",
      { context, response },
    );

    return response;
  }
}
