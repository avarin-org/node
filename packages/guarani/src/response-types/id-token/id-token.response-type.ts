import { Inject, Injectable } from "@avarin/dependency-injection";
import { Objects } from "@avarin/primitives/objects";

import type { IdTokenAuthorizationContext } from "../../contexts/authorization/id-token/id-token.authorization-context.ts";
import type { GenerateIdTokenOptions } from "../../handlers/id-token/generate-id-token.options.ts";
import { IdTokenHandler } from "../../handlers/id-token/id-token.handler.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { IdTokenAuthorizationResponse } from "../../responses/authorization/id-token/id-token.authorization-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { ResponseType } from "../response-type.ts";

/**
 * Implementation of the **ID Token** Response Type.
 *
 * In this Response Type the Client obtains Consent from the User and receives an ID Token without the need for a second
 * visit to the Identity Provider.
 *
 * The ID Token is returned at the Redirect URI of the Client.
 */
@Injectable()
export class IdTokenResponseType extends ResponseType {
  /**
   * Name of the Response Type.
   */
  public readonly name: ResponseTypeName = "id_token";

  /**
   * Default Response Mode of the Response Type.
   */
  public readonly defaultResponseMode: ResponseModeName = "fragment";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  public readonly forbiddenResponseModes: ResponseModeName[] = ["query"];

  /**
   * Instantiates a new ID Token Response Type.
   *
   * @param logger Logger of the Identity Provider.
   * @param idTokenHandler ID Token Handler of the Identity Provider.
   */
  public constructor(
    @Inject(Logger) private readonly logger: Logger,
    @Inject(IdTokenHandler) private readonly idTokenHandler: IdTokenHandler,
  ) {
    super();
  }

  /**
   * Creates the ID Token Authorization Response with an Access Token to be used by the Client on behalf of the User.
   *
   * @param context Authorization Context.
   * @returns Authorization Response.
   */
  public async createAuthorizationResponse(
    context: IdTokenAuthorizationContext,
  ): Promise<IdTokenAuthorizationResponse> {
    this.logger.debug(
      `[${this.constructor.name}] Called createAuthorizationResponse()`,
      "77cfeb53-8cef-4533-b5f8-eb52ce5ddd37",
      { context },
    );

    const { maxAge, nonce } = context;

    const login = context.session!.activeLogin!;
    const consent = context.session!.authorizationTicket!.consent!;

    const idToken = await this.idTokenHandler.generateIdToken(
      login,
      consent,
      Objects.removeNullishValues<GenerateIdTokenOptions>({ maxAge: maxAge ?? undefined!, nonce: nonce ?? undefined! }),
    );

    const response: IdTokenAuthorizationResponse = { id_token: idToken };

    this.logger.debug(
      `[${this.constructor.name}] Completed createAuthorizationResponse()`,
      "f6a42fba-493d-40cf-bf17-6cd35f363d84",
      { context, response },
    );

    return response;
  }
}
