import { Inject, Injectable } from "@avarin/dependency-injection";

import type { NoneAuthorizationContext } from "../../contexts/authorization/none/none.authorization-context.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { NoneAuthorizationResponse } from "../../responses/authorization/none/none.authorization-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { ResponseType } from "../response-type.ts";

/**
 * Implementation of the **None** Response Type.
 *
 * In this Response Type the Client obtains consent from the User, but no Authorization Code, Access Token, Access Token
 * Type, or ID Token is returned.
 */
@Injectable()
export class NoneResponseType extends ResponseType {
  /**
   * Name of the Response Type.
   */
  public readonly name: ResponseTypeName = "none";

  /**
   * Default Response Mode of the Response Type.
   */
  public readonly defaultResponseMode: ResponseModeName = "query";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  public readonly forbiddenResponseModes: ResponseModeName[] = [];

  /**
   * Instantiates a new None Response Type.
   *
   * @param logger Logger of the Identity Provider.
   */
  public constructor(@Inject(Logger) private readonly logger: Logger) {
    super();
  }

  /**
   * Creates the Authorization Response for an Authorization Grant that will later be used by the Client on behalf of
   * the User.
   *
   * @param context Authorization Context.
   * @returns Authorization Response.
   */
  public async createAuthorizationResponse(context: NoneAuthorizationContext): Promise<NoneAuthorizationResponse> {
    this.logger.debug(
      `[${this.constructor.name}] Called createAuthorizationResponse()`,
      "6e0c6fa2-1794-4c2b-b4e8-d50b2695f314",
      { context },
    );

    const response: NoneAuthorizationResponse = {};

    this.logger.debug(
      `[${this.constructor.name}] Completed createAuthorizationResponse()`,
      "9decca51-ef78-4801-b29e-70b44490da13",
      { context, response },
    );

    return response;
  }
}
