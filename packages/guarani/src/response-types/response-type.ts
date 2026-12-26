import type { AuthorizationContext } from "../contexts/authorization/authorization-context.ts";
import type { ResponseModeName } from "../response-modes/response-mode-name.type.ts";
import type { AuthorizationResponse } from "../responses/authorization/authorization-response.ts";
import type { ResponseTypeName } from "./response-type-name.type.ts";

/**
 * Definition of the Response Type.
 *
 * The Response Type is used to issue an Authorization Grant to the Client on behalf of the User.
 */
export abstract class ResponseType {
  /**
   * Name of the Response Type.
   */
  public abstract readonly name: ResponseTypeName;

  /**
   * Default Response Mode of the Response Type.
   */
  public abstract readonly defaultResponseMode: ResponseModeName;

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  public abstract readonly forbiddenResponseModes: ResponseModeName[];

  /**
   * Creates an Authorization Response with the Authorization Grant issued to the Client on behalf of the User.
   *
   * @param context Authorization Context.
   * @returns Authorization Response.
   */
  public abstract createAuthorizationResponse(context: AuthorizationContext): Promise<AuthorizationResponse>;
}
