import type { AuthorizationContext } from "../contexts/authorization/authorization-context.ts";
import type { HttpResponse } from "../http/response/http-response.ts";
import type { AuthorizationResponse } from "../responses/authorization/authorization-response.ts";
import type { ResponseModeName } from "./response-mode-name.type.ts";

/**
 * Definition of the Response Mode.
 *
 * The Response Mode is used to populate the Http Response with the Parameters of the Authorization Response.
 */
export abstract class ResponseMode {
  /**
   * Name of the Response Mode.
   */
  public abstract readonly name: ResponseModeName;

  /**
   * Creates and returns an Http Response with the Parameters of the Authorization Response.
   *
   * @param context Authorization Context.
   * @param parameters Authorization Response Parameters that will be returned to the Client Application.
   * @returns Http Response with the Parameters of the Authorization Response.
   */
  public abstract createHttpResponse(
    context: AuthorizationContext,
    parameters: AuthorizationResponse,
  ): Promise<HttpResponse>;
}
