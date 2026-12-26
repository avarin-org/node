import type { ParsedUrlQueryInput } from "node:querystring";
import type { URL } from "node:url";

import type { HttpResponse } from "../http/response/http-response.ts";
import type { DisplayName } from "./display-name.type.ts";

/**
 * Definition of the Display.
 *
 * The Display is responsible for receiving the Interaction Page Parameters and rendering said Page to the User.
 */
export abstract class Display {
  /**
   * Name of the Display.
   */
  public abstract readonly name: DisplayName;

  /**
   * Creates an Http Response to the provided Redirect URI based on the provided Parameters.
   *
   * @param redirectUri Url to be redirected.
   * @param parameters Parameters used to build the Http Response.
   * @returns Http Response to the provided Redirect URI.
   */
  public abstract createHttpResponse<T extends ParsedUrlQueryInput>(redirectUri: URL, parameters: T): HttpResponse;
}
