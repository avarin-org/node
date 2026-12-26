import type { ParsedUrlQueryInput } from "node:querystring";
import type { URL } from "node:url";

import { Inject, Injectable } from "@avarin/dependency-injection";

import { HttpResponse } from "../../http/response/http-response.ts";
import { Logger } from "../../loggers/logger.ts";
import { addParametersToUrl } from "../../utils/add-parameters-to-url/add-parameters-to-url.ts";
import type { DisplayName } from "../display-name.type.ts";
import { Display } from "../display.ts";

/**
 * Implementation of the **Touch** Display.
 */
@Injectable()
export class TouchDisplay extends Display {
  /**
   * Name of the Display.
   */
  public readonly name: DisplayName = "touch";

  /**
   * Instantiates a new Touch Display.
   *
   * @param logger Logger of the Identity Provider.
   */
  public constructor(@Inject(Logger) private readonly logger: Logger) {
    super();
  }

  /**
   * Creates an Http Response to the provided Redirect URI based on the provided Parameters.
   *
   * @param redirectUri Url to be redirected.
   * @param parameters Parameters used to build the Http Response.
   * @returns Http Response to the provided Redirect URI.
   */
  public createHttpResponse<T extends ParsedUrlQueryInput>(redirectUri: URL, parameters: T): HttpResponse {
    this.logger.debug(
      `[${this.constructor.name}] Called createHttpResponse()`,
      "55aea079-610d-466c-9791-c797f24c392b",
      { parameters, redirect_uri: redirectUri.href },
    );

    const url = addParametersToUrl(redirectUri, parameters, "search");
    const response = new HttpResponse().redirect(url);

    this.logger.debug(
      `[${this.constructor.name}] Completed createHttpResponse()`,
      "b45a2641-a3b0-49b6-9659-370665829dfb",
      { parameters, redirect_uri: redirectUri.href, response },
    );

    return response;
  }
}
