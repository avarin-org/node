import type { ParsedUrlQueryInput } from "node:querystring";
import type { URL } from "node:url";

import { Inject, Injectable } from "@avarin/dependency-injection";

import { HttpResponse } from "../../http/response/http-response.ts";
import { Logger } from "../../loggers/logger.ts";
import { addParametersToUrl } from "../../utils/add-parameters-to-url/add-parameters-to-url.ts";
import type { DisplayName } from "../display-name.type.ts";
import { Display } from "../display.ts";

/**
 * Implementation of the **Page** Display.
 */
@Injectable()
export class PageDisplay extends Display {
  /**
   * Name of the Display.
   */
  public readonly name: DisplayName = "page";

  /**
   * Instantiates a new Page Display.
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
      "7030d2dc-d0e2-415e-a78e-06dbc8528816",
      { parameters, redirect_uri: redirectUri.href },
    );

    const url = addParametersToUrl(redirectUri, parameters, "search");
    const response = new HttpResponse().redirect(url);

    this.logger.debug(
      `[${this.constructor.name}] Completed createHttpResponse()`,
      "48f15e51-f41c-42db-8a82-dc6b3f7eddc8",
      { parameters, redirect_uri: redirectUri.href, response },
    );

    return response;
  }
}
