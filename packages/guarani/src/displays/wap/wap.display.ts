import type { ParsedUrlQueryInput } from "node:querystring";
import type { URL } from "node:url";

import { Inject, Injectable } from "@avarin/dependency-injection";

import { HttpResponse } from "../../http/response/http-response.ts";
import { Logger } from "../../loggers/logger.ts";
import { addParametersToUrl } from "../../utils/add-parameters-to-url/add-parameters-to-url.ts";
import type { DisplayName } from "../display-name.type.ts";
import { Display } from "../display.ts";

/**
 * Implementation of the **Wap** Display.
 */
@Injectable()
export class WapDisplay extends Display {
  /**
   * Name of the Display.
   */
  public readonly name: DisplayName = "wap";

  /**
   * Instantiates a new Wap Display.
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
      "c7745899-61d6-4b2a-b81e-8c08c58bb750",
      { parameters, redirect_uri: redirectUri.href },
    );

    const url = addParametersToUrl(redirectUri, parameters, "search");
    const response = new HttpResponse().redirect(url);

    this.logger.debug(
      `[${this.constructor.name}] Completed createHttpResponse()`,
      "c08ae1b3-8ce9-4826-9fc8-fb4307f7f387",
      { parameters, redirect_uri: redirectUri.href, response },
    );

    return response;
  }
}
