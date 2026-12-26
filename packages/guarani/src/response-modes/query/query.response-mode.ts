import { Inject, Injectable } from "@avarin/dependency-injection";

import type { AuthorizationContext } from "../../contexts/authorization/authorization-context.ts";
import { HttpResponse } from "../../http/response/http-response.ts";
import { Logger } from "../../loggers/logger.ts";
import type { AuthorizationResponse } from "../../responses/authorization/authorization-response.ts";
import { addParametersToUrl } from "../../utils/add-parameters-to-url/add-parameters-to-url.ts";
import type { ResponseModeName } from "../response-mode-name.type.ts";
import { ResponseMode } from "../response-mode.ts";

/**
 * Implementation of the **Query** Response Mode.
 */
@Injectable()
export class QueryResponseMode extends ResponseMode {
  /**
   * Name of the Response Mode.
   */
  public readonly name: ResponseModeName = "query";

  /**
   * Instantiates a new Query Response Mode.
   *
   * @param logger Logger of the Identity Provider.
   */
  public constructor(@Inject(Logger) private readonly logger: Logger) {
    super();
  }

  /**
   * Creates a Redirect Response to the provided Redirect URI with the provided Parameters at the Query of the URI.
   *
   * @param context Authorization Context.
   * @param parameters Authorization Response Parameters that will be returned to the Client Application.
   * @returns Http Response with the Parameters of the Authorization Response.
   */
  public async createHttpResponse(
    context: AuthorizationContext,
    parameters: AuthorizationResponse,
  ): Promise<HttpResponse> {
    this.logger.debug(
      `[${this.constructor.name}] Called createHttpResponse()`,
      "8619f179-0aec-4495-a526-c9c64c26ee11",
      { context, parameters },
    );

    const url = addParametersToUrl(context.redirectUri, parameters, "search");
    const response = new HttpResponse().redirect(url.href);

    this.logger.debug(
      `[${this.constructor.name}] Completed createHttpResponse()`,
      "8ae9339e-e990-4dfc-8c17-ba7054361319",
      { context, parameters, response },
    );

    return response;
  }
}
