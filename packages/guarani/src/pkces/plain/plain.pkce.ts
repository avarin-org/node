import { Inject, Injectable } from "@avarin/dependency-injection";
import { Strings } from "@avarin/primitives/strings";

import { Logger } from "../../loggers/logger.ts";
import type { PKCEName } from "../pkce-name.type.ts";
import { PKCE } from "../pkce.ts";

/**
 * Implementation of the **Plain** PKCE.
 */
@Injectable()
export class PlainPKCE extends PKCE {
  /**
   * Name of the PKCE.
   */
  public readonly name: PKCEName = "plain";

  /**
   * Instantiates a new Plain PKCE.
   *
   * @param logger Logger of the Identity Provider.
   */
  public constructor(@Inject(Logger) private readonly logger: Logger) {
    super();
  }

  /**
   * Performs a simple string comparison between the Authorization Code Challenge and the Authorization Code Verifier
   * provided by the Client.
   *
   * @param challenge Authorization Code Challenge provided at the Authorization Endpoint.
   * @param verifier Authorization Code Verifier provided at the Token Endpoint.
   * @returns Whether or not the Challenge and Verifier match.
   */
  public verify(challenge: string, verifier: string): boolean {
    this.logger.debug(`[${this.constructor.name}] Called verify()`, "37c8c4b9-52a6-48c2-9733-583a14c8f34c", {
      challenge,
      verifier,
    });

    const result = Strings.compare(challenge, verifier, "ascii");

    this.logger.debug(`[${this.constructor.name}] Completed verify()`, "7213fd9f-b91b-4933-b7dd-d9597bc56b21", {
      challenge,
      result,
      verifier,
    });

    return result;
  }
}
