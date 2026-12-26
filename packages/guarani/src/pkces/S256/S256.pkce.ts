import { createHash } from "node:crypto";

import { Inject, Injectable } from "@avarin/dependency-injection";
import { Strings } from "@avarin/primitives/strings";

import { Logger } from "../../loggers/logger.ts";
import type { PKCEName } from "../pkce-name.type.ts";
import { PKCE } from "../pkce.ts";

/**
 * Implementation of the **S256** PKCE.
 */
@Injectable()
export class S256PKCE extends PKCE {
  /**
   * Name of the PKCE.
   */
  public readonly name: PKCEName = "S256";

  /**
   * Instantiates a new S256 PKCE.
   *
   * @param logger Logger of the Identity Provider.
   */
  public constructor(@Inject(Logger) private readonly logger: Logger) {
    super();
  }

  /**
   * Performs a comparison between the Authorization Code Challenge hash received at the Authorization Endpoint and the
   * ASCII Base64Url Encoded SHA-256 hash of the Authorization Code Verifier received at the Token Endpoint.
   *
   * @param challenge Authorization Code Challenge provided at the Authorization Endpoint.
   * @param verifier Authorization Code Verifier provided at the Token Endpoint.
   * @returns Whether or not the Challenge and Verifier match.
   */
  public verify(challenge: string, verifier: string): boolean {
    this.logger.debug(`[${this.constructor.name}] Called verify()`, "593651af-dec1-4c7d-b25f-0c91d1fc2647", {
      challenge,
      verifier,
    });

    const result = Strings.compare(
      challenge,
      createHash("sha256").update(verifier, "ascii").digest("base64url"),
      "base64url",
    );

    this.logger.debug(`[${this.constructor.name}] Completed verify()`, "5b5e3be4-9e9a-4813-951d-eb8f3a56270f", {
      challenge,
      result,
      verifier,
    });

    return result;
  }
}
