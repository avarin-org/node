import { Inject, Injectable } from "@avarin/dependency-injection";
import { Objects } from "@avarin/primitives/objects";

import type { CodeIdTokenAuthorizationContext } from "../../contexts/authorization/code-id-token/code-id-token.authorization-context.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import type { GenerateIdTokenOptions } from "../../handlers/id-token/generate-id-token.options.ts";
import { IdTokenHandler } from "../../handlers/id-token/id-token.handler.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { CodeIdTokenAuthorizationResponse } from "../../responses/authorization/code-id-token/code-id-token.authorization-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { ResponseType } from "../response-type.ts";

/**
 * Implementation of the **Code & ID Token** Response Type.
 *
 * In this Response Type the Client obtains Consent from the User and receives an Authorization Code that has to be
 * exchanged at the Token Endpoint of the Identity Provider for an Access Token, and an ID Token directly from the
 * Authorization Endpoint.
 *
 * The Authorization Code and ID Token are returned at the Redirect URI of the Client.
 */
@Injectable()
export class CodeIdTokenResponseType extends ResponseType {
  /**
   * Name of the Response Type.
   */
  public readonly name: ResponseTypeName = "code id_token";

  /**
   * Default Response Mode of the Response Type.
   */
  public readonly defaultResponseMode: ResponseModeName = "fragment";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  public readonly forbiddenResponseModes: ResponseModeName[] = ["query"];

  /**
   * Instantiates a new Code & ID Token Response Type.
   *
   * @param logger Logger of the Identity Provider.
   * @param dataAccess Data Access of the Identity Provider.
   * @param idTokenHandler ID Token Handler of the Identity Provider.
   */
  public constructor(
    @Inject(Logger) private readonly logger: Logger,
    @Inject(DataAccess) private readonly dataAccess: DataAccess,
    @Inject(IdTokenHandler) private readonly idTokenHandler: IdTokenHandler,
  ) {
    super();
  }

  /**
   * Creates and returns an Authorization Code & ID Token Response to the Client.
   *
   * @param context Authorization Context.
   * @returns Authorization Response.
   */
  public async createAuthorizationResponse(
    context: CodeIdTokenAuthorizationContext,
  ): Promise<CodeIdTokenAuthorizationResponse> {
    this.logger.debug(
      `[${this.constructor.name}] Called createAuthorizationResponse()`,
      "02f7632d-331d-46a5-936e-2a69734bd46c",
      { context },
    );

    const { maxAge, nonce, parameters } = context;

    const login = context.session!.activeLogin!;
    const consent = context.session!.authorizationTicket!.consent!;

    const [authorizationCode, idToken] = await this.dataAccess.atomic(async () => {
      const generateIdTokenOptions = Objects.removeNullishValues<GenerateIdTokenOptions>({
        maxAge: maxAge ?? undefined!,
        nonce: nonce ?? undefined!,
      });

      const authorizationCode = await this.dataAccess.authorizationCodeRepository.create(parameters, login, consent);
      const idToken = await this.idTokenHandler.generateIdToken(login, consent, {
        authorizationCode,
        ...generateIdTokenOptions,
      });

      return [authorizationCode, idToken];
    });

    const response: CodeIdTokenAuthorizationResponse = { code: authorizationCode.id, id_token: idToken };

    this.logger.debug(
      `[${this.constructor.name}] Completed createAuthorizationResponse()`,
      "e917d568-63c9-4825-a2ac-cc091c79d58d",
      { context, response },
    );

    return response;
  }
}
