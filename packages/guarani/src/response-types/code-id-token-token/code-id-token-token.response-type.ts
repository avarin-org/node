import { Inject, Injectable } from "@avarin/dependency-injection";
import { Objects } from "@avarin/primitives/objects";

import type { CodeIdTokenTokenAuthorizationContext } from "../../contexts/authorization/code-id-token-token/code-id-token-token.authorization-context.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import type { GenerateIdTokenOptions } from "../../handlers/id-token/generate-id-token.options.ts";
import { IdTokenHandler } from "../../handlers/id-token/id-token.handler.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { CodeIdTokenTokenAuthorizationResponse } from "../../responses/authorization/code-id-token-token/code-id-token-token.authorization-response.ts";
import { createTokenResponse } from "../../utils/create-token-response/create-token-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { ResponseType } from "../response-type.ts";

/**
 * Implementation of the **Code & ID Token & Token** Response Type.
 *
 * In this Response Type the Client obtains Consent from the User and receives an Authorization Code that has to be
 * exchanged at the Token Endpoint of the Identity Provider for an Access Token, and an Access token and ID Token
 * directly from the Authorization Endpoint.
 *
 * The Authorization Code, Access Token and ID Token are returned at the Redirect URI of the Client.
 */
@Injectable()
export class CodeIdTokenTokenResponseType extends ResponseType {
  /**
   * Name of the Response Type.
   */
  public readonly name: ResponseTypeName = "code id_token token";

  /**
   * Default Response Mode of the Response Type.
   */
  public readonly defaultResponseMode: ResponseModeName = "fragment";

  /**
   * Forbidden Response Modes for the Response Type of this Validator.
   */
  public readonly forbiddenResponseModes: ResponseModeName[] = ["query"];

  /**
   * Instantiates a new Code & ID Token & Token Response Type.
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
   * Creates and returns an Authorization Code & ID Token & Access Token Response to the Client.
   *
   * @param context Authorization Context.
   * @returns Authorization Response.
   */
  public async createAuthorizationResponse(
    context: CodeIdTokenTokenAuthorizationContext,
  ): Promise<CodeIdTokenTokenAuthorizationResponse> {
    this.logger.debug(
      `[${this.constructor.name}] Called createAuthorizationResponse()`,
      "6fa921a5-f014-4539-aa99-a8e2ec2a657f",
      { context },
    );

    const { maxAge, nonce, parameters } = context;

    const login = context.session!.activeLogin!;
    const consent = context.session!.authorizationTicket!.consent!;

    const { client, scopes, user } = consent;

    const [accessToken, authorizationCode, idToken] = await this.dataAccess.atomic(async () => {
      const generateIdTokenOptions = Objects.removeNullishValues<GenerateIdTokenOptions>({
        maxAge: maxAge ?? undefined!,
        nonce: nonce ?? undefined!,
      });

      const accessToken = await this.dataAccess.accessTokenRepository.create(scopes, client, user, login, null);
      const authorizationCode = await this.dataAccess.authorizationCodeRepository.create(parameters, login, consent);
      const idToken = await this.idTokenHandler.generateIdToken(login, consent, {
        accessToken,
        authorizationCode,
        ...generateIdTokenOptions,
      });

      return [accessToken, authorizationCode, idToken];
    });

    const response = createTokenResponse<CodeIdTokenTokenAuthorizationResponse>(accessToken);

    response.code = authorizationCode.id;
    response.id_token = idToken;

    this.logger.debug(
      `[${this.constructor.name}] Completed createAuthorizationResponse()`,
      "ede42dd5-3307-412e-a681-480b49391c0c",
      { context, response },
    );

    return response;
  }
}
