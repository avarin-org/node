import type { URL } from "node:url";

import type { Display } from "../../displays/display.ts";
import type { Client } from "../../entities/client.ts";
import type { Session } from "../../entities/session.ts";
import type { AuthorizationRequest } from "../../requests/authorization/authorization-request.ts";
import type { ResponseMode } from "../../response-modes/response-mode.ts";
import type { ResponseType } from "../../response-types/response-type.ts";
import type { AuthenticationContextClassReference } from "../../types/authentication-context-class-reference.type.ts";
import type { Prompt } from "../../types/prompt.type.ts";
import type { HttpContext } from "../http-context.ts";

/**
 * Parameters of the Authorization Context.
 */
export interface AuthorizationContext<
  TRequest extends AuthorizationRequest = AuthorizationRequest,
> extends HttpContext {
  /**
   * Parameters of the Authorization Request.
   */
  parameters: TRequest;

  /**
   * Response Type requested by the Client.
   */
  responseType: ResponseType;

  /**
   * Client of the Authorization Request.
   */
  client: Client;

  /**
   * Redirect URI provided by the Client.
   */
  redirectUri: URL;

  /**
   * Scopes granted to the Client.
   */
  scopes: string[];

  /**
   * State of the Client prior to the Authorization Request.
   */
  state: string | null;

  /**
   * Response Mode used to generate the Authorization Response.
   */
  responseMode: ResponseMode;

  /**
   * Nonce provided by the Client to associate itself to a login and to prevent Replay Attacks. This value is passed
   * unmodified from the Authorization Request to the ID Token.
   */
  nonce: string | null;

  /**
   * Display used to present the interaction UIs to the End User.
   */
  display: Display;

  /**
   * Prompts requested by the Client.
   */
  prompts: Prompt[];

  /**
   * Number of seconds since the User's last active authentication in which the Identity Provider must actively
   * re-authenticate the User.
   */
  maxAge: number | null;

  /**
   * User's preferred languages and scripts for the User Interface.
   */
  uiLocales: string[];

  /**
   * ID Token used as a hint about the User that the Client expects to be authenticated.
   */
  idTokenHint: string | null;

  /**
   * Hint about the Identifier that the User might use for authentication.
   */
  loginHint: string | null;

  /**
   * Authentication Context Class References requested by the Client in order of preference.
   */
  acrValues: AuthenticationContextClassReference[];

  /**
   * Session containing the Logins and current active Login.
   */
  session: Session | null;
}
