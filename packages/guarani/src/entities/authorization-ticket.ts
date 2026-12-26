import type { InteractionTypeName } from "../interaction-types/interaction-type-name.type.ts";
import type { AuthorizationRequest } from "../requests/authorization/authorization-request.ts";
import type { Client } from "./client.ts";
import type { Consent } from "./consent.ts";
import type { Session } from "./session.ts";

/**
 * Identity Provider Authorization Ticket Entity.
 */
export interface AuthorizationTicket {
  /**
   * Authorization Ticket Identifier.
   */
  readonly id: string;

  /**
   * Authorization Ticket Authentication Challenge.
   */
  readonly authenticationChallenge: string;

  /**
   * Authorization Ticket Authorization Challenge.
   */
  readonly authorizationChallenge: string;

  /**
   * Authorization Request Parameters.
   */
  readonly parameters: AuthorizationRequest;

  /**
   * Interactions processed by the Identity Provider.
   */
  readonly interactions: Extract<InteractionTypeName, "consent" | "create" | "login" | "select_account">[];

  /**
   * Authorization Ticket Creation Date.
   */
  readonly createdAt: Date;

  /**
   * Authorization Ticket Expiration Date.
   */
  readonly expiresAt: Date;

  /**
   * Client requesting Authorization.
   */
  readonly client: Client;

  /**
   * Session for the User-Agent.
   */
  readonly session: Session;

  /**
   * Consent granted by the User.
   */
  consent: Consent | null;
}
