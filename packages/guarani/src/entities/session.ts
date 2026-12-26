import type { AuthorizationTicket } from "./authorization-ticket.ts";
import type { Login } from "./login.ts";

/**
 * Identity Provider Session Entity.
 */
export interface Session {
  /**
   * Session Identifier.
   */
  readonly id: string;

  /**
   * Currently active Login.
   */
  activeLogin: Login | null;

  /**
   * Logins created within the Session.
   */
  readonly logins: Login[];

  /**
   * Authorization Ticket of the current Authorization process.
   */
  authorizationTicket: AuthorizationTicket | null;
}
