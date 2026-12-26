import type { AuthorizationTicket } from "../../entities/authorization-ticket.ts";
import type { Client } from "../../entities/client.ts";
import type { Session } from "../../entities/session.ts";
import type { AuthorizationRequest } from "../../requests/authorization/authorization-request.ts";

/**
 * Definition of the Authorization Ticket Repository.
 */
export interface AuthorizationTicketRepository {
  /**
   * Creates an Authorization Ticket to interact with a User of the Identity Provider.
   *
   * @param parameters Parameters of the Authorization Request.
   * @param client Client requesting Authorization.
   * @param session Session of the User-Agent.
   * @returns Created Authorization Ticket.
   */
  create: (parameters: AuthorizationRequest, client: Client, session: Session) => Promise<AuthorizationTicket>;

  /**
   * Removes the provided Authorization Ticket.
   *
   * @param authorizationTicket Authorization Ticket to be removed.
   */
  remove: (authorizationTicket: AuthorizationTicket) => Promise<void>;
}
