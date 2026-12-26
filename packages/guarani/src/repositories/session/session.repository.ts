import type { Session } from "../../entities/session.ts";

/**
 * Definition of the Session Repository.
 */
export interface SessionRepository {
  /**
   * Creates a Session Entity to store the Sessions created at the User-Agent for multi-account.
   *
   * @returns Newly created Session Entity.
   */
  create: () => Promise<Session>;

  /**
   * Searches the application's storage for a Session containing the provided Identifier.
   *
   * @param id Session Identifier.
   * @returns Session based on the provided Identifier.
   */
  findById: (id: string) => Promise<Session | null>;

  /**
   * Inactivates the Active Login from the User-Agent's Session.
   *
   * This does not remove the actual Login from the storage, only makes it inactive on the Session.
   *
   * @param session Session of the User-Agent.
   */
  inactivateActiveLogin: (session: Session) => Promise<void>;

  /**
   * Persists the provided Session into the application's storage.
   *
   * @param session Session to be persisted.
   */
  save: (session: Session) => Promise<void>;
}
