import type { Client } from "../../entities/client.ts";

/**
 * Definition of the Client Repository.
 */
export interface ClientRepository {
  /**
   * Searches the application's storage for a Client containing the provided Identifier.
   *
   * @param id Client Identifier.
   * @returns Client based on the provided Identifier.
   */
  findById: (id: string) => Promise<Client | null>;
}
