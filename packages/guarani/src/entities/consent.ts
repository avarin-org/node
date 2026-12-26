import type { Client } from "./client.ts";
import type { User } from "./user.ts";

/**
 * Identity Provider Consent Entity.
 */
export interface Consent {
  /**
   * Consent Identifier.
   */
  readonly id: string;

  /**
   * Scopes granted by the Authenticated User.
   */
  readonly scopes: string[];

  /**
   * Consent Creation Date.
   */
  readonly createdAt: Date;

  /**
   * Consent Expiration Date.
   *
   * _Note: a null value indicates that the consent does not expire._
   */
  readonly expiresAt: Date | null;

  /**
   * Client authorized by the Authenticated User.
   */
  readonly client: Client;

  /**
   * Authenticated User that authorized the Client.
   */
  readonly user: User;
}
