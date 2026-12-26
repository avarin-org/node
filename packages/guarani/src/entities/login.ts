import type { AuthenticationContextClassReference } from "../types/authentication-context-class-reference.type.ts";
import type { AuthenticationMethodReference } from "../types/authentication-method-reference.type.ts";
import type { Session } from "./session.ts";
import type { User } from "./user.ts";

/**
 * Identity Provider Login Entity.
 */
export interface Login {
  /**
   * Login Identifier.
   */
  readonly id: string;

  /**
   * Authentication Method References used in the Authentication.
   */
  readonly amr: AuthenticationMethodReference[];

  /**
   * Authentication Context Class Reference satisfied by the Authentication process.
   */
  readonly acr: AuthenticationContextClassReference | null;

  /**
   * Login Creation Date.
   */
  readonly createdAt: Date;

  /**
   * Login Expiration Date.
   *
   * _Note: a null value indicates that the login does not expire._
   */
  readonly expiresAt: Date | null;

  /**
   * Authenticated User.
   */
  readonly user: User;

  /**
   * Session to which the Login was created.
   */
  readonly session: Session;
}
