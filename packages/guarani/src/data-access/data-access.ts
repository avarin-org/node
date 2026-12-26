import type { AccessTokenRepository } from "../repositories/access-token/access-token.repository.ts";
import type { AuthorizationCodeRepository } from "../repositories/authorization-code/authorization-code.repository.ts";
import type { AuthorizationTicketRepository } from "../repositories/authorization-ticket/authorization-ticket.repository.ts";
import type { ClientRepository } from "../repositories/client/client.repository.ts";
import type { ConsentRepository } from "../repositories/consent/consent.repository.ts";
import type { JsonWebKeyRepository } from "../repositories/jsonwebkey/jsonwebkey.repository.ts";
import type { LoginRepository } from "../repositories/login/login.repository.ts";
import type { SessionRepository } from "../repositories/session/session.repository.ts";
import type { UserRepository } from "../repositories/user/user.repository.ts";

/**
 * Definition of the Data Access.
 *
 * The Data Access is used for the operations of the Identity Provider that needs to interact with external systems.
 */
export abstract class DataAccess {
  /**
   * Access Token Repository.
   */
  public abstract readonly accessTokenRepository: AccessTokenRepository;

  /**
   * Authorization Code Repository.
   */
  public abstract readonly authorizationCodeRepository: AuthorizationCodeRepository;

  /**
   * Authorization Ticket Repository.
   */
  public abstract readonly authorizationTicketRepository: AuthorizationTicketRepository;

  /**
   * Client Repository.
   */
  public abstract readonly clientRepository: ClientRepository;

  /**
   * Consent Repository.
   */
  public abstract readonly consentRepository: ConsentRepository;

  /**
   * JSON Web Key Repository.
   */
  public abstract readonly jsonWebKeyRepository: JsonWebKeyRepository;

  /**
   * Login Repository.
   */
  public abstract readonly loginRepository: LoginRepository;

  /**
   * Session Repository.
   */
  public abstract readonly sessionRepository: SessionRepository;

  /**
   * User Repository.
   */
  public abstract readonly userRepository: UserRepository;

  /**
   * Runs the provided sequence of operations as an atomic operation.
   *
   * @param operations Contains the sequence of operations to be run as an atomic operation.
   * @returns Result of the Operations function.
   */
  public abstract atomic<T>(operations: () => Promise<T>): Promise<T>;
}
