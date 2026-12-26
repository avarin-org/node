import type { Client } from "../entities/client.ts";
import type { User } from "../entities/user.ts";
import type { SubjectTypeName } from "./subject-type-name.type.ts";

/**
 * Definition of the Subject Type.
 *
 * The Subject Type is responsible for calculating the Subject Identifier to be returned to the Client when representing
 * an Authenticated User of the Identity Provider, and to identify a User by parsing the Subject Identifier provided by
 * the Client into a Local User Identifier.
 */
export abstract class SubjectType {
  /**
   * Name of the Subject Type.
   */
  public abstract readonly name: SubjectTypeName;

  /**
   * Calculates the Subject Identifier to be returned to the Client.
   *
   * @param user Authenticated User.
   * @param client Client of the Request.
   * @returns Subject Identifier.
   */
  public abstract calculateSubjectIdentifier(user: User, client: Client): string;

  /**
   * Retrieves the Local Subject Identifier based on the Subject Identifier provided by the Client.
   *
   * @param subjectIdentifier Subject Identifier provided by the Client.
   * @param client Client of the Request.
   * @returns Local Subject Identifier.
   */
  public abstract retrieveSubjectIdentifier(subjectIdentifier: string, client: Client): string;
}
