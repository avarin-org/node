import type { URL } from "node:url";

import type { ContentEncryptionAlgorithm, DigitalSignatureAlgorithm, KeyManagementAlgorithm } from "@avarin/jose/jwa";
import type { JsonWebKeySetParameters } from "@avarin/jose/jwks";

import type { ResponseTypeName } from "../response-types/response-type-name.type.ts";
import type { SubjectTypeName } from "../subject-types/subject-type-name.type.ts";
import type { ApplicationType } from "../types/application-type.type.ts";
import type { ClientType } from "../types/client-type.type.ts";
import type { ClientSecret } from "./client-secret.ts";

/**
 * Identity Provider Client Entity.
 */
export interface Client {
  /**
   * Client Identifier.
   */
  readonly id: string;

  /**
   * Client Secrets.
   */
  readonly secrets: ClientSecret[];

  /**
   * Client Type.
   */
  type: ClientType;

  /**
   * Client Application Type.
   */
  applicationType: ApplicationType;

  /**
   * Client Redirect URIs.
   */
  redirectUris: URL[];

  /**
   * Client Scopes.
   */
  scopes: string[];

  /**
   * Client Response Types.
   */
  responseTypes: ResponseTypeName[];

  /**
   * Array of email addresses of people responsible for the Client.
   */
  contacts: string[];

  /**
   * Client Name.
   */
  clientName: string;

  /**
   * URI of the Client's About Page.
   */
  clientUri: URL | null;

  /**
   * URI of the Client's Logo.
   */
  logoUri: URL | null;

  /**
   * URI of the Client's Privacy Policy page.
   */
  policyUri: URL | null;

  /**
   * URI of the Client's Terms of Services page.
   */
  tosUri: URL | null;

  /**
   * JSON Web Key Set URL of the Client.
   */
  jwksUri: URL | null;

  /**
   * JSON Web Key Set object containing the JSON Web Keys of the Client.
   */
  jwks: JsonWebKeySetParameters | null;

  /**
   * Https Url used to calculate the Pseudonymous Identifiers for the Client.
   */
  sectorIdentifierUri: URL | null;

  /**
   * Subject Type for responses to the Client.
   */
  subjectType: SubjectTypeName;

  /**
   * JSON Web Signature Digital Signature Algorithm used to sign the ID Token issued to the Client.
   */
  idTokenSignedResponseAlgorithm: Exclude<DigitalSignatureAlgorithm, "none">;

  /**
   * JSON Web Encryption Key Wrap Algorithm used to encrypt the ID Token issued to the Client.
   */
  idTokenEncryptedResponseKeyWrap: KeyManagementAlgorithm | null;

  /**
   * JSON Web Encryption Content Encryption Algorithm used to encrypt the ID Token issued to the Client.
   */
  idTokenEncryptedResponseContentEncryption: ContentEncryptionAlgorithm | null;

  /**
   * Default Maximum Authentication Age.
   */
  defaultMaxAge: number | null;

  /**
   * Indicates if the claim **auth_time** is required in the ID Token.
   */
  requireAuthTime: boolean;

  /**
   * Default Authentication Context Class References of the Client.
   */
  defaultAcrValues: string[];

  /**
   * Unique Identifier of the Client's Software.
   */
  softwareId: string | null;

  /**
   * Version of the Client's Software.
   */
  softwareVersion: string | null;

  /**
   * Client Creation Date.
   */
  readonly createdAt: Date;

  /**
   * Client Update Date.
   */
  updatedAt: Date;
}
