import type { JsonWebKey } from "@avarin/jose/jwk";

import type { Client } from "../../entities/client.ts";

/**
 * Definition of the JSON Web Key Repository.
 */
export interface JsonWebKeyRepository {
  /**
   * Gets a JSON Web Key from the Identity Provider based on the provided Key Identifier.
   *
   * @param id JSON Web Key Identifier.
   * @returns JSON Web Key of the Identity Provider based on the provided Key Identifier.
   */
  findByKeyId: (id: string) => Promise<JsonWebKey | null>;

  /**
   * Retrieves the ID Token Wrap JSON Web Key of the Client.
   *
   * _Note: This method only needs to be implemented if the Identity Provider supports nested ID Tokens._
   *
   * @param client Client of the Request.
   * @returns ID Token Wrap JSON Web key of the Client.
   */
  getClientIdTokenWrapJsonWebKey?: (client: Client) => Promise<JsonWebKey>;

  /**
   * Gets the active ID Token Sign JSON Web Key of the Identity Provider.
   *
   * @returns Active ID Token Sign JSON Web Key of the Identity Provider.
   */
  getIdTokenSignJsonWebKey: () => Promise<JsonWebKey>;

  /**
   * Gets the active ID Token Unwrap JSON Web Key of the Identity Provider.
   *
   * _Note: This method only needs to be implemented if the Identity Provider supports nested ID Tokens._
   *
   * @returns Active ID Token Unwrap JSON Web Key of the Identity Provider.
   */
  getIdTokenUnwrapJsonWebKey?: () => Promise<JsonWebKey>;
}
