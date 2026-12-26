/**
 * Identity Provider Client Secret Entity.
 */
export interface ClientSecret {
  /**
   * Client Secret Identifier.
   */
  readonly id: string;

  /**
   * Client Secret Value.
   */
  readonly secret: string;

  /**
   * Client Secret Name.
   */
  name: string | null;

  /**
   * Client Secret Description.
   */
  description: string | null;

  /**
   * Client Secret Creation Date.
   */
  readonly createdAt: Date;

  /**
   * Client Secret Expiration Date.
   */
  readonly expiresAt: Date;
}
