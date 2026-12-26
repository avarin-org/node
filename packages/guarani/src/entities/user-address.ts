/**
 * Identity Provider User Address Entity.
 */
export interface UserAddress {
  /**
   * User Address Identifier.
   */
  readonly id: string;

  /**
   * Full Mailing Address.
   */
  formatted: string | null;

  /**
   * Full Street Address.
   */
  streetAddress: string | null;

  /**
   * City or Locality.
   */
  locality: string | null;

  /**
   * State, Province, Prefecture or Region.
   */
  region: string | null;

  /**
   * Zip Code or Postal Code.
   */
  postalCode: string | null;

  /**
   * Country.
   */
  country: string | null;
}
