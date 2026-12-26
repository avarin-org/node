import type { URL } from "node:url";

import type { UserAddress } from "./user-address.ts";

/**
 * Identity Provider User Entity.
 */
export interface User {
  /**
   * User Identifier.
   */
  readonly id: string;

  /**
   * User Full Name.
   */
  name: string | null;

  /**
   * User Given Name.
   */
  givenName: string | null;

  /**
   * User Middle Name.
   */
  middleName: string | null;

  /**
   * User Family Name.
   */
  familyName: string | null;

  /**
   * User Nickname.
   */
  nickname: string | null;

  /**
   * User Preferred Username.
   */
  preferredUsername: string | null;

  /**
   * User Profile URL.
   */
  profile: URL | null;

  /**
   * User Picture URL.
   */
  picture: URL | null;

  /**
   * User Personal Website URL.
   */
  website: URL | null;

  /**
   * User Email.
   */
  email: string | null;

  /**
   * User Email Verified.
   */
  emailVerified: boolean | null;

  /**
   * User Gender.
   */
  gender: string | null;

  /**
   * User Birthdate.
   */
  birthdate: string | null;

  /**
   * User Time Zone.
   */
  zoneinfo: string | null;

  /**
   * User Locale.
   */
  locale: string | null;

  /**
   * User Phone Number.
   */
  phoneNumber: string | null;

  /**
   * User Phone Number Verified.
   */
  phoneNumberVerified: boolean | null;

  /**
   * User Preferred Postal Address.
   */
  address: UserAddress | null;

  /**
   * User Creation Date.
   */
  readonly createdAt: Date;

  /**
   * User Update Date.
   */
  updatedAt: Date;
}
