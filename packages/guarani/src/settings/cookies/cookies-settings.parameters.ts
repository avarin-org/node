/**
 * Parameters of the Identity Provider Cookies Settings.
 */
export interface CookiesSettingsParameters {
  /**
   * Name of the Session Cookie.
   *
   * @default "avarin:luna:session"
   */
  readonly session?: string;
}
