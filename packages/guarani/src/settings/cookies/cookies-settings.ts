import { Strings } from "@avarin/primitives/strings";

import { DEFAULT_SESSION_COOKIE } from "../../constants.ts";
import type { CookiesSettingsParameters } from "./cookies-settings.parameters.ts";

/**
 * Identity Provider Cookies Settings.
 */
export class CookiesSettings {
  /**
   * Name of the Session Cookie.
   */
  public readonly session: string;

  /**
   * Instantiates a new Cookies Settings.
   *
   * @param parameters Parameters of the Cookies Settings.
   * @throws {TypeError} The provided Cookies Settings Parameters is invalid.
   */
  public constructor(parameters: CookiesSettingsParameters) {
    this.session = this.getSessionCookie(parameters);
  }

  /**
   * Checks and returns the provided Session Cookie.
   *
   * @param parameters Parameters of the Cookies Settings.
   * @returns Session Cookie.
   * @throws {TypeError} The provided Session Cookie is invalid.
   */
  private getSessionCookie(parameters: CookiesSettingsParameters): string {
    if ("session" in parameters && !Strings.isNonEmpty(parameters.session)) {
      throw new TypeError("The provided Session Cookie is invalid.");
    }

    return parameters.session ?? DEFAULT_SESSION_COOKIE;
  }
}
