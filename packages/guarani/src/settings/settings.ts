import { URL } from "node:url";

import type { ContentEncryptionAlgorithm, DigitalSignatureAlgorithm, KeyManagementAlgorithm } from "@avarin/jose/jwa";
import { Objects } from "@avarin/primitives/objects";
import { Strings } from "@avarin/primitives/strings";

import { DEFAULT_MINIMUM_MAX_AGE } from "../constants.ts";
import type { AuthenticationContextClassReference } from "../types/authentication-context-class-reference.type.ts";
import { CookiesSettings } from "./cookies/cookies-settings.ts";
import { InteractionsSettings } from "./interactions/interactions-settings.ts";
import type { SettingsParameters } from "./settings.parameters.ts";

/**
 * Settings of the Identity Provider.
 */
export class Settings {
  /**
   * Issuer URL of the Identity Provider.
   */
  public readonly issuer: URL;

  /**
   * Secret Key of the Identity Provider.
   */
  public readonly secretKey: string;

  /**
   * Defines the minimum accepted value for the "max_age" Authorization Request Parameter.
   */
  public readonly minimumMaxAge: number;

  /**
   * Enables Authorization Response Issuer Identifier in Authorization and Token Responses.
   */
  public readonly enableAuthorizationResponseIssuerIdentifier: boolean;

  /**
   * Scopes of the Identity Provider.
   */
  public readonly scopes: string[];

  /**
   * JSON Web Signature Digital Signature Algorithms for ID Token Signature registered at the Identity Provider.
   */
  public readonly idTokenSignatureAlgorithms: Exclude<DigitalSignatureAlgorithm, "none">[];

  /**
   * JSON Web Encryption Key Wrap Algorithms for ID Token Encryption registered at the Identity Provider.
   */
  public readonly idTokenKeyWrapAlgorithms: KeyManagementAlgorithm[];

  /**
   * JSON Web Encryption Content Encryption Algorithms for ID Token Encryption registered at the Identity Provider.
   */
  public readonly idTokenContentEncryptionAlgorithms: ContentEncryptionAlgorithm[];

  /**
   * UI Locales registered at the Identity Provider.
   */
  public readonly uiLocales: string[];

  /**
   * Authentication Context Class References registered at the Identity Provider.
   */
  public readonly acrValues: AuthenticationContextClassReference[];

  /**
   * Defines the Interactions Settings.
   */
  public readonly interactions: InteractionsSettings;

  /**
   * Defines the Cookies Settings.
   */
  public readonly cookies: CookiesSettings;

  /**
   * Instantiates a new Settings.
   *
   * @param parameters Parameters of the Settings.
   * @throws {TypeError} The provided Settings Parameters is invalid.
   */
  public constructor(parameters: SettingsParameters) {
    if (!Objects.isPlain(parameters)) {
      throw new TypeError("The provided Settings Parameters is invalid.");
    }

    this.issuer = this.getIssuer(parameters);
    this.secretKey = this.getSecretKey(parameters);
    this.minimumMaxAge = this.getMinimumMaxAge(parameters);
    this.enableAuthorizationResponseIssuerIdentifier = this.getEnableAuthorizationResponseIssuerIdentifier(parameters);
    this.scopes = this.getScopes(parameters);
    this.idTokenSignatureAlgorithms = this.getIdTokenSignatureAlgorithms(parameters);
    this.idTokenKeyWrapAlgorithms = this.getIdTokenKeyWrapAlgorithms(parameters);
    this.idTokenContentEncryptionAlgorithms = this.getIdTokenContentEncryptionAlgorithms(parameters);
    this.uiLocales = this.getUiLocales(parameters);
    this.acrValues = this.getAcrValues(parameters);
    this.interactions = this.getInteractions(parameters);
    this.cookies = this.getCookies(parameters);

    this.checkIdTokenAlgorithms();
  }

  /**
   * Checks and returns the provided Issuer URL.
   *
   * @param parameters Parameters of the Settings.
   * @returns Issuer URL.
   * @throws {TypeError} The provided Issuer URL is invalid.
   */
  private getIssuer(parameters: SettingsParameters): URL {
    if (!("issuer" in parameters) || !Strings.isNonEmpty(parameters.issuer) || !URL.canParse(parameters.issuer)) {
      throw new TypeError("The provided Issuer URL is invalid.");
    }

    return new URL(parameters.issuer);
  }

  /**
   * Checks and returns the provided Secret Key.
   *
   * @param parameters Parameters of the Settings.
   * @returns Provided Secret Key.
   * @throws {TypeError} The provided Secret Key is invalid.
   */
  private getSecretKey(parameters: SettingsParameters): string {
    if (!Strings.isNonEmpty(parameters.secretKey)) {
      throw new TypeError("The provided Secret Key is invalid.");
    }

    return parameters.secretKey;
  }

  /**
   * Checks and returns the provided Minimum Max Age or the Default Minimum Max Age.
   *
   * @param parameters Parameters of the Settings.
   * @returns Provided Minimum Max Age or Default Minimum Max Age.
   * @throws {TypeError} The provided Minimum Max Age is invalid.
   */
  private getMinimumMaxAge(parameters: SettingsParameters): number {
    if (
      "minimumMaxAge" in parameters &&
      (typeof parameters.minimumMaxAge !== "number" ||
        !Number.isSafeInteger(parameters.minimumMaxAge) ||
        parameters.minimumMaxAge <= 0)
    ) {
      throw new TypeError("The provided Minimum Max Age is invalid.");
    }

    return parameters.minimumMaxAge ?? DEFAULT_MINIMUM_MAX_AGE;
  }

  /**
   * Checks and returns the provided Enable Authorization Response Issuer Identifier.
   *
   * @param parameters Parameters of the Settings.
   * @returns Provided Enable Authorization Response Issuer Identifier.
   * @throws {TypeError} The provided Enable Authorization Response Issuer Identifier is invalid.
   */
  private getEnableAuthorizationResponseIssuerIdentifier(parameters: SettingsParameters): boolean {
    if (
      "enableAuthorizationResponseIssuerIdentifier" in parameters &&
      typeof parameters.enableAuthorizationResponseIssuerIdentifier !== "boolean"
    ) {
      throw new TypeError("The provided Enable Authorization Response Issuer Identifier is invalid.");
    }

    return parameters.enableAuthorizationResponseIssuerIdentifier ?? false;
  }

  /**
   * Checks and returns the provided Scopes.
   *
   * @param parameters Parameters of the Settings.
   * @returns Scopes.
   * @throws {TypeError} The provided Scopes is invalid.
   */
  private getScopes(parameters: SettingsParameters): string[] {
    if (
      !("scopes" in parameters) ||
      !Array.isArray(parameters.scopes) ||
      parameters.scopes.length === 0 ||
      parameters.scopes.some((scope) => !Strings.isNonEmpty(scope)) ||
      new Set(parameters.scopes).size !== parameters.scopes.length
    ) {
      throw new TypeError("The provided Scopes is invalid.");
    }

    return parameters.scopes;
  }

  /**
   * Checks and returns the provied ID Token Signature Algorithms or an empty array.
   *
   * @param parameters Parameters of the Settings.
   * @returns Provided ID Token Signature Algorithms.
   * @throws {TypeError} The provided ID Token Signature Algorithms is invalid.
   */
  private getIdTokenSignatureAlgorithms(parameters: SettingsParameters): Exclude<DigitalSignatureAlgorithm, "none">[] {
    if (
      !("idTokenSignatureAlgorithms" in parameters) ||
      !Array.isArray(parameters.idTokenSignatureAlgorithms) ||
      parameters.idTokenSignatureAlgorithms.length === 0 ||
      parameters.idTokenSignatureAlgorithms.some((algorithm) => !Strings.isNonEmpty(algorithm))
    ) {
      throw new TypeError("The provided ID Token Signature Algorithms is invalid.");
    }

    return parameters.idTokenSignatureAlgorithms;
  }

  /**
   * Checks and returns the provied ID Token Key Wrap Algorithms or an empty array.
   *
   * @param parameters Parameters of the Settings.
   * @returns Provided ID Token Key Wrap Algorithms.
   * @throws {TypeError} The provided ID Token Key Wrap Algorithms is invalid.
   */
  private getIdTokenKeyWrapAlgorithms(parameters: SettingsParameters): KeyManagementAlgorithm[] {
    if (
      "idTokenKeyWrapAlgorithms" in parameters &&
      (!Array.isArray(parameters.idTokenKeyWrapAlgorithms) ||
        parameters.idTokenKeyWrapAlgorithms.length === 0 ||
        parameters.idTokenKeyWrapAlgorithms.some((algorithm) => !Strings.isNonEmpty(algorithm)))
    ) {
      throw new TypeError("The provided ID Token Key Wrap Algorithms is invalid.");
    }

    return parameters.idTokenKeyWrapAlgorithms ?? [];
  }

  /**
   * Checks and returns the provied ID Token Content Encryption Algorithms or an empty array.
   *
   * @param parameters Parameters of the Settings.
   * @returns Provided ID Token Content Encryption Algorithms.
   * @throws {TypeError} The provided ID Token Content Encryption Algorithms is invalid.
   */
  private getIdTokenContentEncryptionAlgorithms(parameters: SettingsParameters): ContentEncryptionAlgorithm[] {
    if (
      "idTokenContentEncryptionAlgorithms" in parameters &&
      (!Array.isArray(parameters.idTokenContentEncryptionAlgorithms) ||
        parameters.idTokenContentEncryptionAlgorithms.length === 0 ||
        parameters.idTokenContentEncryptionAlgorithms.some((algorithm) => !Strings.isNonEmpty(algorithm)))
    ) {
      throw new TypeError("The provided ID Token Content Encryption Algorithms is invalid.");
    }

    return parameters.idTokenContentEncryptionAlgorithms ?? [];
  }

  /**
   * Checks and returns the provided UI Locales or an empty array.
   *
   * @param parameters Parameters of the Settings.
   * @returns Provided UI Locales or an empty array.
   * @throws {TypeError} The provided UI Locales is invalid.
   */
  private getUiLocales(parameters: SettingsParameters): string[] {
    if (
      "uiLocales" in parameters &&
      (!Array.isArray(parameters.uiLocales) ||
        parameters.uiLocales.length === 0 ||
        parameters.uiLocales.some((uiLocale) => !Strings.isNonEmpty(uiLocale)))
    ) {
      throw new TypeError("The provided UI Locales is invalid.");
    }

    return parameters.uiLocales ?? [];
  }

  /**
   * Checks and returns the provided Authentication Context Class References or an empty array.
   *
   * @param parameters Parameters of the Settings.
   * @returns Provided Authentication Context Class References or an empty array.
   * @throws {TypeError} The provided Authentication Context Class References is invalid.
   */
  private getAcrValues(parameters: SettingsParameters): AuthenticationContextClassReference[] {
    if (
      "acrValues" in parameters &&
      (!Array.isArray(parameters.acrValues) ||
        parameters.acrValues.length === 0 ||
        parameters.acrValues.some((acrValue) => !Strings.isNonEmpty(acrValue)))
    ) {
      throw new TypeError("The provided Authentication Context Class References is invalid.");
    }

    return parameters.acrValues ?? [];
  }

  /**
   * Checks and returns the provided Interactions Settings.
   *
   * @param parameters Parameters of the Settings.
   * @returns Provided Interactions Settings.
   * @throws {TypeError} The provided Interactions Settings is invalid.
   */
  private getInteractions(parameters: SettingsParameters): InteractionsSettings {
    if (!("interactions" in parameters) || !Objects.isPlain(parameters.interactions)) {
      throw new TypeError("The provided Interactions Settings is invalid.");
    }

    return new InteractionsSettings(parameters.interactions);
  }

  /**
   * Checks and returns the provided Cookies Settings.
   *
   * @param parameters Parameters of the Settings.
   * @returns Provided Cookies Settings.
   * @throws {TypeError} The provided Cookies Settings is invalid.
   */
  private getCookies(parameters: SettingsParameters): CookiesSettings {
    if ("cookies" in parameters && !Objects.isPlain(parameters.cookies)) {
      throw new TypeError("The provided Cookies Settings is invalid.");
    }

    return new CookiesSettings(parameters.cookies ?? {});
  }

  /**
   * Checks if the combination of provided ID Token Algorithms is valid.
   *
   * @throws {TypeError} The provided combination of ID Token Algorithms is invalid.
   */
  private checkIdTokenAlgorithms(): void {
    const keyWrapEnabled = this.idTokenKeyWrapAlgorithms.length > 0;
    const contentEncryptionEnabled = this.idTokenContentEncryptionAlgorithms.length > 0;

    if (!keyWrapEnabled && contentEncryptionEnabled) {
      throw new TypeError("Missing required ID Token Key Wrap Algorithms when using ID Token Encryption.");
    }

    if (keyWrapEnabled && !contentEncryptionEnabled) {
      throw new TypeError("Missing required ID Token Content Encryption Algorithms when using ID Token Encryption.");
    }
  }
}
