import { Buffer } from "node:buffer";
import type { OutgoingHttpHeader, OutgoingHttpHeaders } from "node:http";
import { URL } from "node:url";

import { Enum } from "@avarin/primitives/enum";
import { JSON } from "@avarin/primitives/json";
import { Objects } from "@avarin/primitives/objects";
import { Strings } from "@avarin/primitives/strings";

import { HttpResponseStatus } from "./http-response-status.enum.ts";

/**
 * Abstraction of the Http Response.
 *
 * This abstraction is used to facilitate the integration of the Identity Provider with the multiple Http Web Servers
 * developed in NodeJS.
 */
export class HttpResponse {
  /**
   * Http Response Headers.
   */
  public readonly headers: OutgoingHttpHeaders = {};

  /**
   * Http Response Cookies.
   */
  public readonly cookies: NodeJS.Dict<JSON> = {};

  /**
   * Http Response Internal Status.
   */
  #internalStatus: HttpResponseStatus = HttpResponseStatus.OK;

  /**
   * Http Response Internal Body.
   */
  #internalBody: Buffer = Buffer.alloc(0);

  /**
   * Http Response Status.
   */
  public get status(): HttpResponseStatus {
    return this.#internalStatus;
  }

  /**
   * Http Response Encoded Body.
   */
  public get body(): Buffer {
    return this.#internalBody;
  }

  /**
   * Sets the Status of the Http Response.
   *
   * @param status Status of the Http Response.
   * @returns Http Response.
   * @throws {TypeError} The provided Http Response Status is invalid.
   */
  public setStatus(status: HttpResponseStatus): this {
    if (typeof status !== "number" || !Number.isSafeInteger(status) || !Enum.hasValue(HttpResponseStatus, status)) {
      throw new TypeError("The provided Http Response Status is invalid.");
    }

    this.#internalStatus = status;
    return this;
  }

  /**
   * Sets a Header of the Http Response.
   *
   * @param name Name of the Http Response Header.
   * @param value Value of the Http Response Header.
   * @returns Http Response.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public setHeader(name: string, value: OutgoingHttpHeader): this {
    if (!Strings.isNonEmpty(name)) {
      throw new TypeError("The provided Http Response Header Name is invalid.");
    }

    if (
      !Strings.isNonEmpty(value) &&
      typeof value !== "number" &&
      (!Array.isArray(value) || value.length === 0 || value.some((item) => !Strings.isNonEmpty(item)))
    ) {
      throw new TypeError("The provided Http Response Header Value is invalid.");
    }

    this.headers[name] = value;
    return this;
  }

  /**
   * Sets multiple Headers of the Http Response.
   *
   * @param headers Http Response Headers.
   * @returns Http Response.
   * @throws {TypeError} The provided Http Headers is invalid.
   */
  public setHeaders(headers: OutgoingHttpHeaders): this {
    if (!Objects.isPlain(headers)) {
      throw new TypeError("The provided Http Response Headers is invalid.");
    }

    Object.entries(headers).forEach(([header, value]) => this.setHeader(header, value!));
    return this;
  }

  /**
   * Sets a Cookie of the Http Response.
   *
   * @param name Name of the Http Response Cookie.
   * @param value Value of the Http Response Cookie.
   * @returns Http Response.
   * @throws {TypeError} The provided Http Response Cookie is invalid.
   */
  public setCookie(name: string, value: JSON): this {
    if (!Strings.isNonEmpty(name)) {
      throw new TypeError("The provided Http Response Cookie Name is invalid.");
    }

    this.cookies[name] = value;
    return this;
  }

  /**
   * Sets multiple Cookies of the Http Response.
   *
   * @param cookies Http Response Cookies.
   * @returns Http Response.
   * @throws {TypeError} The provided Http Response Cookies is invalid.
   */
  public setCookies(cookies: NodeJS.Dict<JSON>): this {
    if (!Objects.isPlain(cookies)) {
      throw new TypeError("The provided Http Response Cookies is invalid.");
    }

    Object.entries(cookies).forEach(([cookie, value]) => this.setCookie(cookie, value!));
    return this;
  }

  /**
   * Redirects the User-Agent to the provided Redirect URL.
   *
   * @param url URL that the User-Agent will be redirected to.
   * @returns Http Response.
   * @throws {TypeError} The provided Redirect URL is invalid.
   */
  public redirect(url: string | URL): this {
    if (!(url instanceof URL) && (!Strings.isNonEmpty(url) || !URL.canParse(url))) {
      throw new TypeError("The provided Redirect URL is invalid.");
    }

    this.setHeader("location", new URL(url).href).setStatus(HttpResponseStatus.SeeOther);
    return this;
  }

  /**
   * Defines the provided object as the JSON Encoded Body of the Http Response.
   *
   * @param data Object to be used as the JSON Encoded Body of the Http Response.
   * @returns Http Response.
   * @throws {TypeError} The provided Data is invalid.
   */
  public json(data: unknown): this {
    if (!JSON.check(data)) {
      throw new TypeError("The provided JSON Data is invalid.");
    }

    this.setHeader("content-type", "application/json");
    this.#internalBody = Buffer.from(JSON.stringify(data), "utf8");

    return this;
  }

  /**
   * Defines the provided Html String as the Body of the Http Response.
   *
   * @param html Html String to be used as the Body of the Http Response.
   * @returns Http Response.
   * @throws {TypeError} The provided Data is invalid.
   */
  public html(html: string): this {
    if (!Strings.isNonEmpty(html)) {
      throw new TypeError("The provided Html is invalid.");
    }

    this.setHeader("content-type", "text/html; charset=UTF-8");
    this.#internalBody = Buffer.from(html, "utf8");

    return this;
  }
}
