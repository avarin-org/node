import { Buffer } from "node:buffer";
import type { IncomingHttpHeaders } from "node:http";
import type { ParsedUrlQuery } from "node:querystring";
import qs from "node:querystring";
import { URL } from "node:url";

import { Enum } from "@avarin/primitives/enum";
import { JSON } from "@avarin/primitives/json";
import { Objects } from "@avarin/primitives/objects";
import { Strings } from "@avarin/primitives/strings";

import { InvalidRequestError } from "../../errors/invalid-request/invalid-request.error.ts";
import { UnsupportedMediaTypeError } from "../../errors/unsupported-media-type/unsupported-media-type.error.ts";
import { HttpRequestMethod } from "./http-request-method.enum.ts";
import type { HttpRequestParameters } from "./http-request.parameters.ts";

/**
 * Abstraction of the Http Request.
 *
 * This abstraction is used to facilitate the integration of the Identity Provider with the multiple Web Servers
 * developed in NodeJS.
 */
export class HttpRequest {
  /**
   * Http Request Method.
   */
  public readonly method: HttpRequestMethod;

  /**
   * Http Request Path.
   */
  public readonly path: string;

  /**
   * Http Request Query Parameters.
   */
  public readonly query: ParsedUrlQuery;

  /**
   * Http Request Headers.
   */
  public readonly headers: IncomingHttpHeaders;

  /**
   * Http Request Cookies.
   */
  public readonly cookies: NodeJS.Dict<unknown>;

  /**
   * Http Request Body.
   */
  private body!: NodeJS.Dict<JSON>;

  /**
   * Http Request Raw Body.
   */
  readonly #rawBody: Buffer;

  /**
   * Instantiates a new Http Request.
   *
   * @param parameters Http Request Parameters.
   * @throws {TypeError} The provided Http Request Parameters is invalid.
   */
  public constructor(parameters: HttpRequestParameters) {
    this.validateHttpRequestParameters(parameters);

    this.method = parameters.method;
    this.path = parameters.url.pathname;
    this.query = qs.parse(parameters.url.search.substring(1));
    this.headers = parameters.headers;
    this.cookies = parameters.cookies;
    this.#rawBody = parameters.body;
  }

  /**
   * Returns the Http Request Body if the Content-Type is **application/x-www-form-urlencoded**.
   *
   * @returns Http Request Body.
   * @throws {UnsupportedMediaTypeError} The Content-Type of the Http Request Body is invalid.
   */
  public form<T extends ParsedUrlQuery>(): T {
    this.expectContentType("application/x-www-form-urlencoded");
    return (this.body ??= qs.parse(this.#rawBody.toString("utf8"))) as T;
  }

  /**
   * Returns the Http Request Body if the Content-Type is **application/json**.
   *
   * @returns Http Request Body.
   * @throws {InvalidRequestError} The provided Http Request Body is invalid.
   * @throws {UnsupportedMediaTypeError} The Content-Type of the Http Request Body is invalid.
   */
  public json<T extends NodeJS.Dict<JSON>>(): T {
    this.expectContentType("application/json");
    return (this.body ??= this.parseJsonEncodedBody<T>()) as T;
  }

  /**
   * Validates the provided Http Request Parameters.
   *
   * @param parameters Http Request Parameters.
   * @throws {TypeError} The provided Http Request Parameters is invalid.
   */
  private validateHttpRequestParameters(parameters: HttpRequestParameters): void {
    if (!Objects.isPlain(parameters)) {
      throw new TypeError("The provided Http Request Parameters is invalid.");
    }

    if (!("method" in parameters) || !Strings.isNonEmpty(parameters.method)) {
      throw new TypeError("Invalid Http Request Method.");
    }

    if (!Enum.hasValue(HttpRequestMethod, parameters.method)) {
      throw new TypeError(`Unsupported Http Request Method "${parameters.method}".`);
    }

    if (!("url" in parameters) || !(parameters.url instanceof URL)) {
      throw new TypeError("Invalid Http Request URL.");
    }

    if (!("headers" in parameters) || !this.isValidHttpRequestHeaders(parameters.headers)) {
      throw new TypeError("Invalid Http Request Headers.");
    }

    if (!("cookies" in parameters) || !Objects.isPlain(parameters.cookies)) {
      throw new TypeError("Invalid Http Request Cookies.");
    }

    if (!("body" in parameters) || !Buffer.isBuffer(parameters.body)) {
      throw new TypeError("Invalid Http Request Body.");
    }
  }

  /**
   * Checks if the value of the Http Header Content-Type is the one expected by the application.
   *
   * @param contentType Expected Content Type.
   * @throws {UnsupportedMediaTypeError} The provided Content-Type is unsupported.
   */
  private expectContentType(contentType: string): void {
    if (this.headers["content-type"] !== contentType) {
      throw new UnsupportedMediaTypeError(`Unexpected Content-Type "${this.headers["content-type"]}".`, {
        fatal: true,
      });
    }
  }

  /**
   * Parses the JSON Encoded Body into a simple object.
   *
   * @param data JSON Encoded Data to be parsed.
   * @returns Parsed JSON Encoded Data.
   * @throws {InvalidRequestError} The provided Http Request Body is invalid.
   */
  private parseJsonEncodedBody<T extends NodeJS.Dict<JSON>>(): T {
    try {
      return JSON.parse(this.#rawBody.toString("utf8"));
    } catch (error: unknown) {
      throw new InvalidRequestError("The provided Http Request Body is invalid.", { cause: error, fatal: true });
    }
  }

  private isValidHttpRequestHeaders(headers: IncomingHttpHeaders): boolean {
    return (
      Objects.isPlain(headers) &&
      Object.values(headers).every(
        (header) =>
          Strings.isNonEmpty(header) ||
          (Array.isArray(header) && header.length > 0 && header.every((item) => Strings.isNonEmpty(item))),
      )
    );
  }
}
