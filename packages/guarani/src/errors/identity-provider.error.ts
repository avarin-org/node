import type { OutgoingHttpHeader, OutgoingHttpHeaders } from "node:http";

import { Objects } from "@avarin/primitives/objects";
import { Strings } from "@avarin/primitives/strings";

import { HttpResponseStatus } from "../http/response/http-response-status.enum.ts";
import type { ErrorResponse } from "../responses/error/error-response.ts";
import type { ErrorCode } from "./error-code.type.ts";
import type { IdentityProviderErrorOptions } from "./identity-provider.error.options.ts";

/**
 * Implementation of the Identity Provider Error.
 *
 * The Identity Provider Error is a special case of an Http-like Error Response.
 *
 * It allows the definition of Http Response Headers and Status Codes, and it also provides a method to get the Error
 * Parameters as an Error Response that can be used as the Body or Redirect Data of an Http Error Response.
 */
export class IdentityProviderError extends Error {
  /**
   * Error Name.
   */
  public override readonly name: string = "IdentityProviderError";

  /**
   * Error Code.
   */
  public readonly error: ErrorCode;

  /**
   * Error Description.
   */
  public readonly description: string;

  /**
   * Http Response Status Code.
   */
  public readonly status: HttpResponseStatus = HttpResponseStatus.BadRequest;

  /**
   * Http Response Headers.
   */
  public readonly headers: OutgoingHttpHeaders = {};

  /**
   * Indicates if the Identity Provider Error is fatal.
   */
  public readonly fatal: boolean;

  /**
   * Instantiates a new Identity Provider Error.
   *
   * @param error Error Code.
   * @param description Error Description.
   * @param options Error Options.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public constructor(error: ErrorCode, description: string, options: IdentityProviderErrorOptions = {}) {
    if (!Strings.isNonEmpty(error)) {
      throw new TypeError("The provided Error Code is invalid.");
    }

    if (!Strings.isNonEmpty(description)) {
      throw new TypeError("The provided Error Description is invalid.");
    }

    if (!Objects.isPlain(options)) {
      throw new TypeError("The provided Error Options is invalid.");
    }

    if ("fatal" in options && typeof options.fatal !== "boolean") {
      throw new TypeError("The provided Error Option Fatal is invalid.");
    }

    super(description, options);

    this.error = error;
    this.description = description;
    this.fatal = options.fatal ?? false;
  }

  /**
   * Sets an Http Response Header of the Identity Provider Error.
   *
   * @param name Name of the Http Response Header.
   * @param value Value of the Http Response Header.
   * @returns Identity Provider Error.
   * @throws {TypeError} One of the provided arguments is invalid.
   */
  public setHttpHeader(name: string, value: OutgoingHttpHeader): this {
    if (!Strings.isNonEmpty(name)) {
      throw new TypeError("The provided Http Header Name is invalid.");
    }

    if (
      !Strings.isNonEmpty(value) &&
      typeof value !== "number" &&
      (!Array.isArray(value) || value.length === 0 || value.some((item) => !Strings.isNonEmpty(item)))
    ) {
      throw new TypeError("The provided Http Header Value is invalid.");
    }

    this.headers[name] = value;
    return this;
  }

  /**
   * Sets multiple Http Response Headers of the Identity Provider Error.
   *
   * @param headers Http Response Headers.
   * @returns Identity Provider Error.
   * @throws {TypeError} The provided Http Headers is invalid.
   */
  public setHttpHeaders(headers: OutgoingHttpHeaders): this {
    if (!Objects.isPlain(headers)) {
      throw new TypeError("The provided Http Headers is invalid.");
    }

    Object.entries(headers).forEach(([header, value]) => this.setHttpHeader(header, value!));
    return this;
  }

  /**
   * Formats the Identity Provider Error into an Error Response.
   *
   * @returns Identity Provider Error formatted as an Error Response.
   */
  public toJSON(): ErrorResponse {
    return { error: this.error, error_description: this.description };
  }
}
