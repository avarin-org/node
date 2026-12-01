import { Buffer } from "node:buffer";

import { Functions } from "@avarin/primitives/functions";
import { JSON } from "@avarin/primitives/json";
import { Objects } from "@avarin/primitives/objects";
import type { Constructor } from "@avarin/primitives/types";

import { InvalidJoseHeaderError } from "../../../../errors/invalid-jose-header.error.ts";
import { InvalidJsonWebSignatureError } from "../../../../errors/invalid-jsonwebsignature.error.ts";
import { jose } from "../../../../jose/index.ts";
import { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import { checkPartialJoseHeader } from "../../../../utils/check-partial-jose-header/check-partial-jose-header.ts";
import { header } from "../../../header/index.ts";
import type { JsonWebSignatureHeaderParameters } from "../../../header/jsonwebsignature.header.parameters.ts";
import { JsonWebSignatureHeader } from "../../../header/jsonwebsignature.header.ts";
import type { GeneralJsonWebSignatureHeaders } from "../general.jsonwebsignature.headers.ts";
import type {
  GeneralJsonWebSignatureToken,
  GeneralJsonWebSignatureTokenSignature,
} from "../general.jsonwebsignature.token.ts";
import type { SerializeOptions } from "./serialize.options.ts";

function validatePayload(payload: Buffer): void {
  if (!Buffer.isBuffer(payload) || payload.byteLength === 0) {
    throw new TypeError("The provided Payload is invalid.");
  }
}

function validateHeaders(headersCollection: GeneralJsonWebSignatureHeaders[]): void {
  if (
    !Array.isArray(headersCollection) ||
    headersCollection.length === 0 ||
    headersCollection.some((headers) => !Objects.isPlain(headers))
  ) {
    throw new TypeError("The provided JSON Web Signature Headers is invalid.");
  }

  const isUnencodedHeader: boolean[] = [];

  headersCollection.forEach((headers) => {
    if (
      "protectedHeader" in headers &&
      (!Objects.isPlain(headers.protectedHeader) || !checkPartialJoseHeader(headers.protectedHeader))
    ) {
      throw new TypeError("The provided JSON Web Signature Protected Header is invalid.");
    }

    if (
      "unprotectedHeader" in headers &&
      (!Objects.isPlain(headers.unprotectedHeader) || !checkPartialJoseHeader(headers.unprotectedHeader))
    ) {
      throw new TypeError("The provided JSON Web Signature Unprotected Header is invalid.");
    }

    if (!("protectedHeader" in headers) && !("unprotectedHeader" in headers)) {
      throw new TypeError("Missing at least one required JSON Web Signature Header.");
    }

    if (
      !new Set(Object.keys(headers.protectedHeader ?? {})).isDisjointFrom(
        new Set(Object.keys(headers.unprotectedHeader ?? {})),
      )
    ) {
      throw new TypeError("Cannot have repeated JSON Web Signature Header Parameters.");
    }

    if ("unprotectedHeader" in headers) {
      if ("crit" in headers.unprotectedHeader) {
        throw new InvalidJoseHeaderError('Invalid JSON Web Signature Unprotected Header Parameter "crit".');
      }

      if ("b64" in headers.unprotectedHeader) {
        throw new InvalidJoseHeaderError('Invalid JSON Web Signature Unprotected Header Parameter "b64".');
      }
    }

    const headerParameters = {
      ...headers.protectedHeader,
      ...headers.unprotectedHeader,
    } as JsonWebSignatureHeaderParameters;

    if (!header.check(headerParameters)) {
      throw new InvalidJoseHeaderError("The provided JSON Web Signature Header Parameters is invalid.");
    }

    isUnencodedHeader.push(headerParameters.b64 === false);
  });

  if (isUnencodedHeader.some((result) => result !== isUnencodedHeader[0])) {
    throw new InvalidJoseHeaderError('Mismatching JSON Web Signature Headers Parameter "b64".');
  }
}

function validateOptions(options: SerializeOptions, headers: GeneralJsonWebSignatureHeaders[]): void {
  if (!Objects.isPlain(options)) {
    throw new TypeError("The provided General JSON Web Signature Serialize Options is invalid.");
  }

  if (
    "jsonWebKeys" in options &&
    (!Array.isArray(options.jsonWebKeys) ||
      options.jsonWebKeys.length === 0 ||
      options.jsonWebKeys.some((jwk) => jwk !== null && !(jwk instanceof JsonWebKey)) ||
      options.jsonWebKeys.length !== headers.length)
  ) {
    throw new TypeError('The provided General JSON Web Signature Serialize Option "jsonWebKeys" is invalid.');
  }

  if ("detached" in options && typeof options.detached !== "boolean") {
    throw new TypeError('The provided General JSON Web Signature Serialize Option "detached" is invalid.');
  }

  if (
    "HeaderConstructor" in options &&
    (!Functions.isClass(options.HeaderConstructor) ||
      !(options.HeaderConstructor.prototype instanceof JsonWebSignatureHeader))
  ) {
    throw new TypeError('The provided General JSON Web Signature Serialize Option "HeaderConstructor" is invalid.');
  }
}

/**
 * Serializes the provided JSON Web Signature Parameters into a General Token.
 *
 * @param payload JSON Web Signature Payload.
 * @param headers JSON Web Signature Headers Parameters.
 * @param options General JSON Web Signature serialize options.
 * @returns General JSON Web Signature Token.
 * @throws {InvalidJoseHeaderError} One of the provided JSON Web Signature Header Parameters is invalid.
 * @throws {InvalidJsonWebKeyError} The provided JSON Web Key cannot be used to serialize the General JSON Web
 *   Signature.
 * @throws {InvalidJsonWebSignatureError} Failed to serialize the General JSON Web Signature.
 * @throws {TypeError} One of the provided arguments is invalid.
 */
export async function serialize<T extends JsonWebSignatureHeader = JsonWebSignatureHeader>(
  payload: Buffer,
  headers: GeneralJsonWebSignatureHeaders[],
  options: SerializeOptions<T> = {},
): Promise<GeneralJsonWebSignatureToken> {
  validatePayload(payload);
  validateHeaders(headers);
  validateOptions(options, headers);

  const firstJoseHeader = {
    ...headers[0]!.protectedHeader,
    ...headers[0]!.unprotectedHeader,
  } as JsonWebSignatureHeaderParameters;

  const isPayloadUnencoded = firstJoseHeader.b64 === false;

  if (isPayloadUnencoded && payload.includes(0x2e) && options.detached !== true) {
    throw new InvalidJsonWebSignatureError("The provided Unencoded Payload cannot be serialized.");
  }

  const token: GeneralJsonWebSignatureToken = {
    signatures: await Promise.all(
      headers.map(async (namedHeaders, index) => {
        const jwk = options.jsonWebKeys?.[index];

        const HeaderConstructor = (options.HeaderConstructor ?? JsonWebSignatureHeader) as Constructor<T>;

        const joseHeader = await jose.header.create(HeaderConstructor, {
          ...namedHeaders.protectedHeader,
          ...namedHeaders.unprotectedHeader,
        } as JsonWebSignatureHeaderParameters);

        const jsonWebKey = jwk === null || jwk instanceof JsonWebKey ? jwk : joseHeader.jsonWebKey;

        const encodedProtectedHeader = Objects.isPlain(namedHeaders.protectedHeader)
          ? Buffer.from(JSON.stringify(namedHeaders.protectedHeader), "utf8").toString("base64url")
          : "";

        const message = isPayloadUnencoded
          ? Buffer.concat([Buffer.from(`${encodedProtectedHeader}.`, "ascii"), payload])
          : Buffer.from(`${encodedProtectedHeader}.${payload.toString("base64url")}`, "ascii");

        const signature = await joseHeader.digitalSignatureBackend.sign(message, jsonWebKey);

        const signaturesParameters: GeneralJsonWebSignatureTokenSignature = {
          signature: signature.toString("base64url"),
        };

        if (Objects.isPlain(namedHeaders.protectedHeader)) {
          Reflect.set(signaturesParameters, "protected", encodedProtectedHeader);
        }

        if (Objects.isPlain(namedHeaders.unprotectedHeader)) {
          Reflect.set(signaturesParameters, "header", namedHeaders.unprotectedHeader);
        }

        return signaturesParameters;
      }),
    ),
  };

  if (options.detached !== true) {
    Reflect.set(token, "payload", payload.toString(isPayloadUnencoded ? "utf8" : "base64url"));
  }

  return token;
}
