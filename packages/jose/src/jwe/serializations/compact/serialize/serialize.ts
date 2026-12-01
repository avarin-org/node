import { Buffer } from "node:buffer";

import { Functions } from "@avarin/primitives/functions";
import { JSON } from "@avarin/primitives/json";
import { Objects } from "@avarin/primitives/objects";
import type { Constructor } from "@avarin/primitives/types";

import { jose } from "../../../../jose/index.ts";
import { CompressionBackend } from "../../../../jwa/jwe/zip/compression.backend.ts";
import { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import { header as jweHeader } from "../../../header/index.ts";
import type { JsonWebEncryptionHeaderParameters } from "../../../header/jsonwebencryption.header.parameters.ts";
import { JsonWebEncryptionHeader } from "../../../header/jsonwebencryption.header.ts";
import type { SerializeOptions } from "./serialize.options.ts";

function validatePlaintext(plaintext: Buffer): void {
  if (!Buffer.isBuffer(plaintext) || plaintext.byteLength === 0) {
    throw new TypeError("The provided Plaintext is invalid.");
  }
}

function validateHeader(header: JsonWebEncryptionHeaderParameters): void {
  if (!jweHeader.check(header)) {
    throw new TypeError("The provided JSON Web Encryption Protected Header is invalid.");
  }
}

function validateOptions(options: SerializeOptions): void {
  if (!Objects.isPlain(options)) {
    throw new TypeError("The provided Compact JSON Web Encryption Serialize Options is invalid.");
  }

  if ("jsonWebKey" in options && !(options.jsonWebKey instanceof JsonWebKey)) {
    throw new TypeError('The provided Compact JSON Web Encryption Serialize Option "jsonWebKey" is invalid.');
  }

  if ("detached" in options && typeof options.detached !== "boolean") {
    throw new TypeError('The provided Compact JSON Web Encryption Serialize Option "detached" is invalid.');
  }

  if (
    "HeaderConstructor" in options &&
    (!Functions.isClass(options.HeaderConstructor) ||
      !(options.HeaderConstructor.prototype instanceof JsonWebEncryptionHeader))
  ) {
    throw new TypeError('The provided Compact JSON Web Encryption Serialize Option "HeaderConstructor" is invalid.');
  }
}

/**
 * Serializes the provided JSON Web Encryption Parameters into a Compact Token.
 *
 * @param plaintext JSON Web Encryption Plaintext.
 * @param header JSON Web Encryption Protected Header Parameters.
 * @param options Compact JSON Web Encryption serialize options.
 * @returns Compact JSON Web Encryption Token.
 * @throws {InvalidJoseHeaderError} The provided JSON Web Encryption Protected Header Parameters is invalid.
 * @throws {InvalidJsonWebEncryptionError} Failed to serialize the Compact JSON Web Encryption.
 * @throws {InvalidJsonWebKeyError} The provided JSON Web Key cannot be used to serialize the Compact JSON Web
 *   Encryption.
 * @throws {TypeError} One of the provided arguments is invalid.
 */
export async function serialize<T extends JsonWebEncryptionHeader = JsonWebEncryptionHeader>(
  plaintext: Buffer,
  header: JsonWebEncryptionHeaderParameters,
  options: SerializeOptions<T> = {},
): Promise<string> {
  validatePlaintext(plaintext);
  validateHeader(header);
  validateOptions(options);

  const HeaderConstructor = (options.HeaderConstructor ?? JsonWebEncryptionHeader) as Constructor<T>;
  const joseHeader = await jose.header.create(HeaderConstructor, header);

  const { compressionBackend, contentEncryptionBackend, keyManagementBackend, parameters } = joseHeader;

  const jsonWebKey = options.jsonWebKey ?? joseHeader.jsonWebKey!;

  const contentEncryptionKey = await keyManagementBackend.generateContentEncryptionKey(jsonWebKey, joseHeader);
  const encryptedKey = await keyManagementBackend.wrap(contentEncryptionKey, jsonWebKey, joseHeader);

  const encodedProtectedHeader = Buffer.from(JSON.stringify(parameters), "utf8").toString("base64url");
  const additionalAuthenticatedData = Buffer.from(encodedProtectedHeader, "ascii");

  if (compressionBackend instanceof CompressionBackend) {
    plaintext = await compressionBackend.compress(plaintext);
  }

  const initializationVector = await contentEncryptionBackend.generateInitializationVector();

  const [ciphertext, authenticationTag] = await contentEncryptionBackend.encrypt(
    plaintext,
    contentEncryptionKey,
    additionalAuthenticatedData,
    initializationVector,
  );

  const encodedEncryptedKey = encryptedKey.toString("base64url");
  const encodedInitializationVector = initializationVector.toString("base64url");
  const encodedCiphertext = ciphertext.toString("base64url");
  const encodedAuthenticationTag = authenticationTag.toString("base64url");

  return [
    encodedProtectedHeader,
    encodedEncryptedKey,
    encodedInitializationVector,
    options.detached === true ? "" : encodedCiphertext,
    encodedAuthenticationTag,
  ].join(".");
}
