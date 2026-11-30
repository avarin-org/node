import { decode } from "./decode/decode.ts";
import { deserialize } from "./deserialize/deserialize.ts";
import { serialize } from "./serialize/serialize.ts";

interface SignedJsonWebTokenMethods {
  /**
   * Decodes the provided Signed JSON Web Token into its Parameters.
   *
   * @param token Signed JSON Web Token.
   * @param options JSON Web Token Claims Options.
   * @returns Signed JSON Web Token Parameters.
   * @throws {InvalidJsonWebTokenError} The provided JSON Web Token is invalid.
   */
  readonly decode: typeof decode;

  /**
   * Deserializes the provided Signed JSON Web Token.
   *
   * @param token Signed JSON Web Token.
   * @param options Signed JSON Web Token deserialize options.
   * @returns Signed JSON Web Token.
   * @throws {InvalidJsonWebTokenError} Failed to deserialize the Signed JSON Web Token.
   */
  readonly deserialize: typeof deserialize;

  /**
   * Serializes the provided JSON Web Token Parameters into a Signed Token.
   *
   * @param claims JSON Web Token Claims Parameters.
   * @param header JSON Web Signature Protected Header Parameters.
   * @param options Signed JSON Web Token serialize options.
   * @returns Signed JSON Web Token.
   * @throws {InvalidJsonWebTokenError} Failed to serialize the Signed JSON Web Token.
   */
  readonly serialize: typeof serialize;
}

export const signed: SignedJsonWebTokenMethods = {
  decode,
  deserialize,
  serialize,
};
