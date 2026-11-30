import { Buffer } from "node:buffer";

import { JSON } from "@avarin/primitives/json";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";

import { InvalidJsonWebTokenClaimsError } from "../../../../errors/invalid-jsonwebtoken-claims.error.ts";
import { InvalidJsonWebTokenError } from "../../../../errors/invalid-jsonwebtoken.error.ts";
import type { OctetSequenceJsonWebKeyParameters } from "../../../../jwa/jwk/oct/octet-sequence.jsonwebkey.parameters.ts";
import { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import type { JsonWebSignatureHeaderParameters } from "../../../../jws/header/jsonwebsignature.header.parameters.ts";
import { JsonWebSignatureHeader } from "../../../../jws/header/jsonwebsignature.header.ts";
import { jws } from "../../../../jws/index.ts";
import { claims as jwtClaims } from "../../../claims/index.ts";
import type { JsonWebTokenClaimsParameters } from "../../../claims/jsonwebtoken.claims.parameters.ts";
import { JsonWebTokenClaims } from "../../../claims/jsonwebtoken.claims.ts";
import type { SignedJsonWebToken } from "../signed.jsonwebtoken.ts";
import { deserialize } from "./deserialize.ts";

class CustomJsonWebSignatureHeader extends JsonWebSignatureHeader {}
class CustomJsonWebTokenClaims extends JsonWebTokenClaims {}

const invalidOneArgument: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  "",
];

const invalidTwoArguments: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  Symbol("a"),
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  "",
  Buffer,
];

const invalidOptionsTwoArguments: any[] = [
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  [],
];

const invalidTokensTwoArguments: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  "",
];

const invalidThreeArguments: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  Buffer,
];

const invalidTokensThreeArguments: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  Symbol("a"),
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  "",
  Buffer,
];

const invalidConstructorsThreeArguments: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  Buffer,
];

const invalidClaimsConstructorsThreeArguments: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  Buffer,
];

const invalidHeaderConstructorsThreeArguments: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  Symbol("a"),
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  Buffer,
];

const invalidOptionsThreeArguments: any[] = [
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  [],
];

const invalidConstructorsFourArguments: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  Buffer,
];

const invalidTokensFourArguments: any[] = [
  undefined,
  null,
  true,
  1,
  1.2,
  1n,
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  "",
];

const invalidOptionsFourArguments: any[] = [
  null,
  true,
  1,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  [],
];

describe("deserialize()", () => {
  let now!: number;
  let claims!: JsonWebTokenClaimsParameters;

  let jwsCompactDeserializeSpy: Mock;
  let jwtClaimsParseSpy: Mock;

  const badPayloadTokenWithB64InProtectedHeader =
    "eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il19." +
    '{"iat": 1723010455, "sub": "078BWDDXasdcg8"}.' +
    "uXQJV7FqjHNukDJPwTa4wtywtIoQ9CiBf16ETgFeKjA";

  const badPayloadTokenWithB64AndJwkInProtectedHeader =
    "eyJhbGciOiJIUzI1NiIsImI2NCI6ZmFsc2UsImNyaXQiOlsiYjY0Il0sImp3ayI6" +
    "eyJrIjoicURNODBpZ3ZqYTRUZ190TnNFdVdEaGwyYk1NNl9OZ0pFbGRGaElFdXdx" +
    "USIsImt0eSI6Im9jdCJ9fQ." +
    '{"iat": 1723010455, "sub": "078BWDDXasdcg8"}.' +
    "2a8x0jGsIs2O9MmjbG6gqMgwa9PItttNdCE6I_6kfgA";

  const badPayloadToken =
    "eyJhbGciOiJIUzI1NiJ9." +
    "eyJhdWQiOiJodHRwczovL2F1ZGllbmNlLmV4YW1wbGUuY29tIiwiZXhwIjoxNzg2" +
    "NDk2NDAwLCJpYXQiOiIxNzg2NDkyODAwIiwiaXNzIjoiaHR0cHM6Ly9pc3N1ZXIu" +
    "ZXhhbXBsZS5jb20iLCJqdGkiOiI3NTgxMDFhYy1jZTgyLTQ5ZTQtOWQ0My0xZTVi" +
    "ZmM2MjI1OTMiLCJuYmYiOjE3ODY0OTI4MDAsInN1YiI6Imh0dHBzOi8vc3ViamVj" +
    "dC5leGFtcGxlLmNvbSJ9." +
    "Ksr3DaYmED-4DqUB3L3dGYCQBnosq_hBmcrWgReqOqQ";

  const badPayloadTokenWithJwkInProtectedHeader =
    "eyJhbGciOiJIUzI1NiIsImp3ayI6eyJrIjoicURNODBpZ3ZqYTRUZ190TnNFdVdE" +
    "aGwyYk1NNl9OZ0pFbGRGaElFdXdxUSIsImt0eSI6Im9jdCJ9fQ." +
    "eyJhdWQiOiJodHRwczovL2F1ZGllbmNlLmV4YW1wbGUuY29tIiwiZXhwIjoxNzg2" +
    "NDk2NDAwLCJpYXQiOiIxNzg2NDkyODAwIiwiaXNzIjoiaHR0cHM6Ly9pc3N1ZXIu" +
    "ZXhhbXBsZS5jb20iLCJqdGkiOiI3NTgxMDFhYy1jZTgyLTQ5ZTQtOWQ0My0xZTVi" +
    "ZmM2MjI1OTMiLCJuYmYiOjE3ODY0OTI4MDAsInN1YiI6Imh0dHBzOi8vc3ViamVj" +
    "dC5leGFtcGxlLmNvbSJ9." +
    "uIp56-k8HJv596JW2Pyx_j0ZtM4REBgQgXxs5jcYrvI";

  const tokenWithJwkInProtectedHeader =
    "eyJhbGciOiJIUzI1NiIsImp3ayI6eyJrIjoicURNODBpZ3ZqYTRUZ190TnNFdVdE" +
    "aGwyYk1NNl9OZ0pFbGRGaElFdXdxUSIsImt0eSI6Im9jdCJ9fQ." +
    "eyJhdWQiOiJodHRwczovL2F1ZGllbmNlLmV4YW1wbGUuY29tIiwiZXhwIjoxNzg2" +
    "NDk2NDAwLCJpYXQiOjE3ODY0OTI4MDAsImlzcyI6Imh0dHBzOi8vaXNzdWVyLmV4" +
    "YW1wbGUuY29tIiwianRpIjoiNzU4MTAxYWMtY2U4Mi00OWU0LTlkNDMtMWU1YmZj" +
    "NjIyNTkzIiwibmJmIjoxNzg2NDkyODAwLCJzdWIiOiJodHRwczovL3N1YmplY3Qu" +
    "ZXhhbXBsZS5jb20ifQ." +
    "w0n7FekPZh73j-0x_QoYOYUpEeCykvK3-NuCJFR2fIc";

  const token =
    "eyJhbGciOiJIUzI1NiJ9." +
    "eyJhdWQiOiJodHRwczovL2F1ZGllbmNlLmV4YW1wbGUuY29tIiwiZXhwIjoxNzg2" +
    "NDk2NDAwLCJpYXQiOjE3ODY0OTI4MDAsImlzcyI6Imh0dHBzOi8vaXNzdWVyLmV4" +
    "YW1wbGUuY29tIiwianRpIjoiNzU4MTAxYWMtY2U4Mi00OWU0LTlkNDMtMWU1YmZj" +
    "NjIyNTkzIiwibmJmIjoxNzg2NDkyODAwLCJzdWIiOiJodHRwczovL3N1YmplY3Qu" +
    "ZXhhbXBsZS5jb20ifQ." +
    "XJw3cPkuZb525-dy_7uFBZcVs8-ds6ka4hE5YhV6AhI";

  const jsonWebKey = new JsonWebKey<OctetSequenceJsonWebKeyParameters>({
    k: "qDM80igvja4Tg_tNsEuWDhl2bMM6_NgJEldFhIEuwqQ",
    kty: "oct",
  });

  const header: JsonWebSignatureHeaderParameters = { alg: "HS256" };
  const headerWithJwk: JsonWebSignatureHeaderParameters = { alg: "HS256", jwk: jsonWebKey.parameters };

  beforeEach(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-08-12T00:00:00Z"));

    now = Math.floor(Date.now() / 1000);

    claims = {
      aud: "https://audience.example.com",
      exp: now + 3600,
      iat: now,
      iss: "https://issuer.example.com",
      jti: "758101ac-ce82-49e4-9d43-1e5bfc622593",
      nbf: now,
      sub: "https://subject.example.com",
    };

    jwsCompactDeserializeSpy = vi.spyOn(jws.compact, "deserialize");
    jwtClaimsParseSpy = vi.spyOn(jwtClaims, "parse");
  });

  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  // #region One Argument
  it.each(invalidOneArgument)(
    "should throw when the provided Signed JSON Web Token is invalid (token).",
    async (arg) => {
      const error = new TypeError("One of the provided arguments is invalid.");
      await expect(deserialize(arg)).rejects.toThrow(error);
      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
    },
  );

  it("should throw when the provided Signed JSON Web Token has an unencoded Payload (token).", async () => {
    const cause = new InvalidJsonWebTokenError('Cannot use the JOSE Header Parameter "b64".');
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(deserialize(badPayloadTokenWithB64AndJwkInProtectedHeader)).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebSignatureHeader,
      badPayloadTokenWithB64AndJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
  });

  it("should throw when the provided Signed JSON Web Token has an invalid Payload (token).", async () => {
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.");

    await expect(deserialize(badPayloadTokenWithJwkInProtectedHeader)).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebSignatureHeader,
      badPayloadTokenWithJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebTokenClaims,
      JSON.stringify({ ...claims, iat: claims.iat!.toString() }),
    );
  });

  it("should return the deserialized Signed JSON Web Token (token).", async () => {
    await expect(deserialize(tokenWithJwkInProtectedHeader)).resolves.toStrictEqual<SignedJsonWebToken>({
      claims: new JsonWebTokenClaims(claims),
      header: new JsonWebSignatureHeader(headerWithJwk),
    });

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebSignatureHeader,
      tokenWithJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, JSON.stringify(claims));
  });
  // #endregion

  // #region Two Arguments
  it.each(invalidTwoArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Two Arguments).",
    async (arg) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(arg, expect.anything())).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidOptionsTwoArguments)(
    "should throw when the provided Signed JSON Web Token Deserialize Options is invalid (token, options).",
    async (options) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(token, options)).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidTokensTwoArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Claims, token).",
    async (_token) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebTokenClaims, _token)).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidTokensTwoArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Header, token).",
    async (_token) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebSignatureHeader, _token)).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it("should throw when the provided Signed JSON Web Token has an unencoded Payload (token, options).", async () => {
    const cause = new InvalidJsonWebTokenError('Cannot use the JOSE Header Parameter "b64".');
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(deserialize(badPayloadTokenWithB64InProtectedHeader, { jsonWebKey })).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebSignatureHeader,
      badPayloadTokenWithB64InProtectedHeader,
      { jsonWebKey },
    );

    expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
  });

  it("should throw when the provided Signed JSON Web Token has an unencoded Payload (Claims, token).", async () => {
    const cause = new InvalidJsonWebTokenError('Cannot use the JOSE Header Parameter "b64".');
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(deserialize(CustomJsonWebTokenClaims, badPayloadTokenWithB64AndJwkInProtectedHeader)).rejects.toThrow(
      error,
    );

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebSignatureHeader,
      badPayloadTokenWithB64AndJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
  });

  it("should throw when the provided Signed JSON Web Token has an unencoded Payload (Header, token).", async () => {
    const cause = new InvalidJsonWebTokenError('Cannot use the JOSE Header Parameter "b64".');
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(
      deserialize(CustomJsonWebSignatureHeader, badPayloadTokenWithB64AndJwkInProtectedHeader),
    ).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebSignatureHeader,
      badPayloadTokenWithB64AndJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
  });

  it("should throw when the provided Signed JSON Web Token has an invalid Payload (token, options).", async () => {
    const cause = new InvalidJsonWebTokenClaimsError("The provided JSON Web Token Claims Parameters is invalid.");
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(deserialize(badPayloadToken, { jsonWebKey })).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(JsonWebSignatureHeader, badPayloadToken, {
      jsonWebKey,
    });

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebTokenClaims,
      JSON.stringify({ ...claims, iat: claims.iat!.toString() }),
    );
  });

  it("should throw when the provided Signed JSON Web Token has an invalid Payload (Claims, token).", async () => {
    const cause = new InvalidJsonWebTokenClaimsError("The provided JSON Web Token Claims Parameters is invalid.");
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(deserialize(CustomJsonWebTokenClaims, badPayloadTokenWithJwkInProtectedHeader)).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebSignatureHeader,
      badPayloadTokenWithJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebTokenClaims,
      JSON.stringify({ ...claims, iat: claims.iat!.toString() }),
    );
  });

  it("should throw when the provided Signed JSON Web Token has an invalid Payload (Header, token).", async () => {
    const cause = new InvalidJsonWebTokenClaimsError("The provided JSON Web Token Claims Parameters is invalid.");
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(deserialize(CustomJsonWebSignatureHeader, badPayloadTokenWithJwkInProtectedHeader)).rejects.toThrow(
      error,
    );

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebSignatureHeader,
      badPayloadTokenWithJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebTokenClaims,
      JSON.stringify({ ...claims, iat: claims.iat!.toString() }),
    );
  });

  it("should return the deserialized Signed JSON Web Token (token, options).", async () => {
    await expect(deserialize(token, { jsonWebKey })).resolves.toStrictEqual<SignedJsonWebToken>({
      claims: new JsonWebTokenClaims(claims),
      header: new JsonWebSignatureHeader(header),
    });

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(JsonWebSignatureHeader, token, { jsonWebKey });
    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, JSON.stringify(claims));
  });

  it("should return the deserialized Signed JSON Web Token (Claims, token).", async () => {
    await expect(
      deserialize(CustomJsonWebTokenClaims, tokenWithJwkInProtectedHeader),
    ).resolves.toStrictEqual<SignedJsonWebToken>({
      claims: new CustomJsonWebTokenClaims(claims),
      header: new JsonWebSignatureHeader(headerWithJwk),
    });

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebSignatureHeader,
      tokenWithJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebTokenClaims, JSON.stringify(claims));
  });

  it("should return the deserialized Signed JSON Web Token (Header, token).", async () => {
    await expect(
      deserialize(CustomJsonWebSignatureHeader, tokenWithJwkInProtectedHeader),
    ).resolves.toStrictEqual<SignedJsonWebToken>({
      claims: new JsonWebTokenClaims(claims),
      header: new CustomJsonWebSignatureHeader(headerWithJwk),
    });

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebSignatureHeader,
      tokenWithJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, JSON.stringify(claims));
  });
  // #endregion

  // #region Three Arguments
  it.each(invalidThreeArguments)(
    "should throw when the provided Constructor is invalid (Three Arguments).",
    async (arg) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(arg, expect.anything(), expect.anything())).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidTokensThreeArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Claims, token, options).",
    async (_token) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebTokenClaims, _token, { jsonWebKey })).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidTokensThreeArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Header, token, options).",
    async (_token) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebSignatureHeader, _token, { jsonWebKey })).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidTokensThreeArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Claims, Header, token).",
    async (_token) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebTokenClaims, CustomJsonWebSignatureHeader, _token)).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidConstructorsThreeArguments)(
    "should throw when the provided Constructor is invalid (Claims, token, options).",
    async (Constructor) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(Constructor, token, { jsonWebKey })).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidClaimsConstructorsThreeArguments)(
    "should throw when the provided JSON Web Token Claims Constructor is invalid (Claims, Header, token).",
    async (ClaimsConstructor) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(
        deserialize(ClaimsConstructor, CustomJsonWebSignatureHeader, tokenWithJwkInProtectedHeader),
      ).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidHeaderConstructorsThreeArguments)(
    "should throw when the provided JSON Web Signature Header Constructor is invalid (Claims, Header, token).",
    async (HeaderConstructor) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(
        deserialize(CustomJsonWebTokenClaims, HeaderConstructor, tokenWithJwkInProtectedHeader),
      ).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidOptionsThreeArguments)(
    "should throw when the provided Signed JSON Web Token Deserialize Options is invalid (Claims, token, options).",
    async (options) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebTokenClaims, token, options)).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidOptionsThreeArguments)(
    "should throw when the provided Signed JSON Web Token Deserialize Options is invalid (Header, token, options).",
    async (options) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebSignatureHeader, token, options)).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it("should throw when the provided Signed JSON Web Token has an unencoded Payload (Claims, token, options).", async () => {
    const cause = new InvalidJsonWebTokenError('Cannot use the JOSE Header Parameter "b64".');
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(
      deserialize(CustomJsonWebTokenClaims, badPayloadTokenWithB64InProtectedHeader, { jsonWebKey }),
    ).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebSignatureHeader,
      badPayloadTokenWithB64InProtectedHeader,
      { jsonWebKey },
    );

    expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
  });

  it("should throw when the provided Signed JSON Web Token has an unencoded Payload (Header, token, options).", async () => {
    const cause = new InvalidJsonWebTokenError('Cannot use the JOSE Header Parameter "b64".');
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(
      deserialize(CustomJsonWebSignatureHeader, badPayloadTokenWithB64InProtectedHeader, { jsonWebKey }),
    ).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebSignatureHeader,
      badPayloadTokenWithB64InProtectedHeader,
      { jsonWebKey },
    );

    expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
  });

  it("should throw when the provided Signed JSON Web Token has an unencoded Payload (Claims, Header, token).", async () => {
    const cause = new InvalidJsonWebTokenError('Cannot use the JOSE Header Parameter "b64".');
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(
      deserialize(
        CustomJsonWebTokenClaims,
        CustomJsonWebSignatureHeader,
        badPayloadTokenWithB64AndJwkInProtectedHeader,
      ),
    ).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebSignatureHeader,
      badPayloadTokenWithB64AndJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
  });

  it("should throw when the provided Signed JSON Web Token has an invalid Payload (Claims, token, options).", async () => {
    const cause = new InvalidJsonWebTokenClaimsError("The provided JSON Web Token Claims Parameters is invalid.");
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(deserialize(CustomJsonWebTokenClaims, badPayloadToken, { jsonWebKey })).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(JsonWebSignatureHeader, badPayloadToken, {
      jsonWebKey,
    });

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebTokenClaims,
      JSON.stringify({ ...claims, iat: claims.iat!.toString() }),
    );
  });

  it("should throw when the provided Signed JSON Web Token has an invalid Payload (Header, token, options).", async () => {
    const cause = new InvalidJsonWebTokenClaimsError("The provided JSON Web Token Claims Parameters is invalid.");
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(deserialize(CustomJsonWebSignatureHeader, badPayloadToken, { jsonWebKey })).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebSignatureHeader, badPayloadToken, {
      jsonWebKey,
    });

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebTokenClaims,
      JSON.stringify({ ...claims, iat: claims.iat!.toString() }),
    );
  });

  it("should throw when the provided Signed JSON Web Token has an invalid Payload (Claims, Header, token).", async () => {
    const cause = new InvalidJsonWebTokenClaimsError("The provided JSON Web Token Claims Parameters is invalid.");
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(
      deserialize(CustomJsonWebTokenClaims, CustomJsonWebSignatureHeader, badPayloadTokenWithJwkInProtectedHeader),
    ).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebSignatureHeader,
      badPayloadTokenWithJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebTokenClaims,
      JSON.stringify({ ...claims, iat: claims.iat!.toString() }),
    );
  });

  it("should return the deserialized Signed JSON Web Token (Claims, token, options).", async () => {
    await expect(
      deserialize(CustomJsonWebTokenClaims, token, { jsonWebKey }),
    ).resolves.toStrictEqual<SignedJsonWebToken>({
      claims: new CustomJsonWebTokenClaims(claims),
      header: new JsonWebSignatureHeader(header),
    });

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(JsonWebSignatureHeader, token, { jsonWebKey });
    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebTokenClaims, JSON.stringify(claims));
  });

  it("should return the deserialized Signed JSON Web Token (Header, token, options).", async () => {
    await expect(
      deserialize(CustomJsonWebSignatureHeader, token, { jsonWebKey }),
    ).resolves.toStrictEqual<SignedJsonWebToken>({
      claims: new JsonWebTokenClaims(claims),
      header: new CustomJsonWebSignatureHeader(header),
    });

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebSignatureHeader, token, {
      jsonWebKey,
    });

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, JSON.stringify(claims));
  });

  it("should return the deserialized Signed JSON Web Token (Claims, Header, token).", async () => {
    await expect(
      deserialize(CustomJsonWebTokenClaims, CustomJsonWebSignatureHeader, tokenWithJwkInProtectedHeader),
    ).resolves.toStrictEqual<SignedJsonWebToken>({
      claims: new CustomJsonWebTokenClaims(claims),
      header: new CustomJsonWebSignatureHeader(headerWithJwk),
    });

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebSignatureHeader,
      tokenWithJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebTokenClaims, JSON.stringify(claims));
  });
  // #endregion

  // #region Four Arguments
  it.each(invalidConstructorsFourArguments)(
    "should throw when the provided JSON Web Token Claims Constructor is invalid (Four Arguments).",
    async (ClaimsConstructor) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(ClaimsConstructor, CustomJsonWebSignatureHeader, token, { jsonWebKey })).rejects.toThrow(
        error,
      );

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidConstructorsFourArguments)(
    "should throw when the provided JSON Web Signature Header Constructor is invalid (Four Arguments).",
    async (HeaderConstructor) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebTokenClaims, HeaderConstructor, token, { jsonWebKey })).rejects.toThrow(
        error,
      );

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidTokensFourArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Four Arguments).",
    async (_token) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(
        deserialize(CustomJsonWebTokenClaims, CustomJsonWebSignatureHeader, _token, { jsonWebKey }),
      ).rejects.toThrow(error);

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidOptionsFourArguments)(
    "should throw when the provided Signed JSON Web Token Deserialize Options is invalid (Four Arguments).",
    async (options) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebTokenClaims, CustomJsonWebSignatureHeader, token, options)).rejects.toThrow(
        error,
      );

      expect(jwsCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it("should throw when the provided Signed JSON Web Token has an unencoded Payload (Four Arguments).", async () => {
    const cause = new InvalidJsonWebTokenError('Cannot use the JOSE Header Parameter "b64".');
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(
      deserialize(CustomJsonWebTokenClaims, CustomJsonWebSignatureHeader, badPayloadTokenWithB64InProtectedHeader, {
        jsonWebKey,
      }),
    ).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebSignatureHeader,
      badPayloadTokenWithB64InProtectedHeader,
      { jsonWebKey },
    );

    expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
  });

  it("should throw when the provided Signed JSON Web Token has an invalid Payload (Four Arguments).", async () => {
    const cause = new InvalidJsonWebTokenClaimsError("The provided JSON Web Token Claims Parameters is invalid.");
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(
      deserialize(CustomJsonWebTokenClaims, CustomJsonWebSignatureHeader, badPayloadToken, { jsonWebKey }),
    ).rejects.toThrow(error);

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebSignatureHeader, badPayloadToken, {
      jsonWebKey,
    });

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebTokenClaims,
      JSON.stringify({ ...claims, iat: claims.iat!.toString() }),
    );
  });

  it("should return the deserialized Signed JSON Web Token (Four Arguments).", async () => {
    await expect(
      deserialize(CustomJsonWebTokenClaims, CustomJsonWebSignatureHeader, token, { jsonWebKey }),
    ).resolves.toStrictEqual<SignedJsonWebToken>({
      claims: new CustomJsonWebTokenClaims(claims),
      header: new CustomJsonWebSignatureHeader(header),
    });

    expect(jwsCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebSignatureHeader, token, {
      jsonWebKey,
    });

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebTokenClaims, JSON.stringify(claims));
  });
  // #endregion
});
