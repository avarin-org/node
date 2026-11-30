import { Buffer } from "node:buffer";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";

import { InvalidJsonWebTokenError } from "../../../../errors/invalid-jsonwebtoken.error.ts";
import type { OctetSequenceJsonWebKeyParameters } from "../../../../jwa/jwk/oct/octet-sequence.jsonwebkey.parameters.ts";
import { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import type { JsonWebSignatureHeaderParameters } from "../../../../jws/header/jsonwebsignature.header.parameters.ts";
import { JsonWebSignatureHeader } from "../../../../jws/header/jsonwebsignature.header.ts";
import { jws } from "../../../../jws/index.ts";
import { claims as jwtClaims } from "../../../claims/index.ts";
import type { JsonWebTokenClaimsParameters } from "../../../claims/jsonwebtoken.claims.parameters.ts";
import { JsonWebTokenClaims } from "../../../claims/jsonwebtoken.claims.ts";
import { serialize } from "./serialize.ts";

class CustomJsonWebSignatureHeader extends JsonWebSignatureHeader {}
class CustomJsonWebTokenClaims extends JsonWebTokenClaims {}

const invalidClaimsConstructors: any[] = [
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
  JsonWebTokenClaims,
];

describe("serialize()", () => {
  let now!: number;
  let claims!: JsonWebTokenClaimsParameters;

  let jwtClaimsCreateSpy: Mock;
  let jwsCompactSerializeSpy: Mock;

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

    jwtClaimsCreateSpy = vi.spyOn(jwtClaims, "create");
    jwsCompactSerializeSpy = vi.spyOn(jws.compact, "serialize");
  });

  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it.each(invalidClaimsConstructors)(
    'should throw when the provided Signed JSON Web Token Deserialize Option "ClaimsConstructor" is invalid.',
    async (ClaimsConstructor) => {
      const cause = new TypeError(
        'The provided Signed JSON Web Token Serialize Option "ClaimsConstructor" is invalid.',
      );

      const error = new InvalidJsonWebTokenError("Failed to serialize the Signed JSON Web Token.", { cause });

      await expect(serialize(claims, header, { ClaimsConstructor })).rejects.toThrow(error);

      expect(jwtClaimsCreateSpy).not.toHaveBeenCalled();
      expect(jwsCompactSerializeSpy).not.toHaveBeenCalled();
    },
  );

  it("should throw when failing to serialize the Signed JSON Web Token.", async () => {
    const error = new InvalidJsonWebTokenError("Failed to serialize the Signed JSON Web Token.");

    // @ts-expect-error Detached
    await expect(serialize(claims, header, { detached: true })).rejects.toThrow(error);

    expect(jwtClaimsCreateSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, claims);

    expect(jwsCompactSerializeSpy).toHaveBeenCalledExactlyOnceWith(
      new JsonWebTokenClaims(claims).toBuffer(),
      header,
      {},
    );
  });

  it("should serialize a Signed JSON Web Token with the JSON Web Key in the Protected Header.", async () => {
    await expect(serialize(claims, headerWithJwk)).resolves.toBe(tokenWithJwkInProtectedHeader);

    expect(jwtClaimsCreateSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, claims);

    expect(jwsCompactSerializeSpy).toHaveBeenCalledExactlyOnceWith(
      new JsonWebTokenClaims(claims).toBuffer(),
      headerWithJwk,
      {},
    );
  });

  it("should serialize a Signed JSON Web Token.", async () => {
    await expect(serialize(claims, header, { jsonWebKey })).resolves.toBe(token);

    expect(jwtClaimsCreateSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, claims);

    expect(jwsCompactSerializeSpy).toHaveBeenCalledExactlyOnceWith(new JsonWebTokenClaims(claims).toBuffer(), header, {
      jsonWebKey,
    });
  });

  it("should serialize an Signed JSON Web Token with a custom JSON Web Token Claims Constructor.", async () => {
    await expect(serialize(claims, header, { ClaimsConstructor: CustomJsonWebTokenClaims, jsonWebKey })).resolves.toBe(
      token,
    );

    expect(jwtClaimsCreateSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebTokenClaims, claims);

    expect(jwsCompactSerializeSpy).toHaveBeenCalledExactlyOnceWith(
      new CustomJsonWebTokenClaims(claims).toBuffer(),
      header,
      { ClaimsConstructor: CustomJsonWebTokenClaims, jsonWebKey },
    );
  });

  it("should serialize an Signed JSON Web Token with a custom JSON Web Signature Header Constructor.", async () => {
    await expect(
      serialize(claims, header, { HeaderConstructor: CustomJsonWebSignatureHeader, jsonWebKey }),
    ).resolves.toBe(token);

    expect(jwtClaimsCreateSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, claims);

    expect(jwsCompactSerializeSpy).toHaveBeenCalledExactlyOnceWith(new JsonWebTokenClaims(claims).toBuffer(), header, {
      HeaderConstructor: CustomJsonWebSignatureHeader,
      jsonWebKey,
    });
  });

  it("should serialize an Signed JSON Web Token with a custom JSON Web Token Claims Constructor and a custom JSON Web Signature Header Constructor.", async () => {
    await expect(
      serialize(claims, header, {
        ClaimsConstructor: CustomJsonWebTokenClaims,
        HeaderConstructor: CustomJsonWebSignatureHeader,
        jsonWebKey,
      }),
    ).resolves.toBe(token);

    expect(jwtClaimsCreateSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebTokenClaims, claims);

    expect(jwsCompactSerializeSpy).toHaveBeenCalledExactlyOnceWith(
      new CustomJsonWebTokenClaims(claims).toBuffer(),
      header,
      { ClaimsConstructor: CustomJsonWebTokenClaims, HeaderConstructor: CustomJsonWebSignatureHeader, jsonWebKey },
    );
  });
});
