import { Buffer } from "node:buffer";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";

import { InvalidJsonWebTokenError } from "../../../../errors/invalid-jsonwebtoken.error.ts";
import { AESKWKeyManagementBackend } from "../../../../jwa/jwe/alg/aeskw/aeskw.key-management.backend.ts";
import { AESCBCContentEncryptionBackend } from "../../../../jwa/jwe/enc/aescbc/aescbc.content-encryption.backend.ts";
import type { OctetSequenceJsonWebKeyParameters } from "../../../../jwa/jwk/oct/octet-sequence.jsonwebkey.parameters.ts";
import type { JsonWebEncryptionHeaderParameters } from "../../../../jwe/header/jsonwebencryption.header.parameters.ts";
import { JsonWebEncryptionHeader } from "../../../../jwe/header/jsonwebencryption.header.ts";
import { jwe } from "../../../../jwe/index.ts";
import { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import { claims as jwtClaims } from "../../../claims/index.ts";
import type { JsonWebTokenClaimsParameters } from "../../../claims/jsonwebtoken.claims.parameters.ts";
import { JsonWebTokenClaims } from "../../../claims/jsonwebtoken.claims.ts";
import { serialize } from "./serialize.ts";

class CustomJsonWebEncryptionHeader extends JsonWebEncryptionHeader {}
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
  let jweCompactSerializeSpy: Mock;

  const tokenWithJwkInProtectedHeader =
    "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiandrIjp7Imsi" +
    "OiJHYXdnZ3VGeUdyV0thdjdBWDRWS1VnIiwia3R5Ijoib2N0In19." +
    "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ." +
    "AxY8DCtDaGlsbGljb3RoZQ." +
    "PILdp08fMzHVXOwvLewymK1pKxWHPqFBABvtDKt9mitJoQo8MF3psrU0cbTlB7Zf" +
    "7L65jyZ0dnovLDunUvU2Pjp6o8FDo4b36ud52tOGBji6Q6GMdin59cKc6P3cR74j" +
    "eZAcJvp-INXHDgde2KYthMp5JqRHxX_tfh1wmUXYDoMUhYWjSZRIanKb3YD2pSM3" +
    "CcPOZmxHq95e-flDYHdpwS32v6opRhDO716WuVv9jOmnfJeoyfPC5WRWmJAB8UQB" +
    "cgN2QZC6kElBBJR3BX03BQ." +
    "YwfpXTK_0BWgqWQCpRAcsg";

  const token =
    "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0." +
    "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ." +
    "AxY8DCtDaGlsbGljb3RoZQ." +
    "PILdp08fMzHVXOwvLewymK1pKxWHPqFBABvtDKt9mitJoQo8MF3psrU0cbTlB7Zf" +
    "7L65jyZ0dnovLDunUvU2Pjp6o8FDo4b36ud52tOGBji6Q6GMdin59cKc6P3cR74j" +
    "eZAcJvp-INXHDgde2KYthMp5JqRHxX_tfh1wmUXYDoMUhYWjSZRIanKb3YD2pSM3" +
    "CcPOZmxHq95e-flDYHdpwS32v6opRhDO716WuVv9jOmnfJeoyfPC5WRWmJAB8UQB" +
    "cgN2QZC6kElBBJR3BX03BQ." +
    "QUEdwSQHNnHdx5iOT6crEA";

  const contentEncryptionKey = Buffer.from("BNMfxVSd_P4LZJ36P6pqzmt81C1vawnbyLEA8I-cLM8", "base64url");
  const initializationVector = Buffer.from("AxY8DCtDaGlsbGljb3RoZQ", "base64url");

  const jsonWebKey = new JsonWebKey<OctetSequenceJsonWebKeyParameters>({ k: "GawgguFyGrWKav7AX4VKUg", kty: "oct" });

  const header: JsonWebEncryptionHeaderParameters = { alg: "A128KW", enc: "A128CBC-HS256" };
  const headerWithJwk: JsonWebEncryptionHeaderParameters = {
    alg: "A128KW",
    enc: "A128CBC-HS256",
    jwk: jsonWebKey.parameters,
  };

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

    vi.spyOn(AESKWKeyManagementBackend.prototype, "generateContentEncryptionKey").mockResolvedValueOnce(
      contentEncryptionKey,
    );

    vi.spyOn(AESCBCContentEncryptionBackend.prototype, "generateInitializationVector").mockResolvedValueOnce(
      initializationVector,
    );

    jwtClaimsCreateSpy = vi.spyOn(jwtClaims, "create");
    jweCompactSerializeSpy = vi.spyOn(jwe.compact, "serialize");
  });

  afterEach(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it.each(invalidClaimsConstructors)(
    'should throw when the provided Encrypted JSON Web Token Deserialize Option "ClaimsConstructor" is invalid.',
    async (ClaimsConstructor) => {
      const cause = new TypeError(
        'The provided Encrypted JSON Web Token Serialize Option "ClaimsConstructor" is invalid.',
      );

      const error = new InvalidJsonWebTokenError("Failed to serialize the Encrypted JSON Web Token.", { cause });

      await expect(serialize(claims, header, { ClaimsConstructor })).rejects.toThrow(error);

      expect(jwtClaimsCreateSpy).not.toHaveBeenCalled();
      expect(jweCompactSerializeSpy).not.toHaveBeenCalled();
    },
  );

  it("should throw when failing to serialize the Encrypted JSON Web Token.", async () => {
    const error = new InvalidJsonWebTokenError("Failed to serialize the Encrypted JSON Web Token.");

    // @ts-expect-error Detached
    await expect(serialize(claims, header, { detached: true })).rejects.toThrow(error);

    expect(jwtClaimsCreateSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, claims);

    expect(jweCompactSerializeSpy).toHaveBeenCalledExactlyOnceWith(
      new JsonWebTokenClaims(claims).toBuffer(),
      header,
      {},
    );
  });

  it("should serialize an Encrypted JSON Web Token with the JSON Web Key in the Protected Header.", async () => {
    await expect(serialize(claims, headerWithJwk)).resolves.toBe(tokenWithJwkInProtectedHeader);

    expect(jwtClaimsCreateSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, claims);

    expect(jweCompactSerializeSpy).toHaveBeenCalledExactlyOnceWith(
      new JsonWebTokenClaims(claims).toBuffer(),
      headerWithJwk,
      {},
    );
  });

  it("should serialize an Encrypted JSON Web Token.", async () => {
    await expect(serialize(claims, header, { jsonWebKey })).resolves.toBe(token);

    expect(jwtClaimsCreateSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, claims);

    expect(jweCompactSerializeSpy).toHaveBeenCalledExactlyOnceWith(new JsonWebTokenClaims(claims).toBuffer(), header, {
      jsonWebKey,
    });
  });

  it("should serialize an Encrypted JSON Web Token with a custom JSON Web Token Claims Constructor.", async () => {
    await expect(serialize(claims, header, { ClaimsConstructor: CustomJsonWebTokenClaims, jsonWebKey })).resolves.toBe(
      token,
    );

    expect(jwtClaimsCreateSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebTokenClaims, claims);

    expect(jweCompactSerializeSpy).toHaveBeenCalledExactlyOnceWith(
      new CustomJsonWebTokenClaims(claims).toBuffer(),
      header,
      { ClaimsConstructor: CustomJsonWebTokenClaims, jsonWebKey },
    );
  });

  it("should serialize an Encrypted JSON Web Token with a custom JSON Web Encryption Header Constructor.", async () => {
    await expect(
      serialize(claims, header, { HeaderConstructor: CustomJsonWebEncryptionHeader, jsonWebKey }),
    ).resolves.toBe(token);

    expect(jwtClaimsCreateSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, claims);

    expect(jweCompactSerializeSpy).toHaveBeenCalledExactlyOnceWith(new JsonWebTokenClaims(claims).toBuffer(), header, {
      HeaderConstructor: CustomJsonWebEncryptionHeader,
      jsonWebKey,
    });
  });

  it("should serialize an Encrypted JSON Web Token with a custom JSON Web Token Claims Constructor and a custom JSON Web Encryption Header Constructor.", async () => {
    await expect(
      serialize(claims, header, {
        ClaimsConstructor: CustomJsonWebTokenClaims,
        HeaderConstructor: CustomJsonWebEncryptionHeader,
        jsonWebKey,
      }),
    ).resolves.toBe(token);

    expect(jwtClaimsCreateSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebTokenClaims, claims);

    expect(jweCompactSerializeSpy).toHaveBeenCalledExactlyOnceWith(
      new CustomJsonWebTokenClaims(claims).toBuffer(),
      header,
      { ClaimsConstructor: CustomJsonWebTokenClaims, HeaderConstructor: CustomJsonWebEncryptionHeader, jsonWebKey },
    );
  });
});
