import { Buffer } from "node:buffer";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";

import { InvalidJsonWebTokenClaimsError } from "../../../../errors/invalid-jsonwebtoken-claims.error.ts";
import { InvalidJsonWebTokenError } from "../../../../errors/invalid-jsonwebtoken.error.ts";
import type { OctetSequenceJsonWebKeyParameters } from "../../../../jwa/jwk/oct/octet-sequence.jsonwebkey.parameters.ts";
import type { JsonWebEncryptionHeaderParameters } from "../../../../jwe/header/jsonwebencryption.header.parameters.ts";
import { JsonWebEncryptionHeader } from "../../../../jwe/header/jsonwebencryption.header.ts";
import { jwe } from "../../../../jwe/index.ts";
import { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import { claims as jwtClaims } from "../../../claims/index.ts";
import type { JsonWebTokenClaimsParameters } from "../../../claims/jsonwebtoken.claims.parameters.ts";
import { JsonWebTokenClaims } from "../../../claims/jsonwebtoken.claims.ts";
import type { EncryptedJsonWebToken } from "../encrypted.jsonwebtoken.ts";
import { deserialize } from "./deserialize.ts";

class CustomJsonWebEncryptionHeader extends JsonWebEncryptionHeader {}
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

  let jweCompactDeserializeSpy: Mock;
  let jwtClaimsParseSpy: Mock;

  const badPayloadToken =
    "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2In0." +
    "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ." +
    "AxY8DCtDaGlsbGljb3RoZQ." +
    "PILdp08fMzHVXOwvLewymK1pKxWHPqFBABvtDKt9mitJoQo8MF3psrU0cbTlB7Zf" +
    "9o2gSyAHjpoNzaOcNSEF2bYCb5lUsxFRrXgyYXotQMaR-DptoayZc8-ojTibsUnJ" +
    "gLCuvhRa8xUFgcJVgIAxpidFhpyfLhvryXX8NN3NPx2P5SMkMB1omVjXhZeDJaTE" +
    "SkZfD7sF5HxAfCsx0zR1EuLYLGTyZeRVNRFk-97z7PQbusGO26xZYgOW4eONB7mq" +
    "08Nyax0Jz3GjseIxaNt21g." +
    "qDj9kT4iaycEX1YLeX1uKg";

  const badPayloadTokenWithJwkInProtectedHeader =
    "eyJhbGciOiJBMTI4S1ciLCJlbmMiOiJBMTI4Q0JDLUhTMjU2IiwiandrIjp7Imsi" +
    "OiJHYXdnZ3VGeUdyV0thdjdBWDRWS1VnIiwia3R5Ijoib2N0In19." +
    "6KB707dM9YTIgHtLvtgWQ8mKwboJW3of9locizkDTHzBC2IlrT1oOQ." +
    "AxY8DCtDaGlsbGljb3RoZQ." +
    "PILdp08fMzHVXOwvLewymK1pKxWHPqFBABvtDKt9mitJoQo8MF3psrU0cbTlB7Zf" +
    "9o2gSyAHjpoNzaOcNSEF2bYCb5lUsxFRrXgyYXotQMaR-DptoayZc8-ojTibsUnJ" +
    "gLCuvhRa8xUFgcJVgIAxpidFhpyfLhvryXX8NN3NPx2P5SMkMB1omVjXhZeDJaTE" +
    "SkZfD7sF5HxAfCsx0zR1EuLYLGTyZeRVNRFk-97z7PQbusGO26xZYgOW4eONB7mq" +
    "08Nyax0Jz3GjseIxaNt21g." +
    "w4XYMSQ4XQOHgXzWbJA-2g";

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

    jweCompactDeserializeSpy = vi.spyOn(jwe.compact, "deserialize");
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
      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
    },
  );

  it("should throw when the provided Signed JSON Web Token has an invalid Payload (token).", async () => {
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.");

    await expect(deserialize(badPayloadTokenWithJwkInProtectedHeader)).rejects.toThrow(error);

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebEncryptionHeader,
      badPayloadTokenWithJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebTokenClaims,
      JSON.stringify({ ...claims, iat: claims.iat!.toString() }),
    );
  });

  it("should return the deserialized Signed JSON Web Token (token).", async () => {
    await expect(deserialize(tokenWithJwkInProtectedHeader)).resolves.toStrictEqual<EncryptedJsonWebToken>({
      claims: new JsonWebTokenClaims(claims),
      header: new JsonWebEncryptionHeader(headerWithJwk),
    });

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebEncryptionHeader,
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

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidOptionsTwoArguments)(
    "should throw when the provided Signed JSON Web Token Deserialize Options is invalid (token, options).",
    async (options) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(token, options)).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidTokensTwoArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Claims, token).",
    async (_token) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebTokenClaims, _token)).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidTokensTwoArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Header, token).",
    async (_token) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebEncryptionHeader, _token)).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it("should throw when the provided Signed JSON Web Token has an invalid Payload (token, options).", async () => {
    const cause = new InvalidJsonWebTokenClaimsError("The provided JSON Web Token Claims Parameters is invalid.");
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(deserialize(badPayloadToken, { jsonWebKey })).rejects.toThrow(error);

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(JsonWebEncryptionHeader, badPayloadToken, {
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

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebEncryptionHeader,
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

    await expect(deserialize(CustomJsonWebEncryptionHeader, badPayloadTokenWithJwkInProtectedHeader)).rejects.toThrow(
      error,
    );

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebEncryptionHeader,
      badPayloadTokenWithJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebTokenClaims,
      JSON.stringify({ ...claims, iat: claims.iat!.toString() }),
    );
  });

  it("should return the deserialized Signed JSON Web Token (token, options).", async () => {
    await expect(deserialize(token, { jsonWebKey })).resolves.toStrictEqual<EncryptedJsonWebToken>({
      claims: new JsonWebTokenClaims(claims),
      header: new JsonWebEncryptionHeader(header),
    });

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(JsonWebEncryptionHeader, token, { jsonWebKey });
    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, JSON.stringify(claims));
  });

  it("should return the deserialized Signed JSON Web Token (Claims, token).", async () => {
    await expect(
      deserialize(CustomJsonWebTokenClaims, tokenWithJwkInProtectedHeader),
    ).resolves.toStrictEqual<EncryptedJsonWebToken>({
      claims: new CustomJsonWebTokenClaims(claims),
      header: new JsonWebEncryptionHeader(headerWithJwk),
    });

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      JsonWebEncryptionHeader,
      tokenWithJwkInProtectedHeader,
      undefined!,
    );

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebTokenClaims, JSON.stringify(claims));
  });

  it("should return the deserialized Signed JSON Web Token (Header, token).", async () => {
    await expect(
      deserialize(CustomJsonWebEncryptionHeader, tokenWithJwkInProtectedHeader),
    ).resolves.toStrictEqual<EncryptedJsonWebToken>({
      claims: new JsonWebTokenClaims(claims),
      header: new CustomJsonWebEncryptionHeader(headerWithJwk),
    });

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebEncryptionHeader,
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

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidTokensThreeArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Claims, token, options).",
    async (_token) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebTokenClaims, _token, { jsonWebKey })).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidTokensThreeArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Header, token, options).",
    async (_token) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebEncryptionHeader, _token, { jsonWebKey })).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidTokensThreeArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Claims, Header, token).",
    async (_token) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebTokenClaims, CustomJsonWebEncryptionHeader, _token)).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidConstructorsThreeArguments)(
    "should throw when the provided Constructor is invalid (Claims, token, options).",
    async (Constructor) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(Constructor, token, { jsonWebKey })).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidClaimsConstructorsThreeArguments)(
    "should throw when the provided JSON Web Token Claims Constructor is invalid (Claims, Header, token).",
    async (ClaimsConstructor) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(
        deserialize(ClaimsConstructor, CustomJsonWebEncryptionHeader, tokenWithJwkInProtectedHeader),
      ).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidHeaderConstructorsThreeArguments)(
    "should throw when the provided JSON Web Encryption Header Constructor is invalid (Claims, Header, token).",
    async (HeaderConstructor) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(
        deserialize(CustomJsonWebTokenClaims, HeaderConstructor, tokenWithJwkInProtectedHeader),
      ).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidOptionsThreeArguments)(
    "should throw when the provided Signed JSON Web Token Deserialize Options is invalid (Claims, token, options).",
    async (options) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebTokenClaims, token, options)).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidOptionsThreeArguments)(
    "should throw when the provided Signed JSON Web Token Deserialize Options is invalid (Header, token, options).",
    async (options) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebEncryptionHeader, token, options)).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it("should throw when the provided Signed JSON Web Token has an invalid Payload (Claims, token, options).", async () => {
    const cause = new InvalidJsonWebTokenClaimsError("The provided JSON Web Token Claims Parameters is invalid.");
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(deserialize(CustomJsonWebTokenClaims, badPayloadToken, { jsonWebKey })).rejects.toThrow(error);

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(JsonWebEncryptionHeader, badPayloadToken, {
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

    await expect(deserialize(CustomJsonWebEncryptionHeader, badPayloadToken, { jsonWebKey })).rejects.toThrow(error);

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebEncryptionHeader, badPayloadToken, {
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
      deserialize(CustomJsonWebTokenClaims, CustomJsonWebEncryptionHeader, badPayloadTokenWithJwkInProtectedHeader),
    ).rejects.toThrow(error);

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebEncryptionHeader,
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
    ).resolves.toStrictEqual<EncryptedJsonWebToken>({
      claims: new CustomJsonWebTokenClaims(claims),
      header: new JsonWebEncryptionHeader(header),
    });

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(JsonWebEncryptionHeader, token, { jsonWebKey });
    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebTokenClaims, JSON.stringify(claims));
  });

  it("should return the deserialized Signed JSON Web Token (Header, token, options).", async () => {
    await expect(
      deserialize(CustomJsonWebEncryptionHeader, token, { jsonWebKey }),
    ).resolves.toStrictEqual<EncryptedJsonWebToken>({
      claims: new JsonWebTokenClaims(claims),
      header: new CustomJsonWebEncryptionHeader(header),
    });

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebEncryptionHeader, token, {
      jsonWebKey,
    });

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(JsonWebTokenClaims, JSON.stringify(claims));
  });

  it("should return the deserialized Signed JSON Web Token (Claims, Header, token).", async () => {
    await expect(
      deserialize(CustomJsonWebTokenClaims, CustomJsonWebEncryptionHeader, tokenWithJwkInProtectedHeader),
    ).resolves.toStrictEqual<EncryptedJsonWebToken>({
      claims: new CustomJsonWebTokenClaims(claims),
      header: new CustomJsonWebEncryptionHeader(headerWithJwk),
    });

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebEncryptionHeader,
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

      await expect(
        deserialize(ClaimsConstructor, CustomJsonWebEncryptionHeader, token, { jsonWebKey }),
      ).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidConstructorsFourArguments)(
    "should throw when the provided JSON Web Encryption Header Constructor is invalid (Four Arguments).",
    async (HeaderConstructor) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(deserialize(CustomJsonWebTokenClaims, HeaderConstructor, token, { jsonWebKey })).rejects.toThrow(
        error,
      );

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidTokensFourArguments)(
    "should throw when the provided Signed JSON Web Token is invalid (Four Arguments).",
    async (_token) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(
        deserialize(CustomJsonWebTokenClaims, CustomJsonWebEncryptionHeader, _token, { jsonWebKey }),
      ).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it.each(invalidOptionsFourArguments)(
    "should throw when the provided Signed JSON Web Token Deserialize Options is invalid (Four Arguments).",
    async (options) => {
      const error = new TypeError("One of the provided arguments is invalid.");

      await expect(
        deserialize(CustomJsonWebTokenClaims, CustomJsonWebEncryptionHeader, token, options),
      ).rejects.toThrow(error);

      expect(jweCompactDeserializeSpy).not.toHaveBeenCalled();
      expect(jwtClaimsParseSpy).not.toHaveBeenCalled();
    },
  );

  it("should throw when the provided Signed JSON Web Token has an invalid Payload (Four Arguments).", async () => {
    const cause = new InvalidJsonWebTokenClaimsError("The provided JSON Web Token Claims Parameters is invalid.");
    const error = new InvalidJsonWebTokenError("The provided JSON Web Token is invalid.", { cause });

    await expect(
      deserialize(CustomJsonWebTokenClaims, CustomJsonWebEncryptionHeader, badPayloadToken, { jsonWebKey }),
    ).rejects.toThrow(error);

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebEncryptionHeader, badPayloadToken, {
      jsonWebKey,
    });

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(
      CustomJsonWebTokenClaims,
      JSON.stringify({ ...claims, iat: claims.iat!.toString() }),
    );
  });

  it("should return the deserialized Signed JSON Web Token (Four Arguments).", async () => {
    await expect(
      deserialize(CustomJsonWebTokenClaims, CustomJsonWebEncryptionHeader, token, { jsonWebKey }),
    ).resolves.toStrictEqual<EncryptedJsonWebToken>({
      claims: new CustomJsonWebTokenClaims(claims),
      header: new CustomJsonWebEncryptionHeader(header),
    });

    expect(jweCompactDeserializeSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebEncryptionHeader, token, {
      jsonWebKey,
    });

    expect(jwtClaimsParseSpy).toHaveBeenCalledExactlyOnceWith(CustomJsonWebTokenClaims, JSON.stringify(claims));
  });
  // #endregion
});
