import { Buffer } from "node:buffer";

import { InvalidJsonWebTokenClaimsError } from "@avarin/jose/errors";
import { beforeEach, describe, expect, it } from "vitest";

import type { IdTokenClaimsParameters } from "./id-token.claims.parameters.ts";
import { IdTokenClaims } from "./id-token.claims.ts";

const invalidAuthTimes: any[] = [
  undefined,
  null,
  true,
  1.2,
  1n,
  "a",
  Symbol("a"),
  Buffer,
  Buffer.alloc(1),
  () => 1,
  {},
  [],
  -1,
];

const invalidNonces: any[] = [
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

const invalidAcrs: any[] = [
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

const invalidAmrs: any[] = [
  undefined,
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
  {},
  [],
  [undefined, null, true, 1, 1.2, 1n, Symbol("a"), Buffer, Buffer.alloc(1), () => 1, {}, [], ""],
];

const invalidAzps: any[] = [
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

const invalidAtHashes: any[] = [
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

const invalidCHashes: any[] = [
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

describe("ID Token Claims", () => {
  const now = Math.ceil(Date.now() / 1000);

  describe("constructor", () => {
    let claims: IdTokenClaimsParameters;

    beforeEach(() => {
      claims = {
        acr: "urn:guarani:acr:2fa",
        amr: ["pwd", "sms"],
        at_hash: "at_hash",
        aud: "client_id",
        auth_time: now,
        azp: "client_id",
        c_hash: "c_hash",
        exp: now + 3600,
        iat: now,
        iss: "https://provider.example.com",
        nonce: "nonce",
        sub: "user_id",
      };
    });

    it('should throw when not providing the ID Token Claim "iss".', () => {
      Reflect.deleteProperty(claims, "iss");
      const error = new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "iss".');
      expect(() => new IdTokenClaims(claims)).toThrow(error);
    });

    it('should throw when not providing the ID Token Claim "sub".', () => {
      Reflect.deleteProperty(claims, "sub");
      const error = new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "sub".');
      expect(() => new IdTokenClaims(claims)).toThrow(error);
    });

    it('should throw when not providing the ID Token Claim "aud".', () => {
      Reflect.deleteProperty(claims, "aud");
      const error = new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "aud".');
      expect(() => new IdTokenClaims(claims)).toThrow(error);
    });

    it('should throw when not providing the ID Token Claim "exp".', () => {
      Reflect.deleteProperty(claims, "exp");
      const error = new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "exp".');
      expect(() => new IdTokenClaims(claims)).toThrow(error);
    });

    it('should throw when not providing the ID Token Claim "iat".', () => {
      Reflect.deleteProperty(claims, "iat");
      const error = new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "iat".');
      expect(() => new IdTokenClaims(claims)).toThrow(error);
    });

    it.each(invalidAuthTimes)('should throw when the provided claim "auth_time" is invalid.', (authTime) => {
      Reflect.set(claims, "auth_time", authTime);
      const error = new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "auth_time".');
      expect(() => new IdTokenClaims(claims)).toThrow(error);
    });

    it.each(invalidNonces)('should throw when the provided claim "nonce" is invalid.', (nonce) => {
      Reflect.set(claims, "nonce", nonce);
      const error = new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "nonce".');
      expect(() => new IdTokenClaims(claims)).toThrow(error);
    });

    it.each(invalidAcrs)('should throw when the provided claim "acr" is invalid.', (acr) => {
      Reflect.set(claims, "acr", acr);
      const error = new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "acr".');
      expect(() => new IdTokenClaims(claims)).toThrow(error);
    });

    it.each(invalidAmrs)('should throw when the provided claim "amr" is invalid.', (amr) => {
      Reflect.set(claims, "amr", amr);
      const error = new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "amr".');
      expect(() => new IdTokenClaims(claims)).toThrow(error);
    });

    it.each(invalidAzps)('should throw when the provided claim "azp" is invalid.', (azp) => {
      Reflect.set(claims, "azp", azp);
      const error = new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "azp".');
      expect(() => new IdTokenClaims(claims)).toThrow(error);
    });

    it.each(invalidAtHashes)('should throw when the provided claim "at_hash" is invalid.', (atHash) => {
      Reflect.set(claims, "at_hash", atHash);
      const error = new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "at_hash".');
      expect(() => new IdTokenClaims(claims)).toThrow(error);
    });

    it.each(invalidCHashes)('should throw when the provided claim "c_hash" is invalid.', (cHash) => {
      Reflect.set(claims, "c_hash", cHash);
      const error = new InvalidJsonWebTokenClaimsError('Invalid ID Token Claim "c_hash".');
      expect(() => new IdTokenClaims(claims)).toThrow(error);
    });

    it("should create an instance of ID Token Claims.", () => {
      expect(new IdTokenClaims(claims).parameters).toStrictEqual(claims);
    });
  });
});
