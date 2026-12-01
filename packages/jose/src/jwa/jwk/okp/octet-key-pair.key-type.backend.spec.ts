import { Buffer } from "node:buffer";
import * as crypto from "node:crypto";
import { KeyObject } from "node:crypto";
import type { KeyObjectType } from "node:crypto";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";

import { InvalidJsonWebKeyError } from "../../../errors/invalid-jsonwebkey.error.ts";
import { JsonWebKey } from "../../../jwk/jsonwebkey.ts";
import { KeyTypeBackend } from "../key-type.backend.ts";
import type { OctetKeyPairJsonWebKeyParameters } from "./octet-key-pair.jsonwebkey.parameters.ts";
import { OctetKeyPairKeyTypeBackend } from "./octet-key-pair.key-type.backend.ts";

vi.mock(import("node:crypto"), async (importOriginal) => {
  const actual = await importOriginal();
  return { ...actual, createHash: vi.fn(actual.createHash) };
});

const invalidGenerateOptions: any[] = [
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
  [],
];

const invalidCrvs: any[] = [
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
  "a",
];

const invalidXs: any[] = [undefined, null, true, 1, 1.2, 1n, Symbol("a"), Buffer, Buffer.alloc(1), () => 1, {}, [], ""];
const invalidDs: any[] = [undefined, null, true, 1, 1.2, 1n, Symbol("a"), Buffer, Buffer.alloc(1), () => 1, {}, [], ""];

describe("Octet Key Pair Key Type Backend", () => {
  const backend = new OctetKeyPairKeyTypeBackend();

  let createHashSpy: Mock;

  const publicParameters: OctetKeyPairJsonWebKeyParameters = {
    crv: "Ed25519",
    kty: "OKP",
    x: "aNoALKSUE1UsotuZvHUj1HEGqhpzLtsSTLmkBITDMAk",
  };

  const privateParameters: OctetKeyPairJsonWebKeyParameters = {
    ...publicParameters,
    d: "tccuS3jrlRwPaNsn2YxpUuMCqvnlsIgy_T0S7qVmo-A",
  };

  beforeEach(() => {
    createHashSpy = vi.spyOn(crypto, "createHash");
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe("name", () => {
    it('should have "OKP" as its value.', () => {
      expect(backend.name).toBe<OctetKeyPairJsonWebKeyParameters["kty"]>("OKP");
    });
  });

  describe("generate()", () => {
    it.each(invalidGenerateOptions)(
      "should throw when the provided Octet Key Pair JSON Web Key Generation Options is invalid.",
      async (options) => {
        const error = new TypeError("The provided Octet Key Pair JSON Web Key Generation Options is invalid.");
        await expect(backend.generate(options)).rejects.toThrow(error);
      },
    );

    it.each(invalidCrvs)(
      'should throw when the provided Octet Key Pair JSON Web Key Generation Option "curve" is invalid.',
      async (curve) => {
        const error = new TypeError('The provided Octet Key Pair JSON Web Key Generation Option "curve" is invalid.');
        await expect(backend.generate({ curve })).rejects.toThrow(error);
      },
    );

    it("should return the generated Private Octet Key Pair JSON Web Key.", async () => {
      let jsonWebKey!: JsonWebKey<OctetKeyPairJsonWebKeyParameters>;

      await expect(
        (async () => {
          jsonWebKey = await backend.generate({ curve: "Ed25519" });
        })(),
      ).resolves.not.toThrow();

      expect(jsonWebKey).toBeInstanceOf(JsonWebKey);
      expect(jsonWebKey.toJSON(true)).toStrictEqual<OctetKeyPairJsonWebKeyParameters>({
        crv: "Ed25519",
        d: expect.any(String),
        kty: "OKP",
        x: expect.any(String),
      });
    });

    it("should return the generated Private Octet Key Pair JSON Web Key with the provided additional JSON Web Key Parameters.", async () => {
      let jsonWebKey!: JsonWebKey<OctetKeyPairJsonWebKeyParameters>;

      await expect(
        (async () => {
          jsonWebKey = await backend.generate(
            { curve: "Ed25519" },
            { alg: "EdDSA", kid: "dh5X2NogF5i4p9Zb", kty: "RSA" },
          );
        })(),
      ).resolves.not.toThrow();

      expect(jsonWebKey).toBeInstanceOf(JsonWebKey);
      expect(jsonWebKey.toJSON(true)).toStrictEqual<OctetKeyPairJsonWebKeyParameters>({
        alg: "EdDSA",
        crv: "Ed25519",
        d: expect.any(String),
        kid: "dh5X2NogF5i4p9Zb",
        kty: "OKP",
        x: expect.any(String),
      });
    });
  });

  describe("getCryptoKey()", () => {
    it("should return a Public Native Crypto Key.", () => {
      let cryptoKey!: KeyObject;

      expect(() => (cryptoKey = backend.getCryptoKey(publicParameters))).not.toThrow();

      expect(cryptoKey).toBeInstanceOf(KeyObject);
      expect(cryptoKey.type).toBe<KeyObjectType>("public");
      expect(cryptoKey.export({ format: "jwk" })).toStrictEqual(publicParameters);
    });

    it("should return a Private Native Crypto Key.", () => {
      let cryptoKey!: KeyObject;

      expect(() => (cryptoKey = backend.getCryptoKey(privateParameters))).not.toThrow();

      expect(cryptoKey).toBeInstanceOf(KeyObject);
      expect(cryptoKey.type).toBe<KeyObjectType>("private");
      expect(cryptoKey.export({ format: "jwk" })).toStrictEqual(privateParameters);
    });
  });

  describe("getPrivateParameters()", () => {
    it('should return ["d"].', () => {
      expect(backend.getPrivateParameters()).toStrictEqual(["d"]);
    });
  });

  describe("getThumbprint()", () => {
    it("should return the Thumbprint of the Public Octet Key Pair JSON Web Key.", () => {
      expect(backend.getThumbprint(publicParameters).toString("base64url")).toBe(
        "FMCIgXO9kw0AgfBekvZMOJNulldoS-m3iRokV_t4r8g",
      );

      expect(createHashSpy).toHaveBeenCalledOnce();
    });

    it("should return the Thumbprint of the Private Octet Key Pair JSON Web Key.", () => {
      expect(backend.getThumbprint(privateParameters).toString("base64url")).toBe(
        "FMCIgXO9kw0AgfBekvZMOJNulldoS-m3iRokV_t4r8g",
      );

      expect(createHashSpy).toHaveBeenCalledOnce();
    });
  });

  describe("getThumbprintParameters()", () => {
    it("should return the JSON Web Key Thumbprint Parameters of the provided Public Octet Key Pair JSON Web Key.", async () => {
      expect(backend["getThumbprintParameters"](publicParameters)).toStrictEqual(publicParameters);
    });

    it("should return the JSON Web Key Thumbprint Parameters of the provided Private Octet Key Pair JSON Web Key.", async () => {
      expect(backend["getThumbprintParameters"](privateParameters)).toStrictEqual(publicParameters);
    });
  });

  describe("validate()", () => {
    let superValidateSpy: Mock<(parameters: any) => void>;

    beforeEach(() => {
      superValidateSpy = vi.spyOn(KeyTypeBackend.prototype, "validate");
    });

    it.each(invalidCrvs)('should throw when the provided JSON Web Key Parameter "crv" is invalid.', (crv) => {
      const error = new InvalidJsonWebKeyError('Invalid JSON Web Key Parameter "crv".');

      expect(() => backend.validate({ ...publicParameters, crv })).toThrow(error);
      expect(superValidateSpy).not.toHaveBeenCalled();
    });

    it.each(invalidXs)('should throw when the provided JSON Web Key Parameter "x" is invalid.', (x) => {
      const error = new InvalidJsonWebKeyError('Invalid JSON Web Key Parameter "x".');

      expect(() => backend.validate({ ...publicParameters, x })).toThrow(error);
      expect(superValidateSpy).not.toHaveBeenCalled();
    });

    it.each(invalidDs)('should throw when the provided JSON Web Key Parameter "d" is invalid.', (d) => {
      const error = new InvalidJsonWebKeyError('Invalid JSON Web Key Parameter "d".');

      expect(() => backend.validate({ ...publicParameters, d })).toThrow(error);
      expect(superValidateSpy).not.toHaveBeenCalled();
    });

    it.each([publicParameters, privateParameters])(
      "should not throw when the provided JSON Web Key Parameters is valid.",
      (parameters) => {
        expect(() => backend.validate(parameters)).not.toThrow();
        expect(superValidateSpy).toHaveBeenCalledExactlyOnceWith(parameters);
      },
    );
  });
});
