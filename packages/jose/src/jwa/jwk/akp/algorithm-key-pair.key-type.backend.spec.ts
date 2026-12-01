import { Buffer } from "node:buffer";
import * as crypto from "node:crypto";
import { KeyObject } from "node:crypto";
import type { KeyObjectType } from "node:crypto";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Mock } from "vitest";

import { InvalidJsonWebKeyError } from "../../../errors/invalid-jsonwebkey.error.ts";
import { JsonWebKey } from "../../../jwk/jsonwebkey.ts";
import { KeyTypeBackend } from "../key-type.backend.ts";
import type { AlgorithmKeyPairJsonWebKeyParameters } from "./algorithm-key-pair.jsonwebkey.parameters.ts";
import { AlgorithmKeyPairKeyTypeBackend } from "./algorithm-key-pair.key-type.backend.ts";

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

const invalidAlgs: any[] = [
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

const invalidPubs: any[] = [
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

const invalidPrivs: any[] = [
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

describe("Algorithm Key Pair Key Type Backend", () => {
  const backend = new AlgorithmKeyPairKeyTypeBackend();

  let createHashSpy: Mock;

  const publicParameters: AlgorithmKeyPairJsonWebKeyParameters = {
    alg: "ML-DSA-44",
    kty: "AKP",
    pub:
      "SHqtrwlCJ1gF7JT3jW7oAveIwjj0XY6wRNOXtJWRQd4ZaOh2VXQV5__KV1dKXYMi" +
      "ohkt8TpOUcQZgliyZUIDJc-Y2hBnuyYuZA3DgJFAbHtS6xr_ATz38zu3RIQW8X3i" +
      "0Y-nXTQ0WQESf6KnoO18iqFzddfOE0yzDi_jlXOvyVYfSm5PMfV5O3VZsZouVwez" +
      "q-mbN6Z8Ex49_IwlwaovEFLqa8ZAX27B007mEF7x4-wiZWFODRQsZKXGCQ2qMUVC" +
      "uHaLc7wTuqbByGYMMh6fSe8v5LibZOKPsa50I1NmzJ-ANI1Mlww7dkaeKxlOg60Y" +
      "z71GQPh4sN6duJoYdSKneo1aBFPWPAdXeyYaFAWtRt4DWBTKIRr02ZM7Bt0mhkfC" +
      "CYKHUrRNO6ZbyjHn2ewrgDqAk9-NzCYI3RIdXck4fjendv6tat-35RCNyk_Lp9zj" +
      "-VvV6EwFCdVGkezbQT1EOuV7KUXOFUE4ETU1nlaA1oM7lNOKK7V3lFBxG_P3HsNN" +
      "gxE16tiWweFB_ygD_pAiYK9wOLZ9A8F-60hnncpb_Oitqp8_KDV5pZlBLoZox1fB" +
      "02ZCccjU_q76VRNf-N4-VOJazz692IglCy52NNQkPdXP7p-7nYT9ED_rs6PnjM32" +
      "iZiQBRK_ccjPEVFOONyBIlQxN2tWy1cLiDgfWPnxalUJ2QL_uwbQ1RLEAM6qXk4S" +
      "VDv6hHKdCM8C2HJG0wlIHsggHUt1rqlUGOYK6Ca_uKc1zFJNEehGiQGVjmn3RZV5" +
      "Iykiu8ddBiedtxy2Wn0hp2whAEcbBtCu1J4VEuhCmx3C8YGKCh_nSiIa4NbufIJy" +
      "aAxEQYhdHkWhIjWz_ck3pxR9EVtMT2R_CLKS4vS4XgQiBzkKEVJSFuU25HCcKROC" +
      "hXu5N8z8YlrUeHI0C-qpDq1uiDpgOTdLWk-AiF6hdGXx8b02akIohVd_qHKWNeVC" +
      "L3mkfbyIkKtTgMZPoJvL5N1LbHjaS2dn_bq0i4vRaMrwLOIfStdBrcV9oJVenQgZ" +
      "2TEWa8FL-rjw3gi1yUFp0je1SSq8yizkvR2MmTzvLldE01ks39pGsfvFAXN8tSA6" +
      "fROQAeVxiH7TSpLVdwr6gXa93s-VCL3lOoqfpAlFkjafad4_JQjhsHKLOmhuwRkK" +
      "VQiWS-f-EKY1d_VeEvjd74VBJ0XbggRVI0FHkoeVgs2GZMP6w7QYjqV3VCq_togT" +
      "QILCocCu_7XQQd0k6d2YCNJFhI1pgI7QQB-CQxkMK6Tq3hHuxJLEN1g5ICXqE6Lc" +
      "Uec-ztN605mOq_LxIJ5NEvP2VloRyzoPPBu274HqlGA-MfJ5hX58jvSajmQDspo_" +
      "NQ9i_cjXCjhhDvSgrAgotGBdoz_0TNMRI7QV3OvsTXjsFZ0_HxS6LMe1tRAg3FVc" +
      "rwgrfBAwBc3Mx8-C5GK6IF65_HuBudV8LRkhNjAGfoHpgJECy3EGBAvp_0sDLkAV" +
      "OGmoP9QOLszy0EKXZw1SxrxiagaJDVYigIIH_3TscemWib1zeqKb5_OQGRS3jV_A" +
      "7weI8u1lJPiuZUar8j1_vqWbJBe_-YJ8Drmd-tg1vMEUO6TuujklLUtOPb3nNSPN" +
      "2MITBeb7oE4XfF_HeNcsMc5LcFiA3sgTM7eUknQFcrGNtojYA9VAFsF4oI_k3ryC" +
      "j1jqZSyl3pzlhhICd4I-outapdweotASYmtMoVzaF11I6JCBtLkv-3FERgYB1pba" +
      "mecuNVwnZLlnCTEeTSFZ4w",
  };

  const privateParameters: AlgorithmKeyPairJsonWebKeyParameters = {
    ...publicParameters,
    priv: "ZTkT43SDkqU6sIJJCmSJKLekr6ZauI-2IENBguh-WZY",
  };

  beforeEach(() => {
    createHashSpy = vi.spyOn(crypto, "createHash");
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe("name", () => {
    it('should have "AKP" as its value.', () => {
      expect(backend.name).toBe<AlgorithmKeyPairJsonWebKeyParameters["kty"]>("AKP");
    });
  });

  describe("generate()", () => {
    it.each(invalidGenerateOptions)(
      "should throw when the provided Algorithm Key Pair JSON Web Key Generation Options is invalid.",
      async (options) => {
        const error = new TypeError("The provided Algorithm Key Pair JSON Web Key Generation Options is invalid.");
        await expect(backend.generate(options)).rejects.toThrow(error);
      },
    );

    it.each(invalidAlgs)(
      'should throw when the provided Algorithm Key Pair JSON Web Key Generation Option "algorithm" is invalid.',
      async (algorithm) => {
        const error = new TypeError(
          'The provided Algorithm Key Pair JSON Web Key Generation Option "algorithm" is invalid.',
        );

        await expect(backend.generate({ algorithm })).rejects.toThrow(error);
      },
    );

    it("should return the generated Private Algorithm Key Pair JSON Web Key.", async () => {
      let jsonWebKey!: JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>;

      await expect(
        (async () => {
          jsonWebKey = await backend.generate({ algorithm: "ML-DSA-44" });
        })(),
      ).resolves.not.toThrow();

      expect(jsonWebKey).toBeInstanceOf(JsonWebKey);
      expect(jsonWebKey.toJSON(true)).toStrictEqual<AlgorithmKeyPairJsonWebKeyParameters>({
        alg: "ML-DSA-44",
        kty: "AKP",
        priv: expect.any(String),
        pub: expect.any(String),
      });
    });

    it("should return the generated Private Algorithm Key Pair JSON Web Key with the provided additional JSON Web Key Parameters.", async () => {
      let jsonWebKey!: JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>;

      await expect(
        (async () => {
          jsonWebKey = await backend.generate(
            { algorithm: "ML-DSA-44" },
            { alg: "ES256", kid: "kmg2kzFpBL3r4nVC", kty: "oct" },
          );
        })(),
      ).resolves.not.toThrow();

      expect(jsonWebKey).toBeInstanceOf(JsonWebKey);
      expect(jsonWebKey.toJSON(true)).toStrictEqual<AlgorithmKeyPairJsonWebKeyParameters>({
        alg: "ML-DSA-44",
        kid: "kmg2kzFpBL3r4nVC",
        kty: "AKP",
        priv: expect.any(String),
        pub: expect.any(String),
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
    it('should return ["priv"].', () => {
      expect(backend.getPrivateParameters()).toStrictEqual(["priv"]);
    });
  });

  describe("getThumbprint()", () => {
    it("should return the Thumbprint of the Public Algorithm Key Pair JSON Web Key.", () => {
      expect(backend.getThumbprint(publicParameters).toString("base64url")).toBe(
        "CICElz1aaIH7QSnjVB-BBAUrOQWFuv5LPXMX-FOFNWg",
      );

      expect(createHashSpy).toHaveBeenCalledOnce();
    });

    it("should return the Thumbprint of the Private Algorithm Key Pair JSON Web Key.", () => {
      expect(backend.getThumbprint(privateParameters).toString("base64url")).toBe(
        "CICElz1aaIH7QSnjVB-BBAUrOQWFuv5LPXMX-FOFNWg",
      );

      expect(createHashSpy).toHaveBeenCalledOnce();
    });
  });

  describe("getThumbprintParameters()", () => {
    it("should return the JSON Web Key Thumbprint Parameters of the provided Public Algorithm Key Pair JSON Web Key.", async () => {
      expect(backend["getThumbprintParameters"](publicParameters)).toStrictEqual(publicParameters);
    });

    it("should return the JSON Web Key Thumbprint Parameters of the provided Private Algorithm Key Pair JSON Web Key.", async () => {
      expect(backend["getThumbprintParameters"](privateParameters)).toStrictEqual(publicParameters);
    });
  });

  describe("validate()", () => {
    let superValidateSpy: Mock<(parameters: any) => void>;

    beforeEach(() => {
      superValidateSpy = vi.spyOn(KeyTypeBackend.prototype, "validate");
    });

    it.each(invalidAlgs)('should throw when the provided JSON Web Key Parameter "alg" is invalid.', (alg) => {
      const error = new InvalidJsonWebKeyError('Invalid JSON Web Key Parameter "alg".');

      expect(() => backend.validate({ ...publicParameters, alg })).toThrow(error);
      expect(superValidateSpy).not.toHaveBeenCalled();
    });

    it.each(invalidPubs)('should throw when the provided JSON Web Key Parameter "pub" is invalid.', (pub) => {
      const error = new InvalidJsonWebKeyError('Invalid JSON Web Key Parameter "pub".');

      expect(() => backend.validate({ ...publicParameters, pub })).toThrow(error);
      expect(superValidateSpy).not.toHaveBeenCalled();
    });

    it.each(invalidPrivs)('should throw when the provided JSON Web Key Parameter "priv" is invalid.', (priv) => {
      const error = new InvalidJsonWebKeyError('Invalid JSON Web Key Parameter "priv".');

      expect(() => backend.validate({ ...publicParameters, priv })).toThrow(error);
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
