import { Buffer } from "node:buffer";

import { describe, expect, it } from "vitest";

import { InvalidJsonWebKeyError } from "../../../errors/invalid-jsonwebkey.error.ts";
import { InvalidJsonWebSignatureError } from "../../../errors/invalid-jsonwebsignature.error.ts";
import { JsonWebKey } from "../../../jwk/jsonwebkey.ts";
import type { OctetSequenceJsonWebKeyParameters } from "../../jwk/oct/octet-sequence.jsonwebkey.parameters.ts";
import type { EdwardsCurve } from "../../jwk/okp/edwards-curve.type.ts";
import type { OctetKeyPairJsonWebKeyParameters } from "../../jwk/okp/octet-key-pair.jsonwebkey.parameters.ts";
import type { DigitalSignatureAlgorithm } from "../digital-signature-algorithm.type.ts";
import { EdDSADigitalSignatureBackend } from "./eddsa.digital-signature.backend.ts";

const invalidJsonWebKeys: any[] = [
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
];

describe("EdDSA Digital Signature Backend.", () => {
  const message = Buffer.from("Super secret message.", "utf8");

  const wrongAlgJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
    alg: "ECDH-ES",
    crv: "Ed25519",
    kty: "OKP",
    x: "g5p3LK1Mpb1lFnBDRlwvZPZSOnbGFSKnyngC7AOAsgE",
  });

  const wrongKtyJsonWebKey = new JsonWebKey<OctetSequenceJsonWebKeyParameters>({
    k: "qDM80igvja4Tg_tNsEuWDhl2bMM6_NgJEldFhIEuwqQ",
    kty: "oct",
  });

  const wrongSignature = Buffer.from("APwj7CgHdXxQsdUFm-JpLib8ufFZMWM0JeG7OboIhKc", "base64url");
  const wrongMessage = Buffer.from("Bad message.", "utf8");

  describe("EdDSA Ed25519", () => {
    const backend = new EdDSADigitalSignatureBackend("EdDSA");

    const publicJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      crv: "Ed25519",
      kty: "OKP",
      x: "g5p3LK1Mpb1lFnBDRlwvZPZSOnbGFSKnyngC7AOAsgE",
    });

    const privateJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      ...publicJsonWebKey.parameters,
      d: "S52ag71xVm7aw2EQA2TWAJGsLKAecKVz2oJJVyK9FPA",
    });

    let signature!: Buffer;

    const wrongCrvJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      crv: "X25519",
      d: "mCSw7z-uai0ZuVVFqsYcjGUwZMwVp0M8-hLYa-SAokQ",
      kty: "OKP",
      x: "piAPLSP7omNMDiCWrKJPdM5PRfsWsBTTGKHtmvsAbBs",
    });

    const wrongJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      crv: "Ed25519",
      kty: "OKP",
      x: "40e57bj7bcIG4kdv4_uiN0xMufUEJbmNU1GdRtb0JVI",
    });

    describe("name", () => {
      it('should have "EdDSA" as its value.', () => {
        expect(backend.name).toBe<DigitalSignatureAlgorithm>("EdDSA");
      });
    });

    describe("curve", () => {
      it("should be undefined.", () => {
        expect(backend["curve"]).toBeUndefined();
      });
    });

    describe("sign()", () => {
      it.each(invalidJsonWebKeys)(
        "should throw when the provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        async (jsonWebKey) => {
          const error = new InvalidJsonWebKeyError(
            "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
          );

          await expect(backend.sign(message, jsonWebKey)).rejects.toThrow(error);
        },
      );

      it('should throw when the provided JSON Web Key Parameter "alg" does not match the Digital Signature Algorithm.', async () => {
        const error = new InvalidJsonWebKeyError(
          "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        );

        await expect(backend.sign(message, wrongAlgJsonWebKey)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "kty" does not match the required JSON Web Key Key Type.', async () => {
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "OKP" JSON Web Keys.');
        await expect(backend.sign(message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "crv" does not match the required JSON Web Key Edwards Curve.', async () => {
        const error = new InvalidJsonWebKeyError(
          'The JSON Web Key Parameter "crv" must be one of ["Ed25519", "Ed448"].',
        );

        await expect(backend.sign(message, wrongCrvJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided JSON Web Key is not a Private Key.", async () => {
        const error = new InvalidJsonWebKeyError("The provided JSON Web Key cannot be used to sign a Message.");
        await expect(backend.sign(message, publicJsonWebKey)).rejects.toThrow(error);
      });

      it("should sign the provided Message.", async () => {
        await expect(
          (async () => {
            signature = await backend.sign(message, privateJsonWebKey);
          })(),
        ).resolves.not.toThrow();

        expect(signature).toBeInstanceOf(Buffer);
        expect(signature).toHaveLength(64);
      });
    });

    describe("verify()", () => {
      it.each(invalidJsonWebKeys)(
        "should throw when the provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        async (jsonwebkey) => {
          const error = new InvalidJsonWebKeyError(
            "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
          );

          await expect(backend.verify(signature, message, jsonwebkey)).rejects.toThrow(error);
        },
      );

      it('should throw when the provided JSON Web Key Parameter "alg" does not match the Digital Signature Algorithm.', async () => {
        const error = new InvalidJsonWebKeyError(
          "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        );

        await expect(backend.verify(signature, message, wrongAlgJsonWebKey)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "kty" does not match the required JSON Web Key Key Type.', async () => {
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "OKP" JSON Web Keys.');
        await expect(backend.verify(signature, message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "crv" does not match the required JSON Web Key Edwards Curve.', async () => {
        const error = new InvalidJsonWebKeyError(
          'The JSON Web Key Parameter "crv" must be one of ["Ed25519", "Ed448"].',
        );

        await expect(backend.verify(signature, message, wrongCrvJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided Signature is invalid.", async () => {
        const error = new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
        await expect(backend.verify(wrongSignature, message, publicJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided Message is invalid.", async () => {
        const error = new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
        await expect(backend.verify(signature, wrongMessage, publicJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided JSON Web Key is invalid.", async () => {
        const error = new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
        await expect(backend.verify(signature, message, wrongJsonWebKey)).rejects.toThrow(error);
      });

      it("should not throw when the provided Signature matches the provided Message.", async () => {
        await expect(backend.verify(signature, message, publicJsonWebKey)).resolves.not.toThrow();
      });
    });
  });

  describe("EdDSA Ed448", () => {
    const backend = new EdDSADigitalSignatureBackend("EdDSA");

    const publicJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      crv: "Ed448",
      kty: "OKP",
      x: "vAF7jwmYardxSMxwGvWOJxphwlfMfsiKfMPFuQLXLACFUHZFnlKEbsnh78QL3yipMt0eqUurfm8A",
    });

    const privateJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      ...publicJsonWebKey.parameters,
      d: "E4Haa6qE2nRb4OKOQdLapdEuLVIW7iIi31-oIOzxRsa1lXxz8H0LsgPtdhaZfaiLVdlV2Qt83m22",
    });

    let signature!: Buffer;

    const wrongCrvJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      crv: "X448",
      d: "XE8wuLkWO7gsoRXSuaAnE0IzLabozrpuumvo0MrNbBtQ-0nQo23s5PKAU7md3m6qQuR1N4JxUag",
      kty: "OKP",
      x: "bgPeyn4Bl2SFGpWDRzLZTbTtLgCOOJKZZ3Rgn3YVIFFFAevrCVZmlIoLSZmbfmq5bwaDEjEKc0g",
    });

    const wrongJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      crv: "Ed448",
      kty: "OKP",
      x: "ed7U0-dPv9hPITi57FBLzAv9TXGZ1BvUdQ8nXWLkRvcWDzjLKLjzGjZHRp8tq7jTDuWApdt3it2A",
    });

    describe("name", () => {
      it('should have "EdDSA" as its value.', () => {
        expect(backend.name).toBe<DigitalSignatureAlgorithm>("EdDSA");
      });
    });

    describe("curve", () => {
      it("should be undefined.", () => {
        expect(backend["curve"]).toBeUndefined();
      });
    });

    describe("sign()", () => {
      it.each(invalidJsonWebKeys)(
        "should throw when the provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        async (jsonWebKey) => {
          const error = new InvalidJsonWebKeyError(
            "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
          );

          await expect(backend.sign(message, jsonWebKey)).rejects.toThrow(error);
        },
      );

      it('should throw when the provided JSON Web Key Parameter "alg" does not match the Digital Signature Algorithm.', async () => {
        const error = new InvalidJsonWebKeyError(
          "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        );

        await expect(backend.sign(message, wrongAlgJsonWebKey)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "kty" does not match the required JSON Web Key Key Type.', async () => {
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "OKP" JSON Web Keys.');
        await expect(backend.sign(message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "crv" does not match the required JSON Web Key Edwards Curve.', async () => {
        const error = new InvalidJsonWebKeyError(
          'The JSON Web Key Parameter "crv" must be one of ["Ed25519", "Ed448"].',
        );

        await expect(backend.sign(message, wrongCrvJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided JSON Web Key is not a Private Key.", async () => {
        const error = new InvalidJsonWebKeyError("The provided JSON Web Key cannot be used to sign a Message.");
        await expect(backend.sign(message, publicJsonWebKey)).rejects.toThrow(error);
      });

      it("should sign the provided Message.", async () => {
        await expect(
          (async () => {
            signature = await backend.sign(message, privateJsonWebKey);
          })(),
        ).resolves.not.toThrow();

        expect(signature).toBeInstanceOf(Buffer);
        expect(signature).toHaveLength(114);
      });
    });

    describe("verify()", () => {
      it.each(invalidJsonWebKeys)(
        "should throw when the provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        async (jsonwebkey) => {
          const error = new InvalidJsonWebKeyError(
            "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
          );

          await expect(backend.verify(signature, message, jsonwebkey)).rejects.toThrow(error);
        },
      );

      it('should throw when the provided JSON Web Key Parameter "alg" does not match the Digital Signature Algorithm.', async () => {
        const error = new InvalidJsonWebKeyError(
          "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        );

        await expect(backend.verify(signature, message, wrongAlgJsonWebKey)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "kty" does not match the required JSON Web Key Key Type.', async () => {
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "OKP" JSON Web Keys.');
        await expect(backend.verify(signature, message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "crv" does not match the required JSON Web Key Edwards Curve.', async () => {
        const error = new InvalidJsonWebKeyError(
          'The JSON Web Key Parameter "crv" must be one of ["Ed25519", "Ed448"].',
        );

        await expect(backend.verify(signature, message, wrongCrvJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided Signature is invalid.", async () => {
        const error = new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
        await expect(backend.verify(wrongSignature, message, publicJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided Message is invalid.", async () => {
        const error = new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
        await expect(backend.verify(signature, wrongMessage, publicJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided JSON Web Key is invalid.", async () => {
        const error = new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
        await expect(backend.verify(signature, message, wrongJsonWebKey)).rejects.toThrow(error);
      });

      it("should not throw when the provided Signature matches the provided Message.", async () => {
        await expect(backend.verify(signature, message, publicJsonWebKey)).resolves.not.toThrow();
      });
    });
  });

  describe("Ed25519", () => {
    const backend = new EdDSADigitalSignatureBackend("Ed25519");

    const publicJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      crv: "Ed25519",
      kty: "OKP",
      x: "g5p3LK1Mpb1lFnBDRlwvZPZSOnbGFSKnyngC7AOAsgE",
    });

    const privateJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      ...publicJsonWebKey.parameters,
      d: "S52ag71xVm7aw2EQA2TWAJGsLKAecKVz2oJJVyK9FPA",
    });

    let signature!: Buffer;

    const wrongCrvJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      crv: "X25519",
      d: "mCSw7z-uai0ZuVVFqsYcjGUwZMwVp0M8-hLYa-SAokQ",
      kty: "OKP",
      x: "piAPLSP7omNMDiCWrKJPdM5PRfsWsBTTGKHtmvsAbBs",
    });

    const wrongJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      crv: "Ed25519",
      kty: "OKP",
      x: "40e57bj7bcIG4kdv4_uiN0xMufUEJbmNU1GdRtb0JVI",
    });

    describe("name", () => {
      it('should have "Ed25519" as its value.', () => {
        expect(backend.name).toBe<DigitalSignatureAlgorithm>("Ed25519");
      });
    });

    describe("curve", () => {
      it('should have "Ed25519" as its value.', () => {
        expect(backend["curve"]).toBe<EdwardsCurve>("Ed25519");
      });
    });

    describe("sign()", () => {
      it.each(invalidJsonWebKeys)(
        "should throw when the provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        async (jsonWebKey) => {
          const error = new InvalidJsonWebKeyError(
            "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
          );

          await expect(backend.sign(message, jsonWebKey)).rejects.toThrow(error);
        },
      );

      it('should throw when the provided JSON Web Key Parameter "alg" does not match the Digital Signature Algorithm.', async () => {
        const error = new InvalidJsonWebKeyError(
          "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        );

        await expect(backend.sign(message, wrongAlgJsonWebKey)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "kty" does not match the required JSON Web Key Key Type.', async () => {
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "OKP" JSON Web Keys.');
        await expect(backend.sign(message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "crv" does not match the required JSON Web Key Edwards Curve.', async () => {
        const error = new InvalidJsonWebKeyError('The JSON Web Key Parameter "crv" must be "Ed25519".');
        await expect(backend.sign(message, wrongCrvJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided JSON Web Key is not a Private Key.", async () => {
        const error = new InvalidJsonWebKeyError("The provided JSON Web Key cannot be used to sign a Message.");
        await expect(backend.sign(message, publicJsonWebKey)).rejects.toThrow(error);
      });

      it("should sign the provided Message.", async () => {
        await expect(
          (async () => {
            signature = await backend.sign(message, privateJsonWebKey);
          })(),
        ).resolves.not.toThrow();

        expect(signature).toBeInstanceOf(Buffer);
        expect(signature).toHaveLength(64);
      });
    });

    describe("verify()", () => {
      it.each(invalidJsonWebKeys)(
        "should throw when the provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        async (jsonwebkey) => {
          const error = new InvalidJsonWebKeyError(
            "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
          );

          await expect(backend.verify(signature, message, jsonwebkey)).rejects.toThrow(error);
        },
      );

      it('should throw when the provided JSON Web Key Parameter "alg" does not match the Digital Signature Algorithm.', async () => {
        const error = new InvalidJsonWebKeyError(
          "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        );

        await expect(backend.verify(signature, message, wrongAlgJsonWebKey)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "kty" does not match the required JSON Web Key Key Type.', async () => {
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "OKP" JSON Web Keys.');
        await expect(backend.verify(signature, message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "crv" does not match the required JSON Web Key Edwards Curve.', async () => {
        const error = new InvalidJsonWebKeyError('The JSON Web Key Parameter "crv" must be "Ed25519".');
        await expect(backend.verify(signature, message, wrongCrvJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided Signature is invalid.", async () => {
        const error = new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
        await expect(backend.verify(wrongSignature, message, publicJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided Message is invalid.", async () => {
        const error = new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
        await expect(backend.verify(signature, wrongMessage, publicJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided JSON Web Key is invalid.", async () => {
        const error = new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
        await expect(backend.verify(signature, message, wrongJsonWebKey)).rejects.toThrow(error);
      });

      it("should not throw when the provided Signature matches the provided Message.", async () => {
        await expect(backend.verify(signature, message, publicJsonWebKey)).resolves.not.toThrow();
      });
    });
  });

  describe("Ed448", () => {
    const backend = new EdDSADigitalSignatureBackend("Ed448");

    const publicJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      crv: "Ed448",
      kty: "OKP",
      x: "vAF7jwmYardxSMxwGvWOJxphwlfMfsiKfMPFuQLXLACFUHZFnlKEbsnh78QL3yipMt0eqUurfm8A",
    });

    const privateJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      ...publicJsonWebKey.parameters,
      d: "E4Haa6qE2nRb4OKOQdLapdEuLVIW7iIi31-oIOzxRsa1lXxz8H0LsgPtdhaZfaiLVdlV2Qt83m22",
    });

    let signature!: Buffer;

    const wrongCrvJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      crv: "X448",
      d: "XE8wuLkWO7gsoRXSuaAnE0IzLabozrpuumvo0MrNbBtQ-0nQo23s5PKAU7md3m6qQuR1N4JxUag",
      kty: "OKP",
      x: "bgPeyn4Bl2SFGpWDRzLZTbTtLgCOOJKZZ3Rgn3YVIFFFAevrCVZmlIoLSZmbfmq5bwaDEjEKc0g",
    });

    const wrongJsonWebKey = new JsonWebKey<OctetKeyPairJsonWebKeyParameters>({
      crv: "Ed448",
      kty: "OKP",
      x: "ed7U0-dPv9hPITi57FBLzAv9TXGZ1BvUdQ8nXWLkRvcWDzjLKLjzGjZHRp8tq7jTDuWApdt3it2A",
    });

    describe("name", () => {
      it('should have "Ed448" as its value.', () => {
        expect(backend.name).toBe<DigitalSignatureAlgorithm>("Ed448");
      });
    });

    describe("curve", () => {
      it('should have "Ed448" as its value.', () => {
        expect(backend["curve"]).toBe<EdwardsCurve>("Ed448");
      });
    });

    describe("sign()", () => {
      it.each(invalidJsonWebKeys)(
        "should throw when the provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        async (jsonWebKey) => {
          const error = new InvalidJsonWebKeyError(
            "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
          );

          await expect(backend.sign(message, jsonWebKey)).rejects.toThrow(error);
        },
      );

      it('should throw when the provided JSON Web Key Parameter "alg" does not match the Digital Signature Algorithm.', async () => {
        const error = new InvalidJsonWebKeyError(
          "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        );

        await expect(backend.sign(message, wrongAlgJsonWebKey)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "kty" does not match the required JSON Web Key Key Type.', async () => {
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "OKP" JSON Web Keys.');
        await expect(backend.sign(message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "crv" does not match the required JSON Web Key Edwards Curve.', async () => {
        const error = new InvalidJsonWebKeyError('The JSON Web Key Parameter "crv" must be "Ed448".');
        await expect(backend.sign(message, wrongCrvJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided JSON Web Key is not a Private Key.", async () => {
        const error = new InvalidJsonWebKeyError("The provided JSON Web Key cannot be used to sign a Message.");
        await expect(backend.sign(message, publicJsonWebKey)).rejects.toThrow(error);
      });

      it("should sign the provided Message.", async () => {
        await expect(
          (async () => {
            signature = await backend.sign(message, privateJsonWebKey);
          })(),
        ).resolves.not.toThrow();

        expect(signature).toBeInstanceOf(Buffer);
        expect(signature).toHaveLength(114);
      });
    });

    describe("verify()", () => {
      it.each(invalidJsonWebKeys)(
        "should throw when the provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        async (jsonwebkey) => {
          const error = new InvalidJsonWebKeyError(
            "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
          );

          await expect(backend.verify(signature, message, jsonwebkey)).rejects.toThrow(error);
        },
      );

      it('should throw when the provided JSON Web Key Parameter "alg" does not match the Digital Signature Algorithm.', async () => {
        const error = new InvalidJsonWebKeyError(
          "The provided JSON Web Key cannot be used by the Digital Signature Algorithm.",
        );

        await expect(backend.verify(signature, message, wrongAlgJsonWebKey)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "kty" does not match the required JSON Web Key Key Type.', async () => {
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "OKP" JSON Web Keys.');
        await expect(backend.verify(signature, message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
      });

      it('should throw when the provided JSON Web Key Parameter "crv" does not match the required JSON Web Key Edwards Curve.', async () => {
        const error = new InvalidJsonWebKeyError('The JSON Web Key Parameter "crv" must be "Ed448".');
        await expect(backend.verify(signature, message, wrongCrvJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided Signature is invalid.", async () => {
        const error = new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
        await expect(backend.verify(wrongSignature, message, publicJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided Message is invalid.", async () => {
        const error = new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
        await expect(backend.verify(signature, wrongMessage, publicJsonWebKey)).rejects.toThrow(error);
      });

      it("should throw when the provided JSON Web Key is invalid.", async () => {
        const error = new InvalidJsonWebSignatureError("The provided JSON Web Signature is invalid.");
        await expect(backend.verify(signature, message, wrongJsonWebKey)).rejects.toThrow(error);
      });

      it("should not throw when the provided Signature matches the provided Message.", async () => {
        await expect(backend.verify(signature, message, publicJsonWebKey)).resolves.not.toThrow();
      });
    });
  });
});
