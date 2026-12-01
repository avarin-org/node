import { Buffer } from "node:buffer";

import { describe, expect, it } from "vitest";

import { InvalidJsonWebKeyError } from "../../../errors/invalid-jsonwebkey.error.ts";
import { InvalidJsonWebSignatureError } from "../../../errors/invalid-jsonwebsignature.error.ts";
import { JsonWebKey } from "../../../jwk/jsonwebkey.ts";
import type { AlgorithmKeyPairJsonWebKeyParameters } from "../../jwk/akp/algorithm-key-pair.jsonwebkey.parameters.ts";
import type { RsaJsonWebKeyParameters } from "../../jwk/rsa/rsa.jsonwebkey.parameters.ts";
import type { DigitalSignatureAlgorithm } from "../digital-signature-algorithm.type.ts";
import { MLDSADigitalSignatureBackend } from "./mldsa.digital-signature.backend.ts";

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

  const wrongKtyJsonWebKey = new JsonWebKey<RsaJsonWebKeyParameters>({
    e: "AQAB",
    kty: "RSA",
    n:
      "xjpFydzTbByzL5jhEa2yQO63dpS9d9SKaN107AR69skKiTR4uK1c4SzDt4YcurDB" +
      "yhgKNzeBo6Vq3IRrkrltp97LKWfeZdM-leGt8-UTZEWqrNf3UGOEj8kI6lbjiG-S" +
      "n_yNHcVA9qBV22norZkgXctHLeFbY6TmpD-I8_UiplZUHoc9KlYc7crCQRa-O7tK" +
      "FDULNTMjjifc0dmuYP7ZcYAZXmRmoOpQuDr8s7OZY7TAqN0btMfA7RpUCWLT6TMR" +
      "QPX8GcyTxfbkOrSTFueKMHVNdXDtl068XXJ9mkjORiEmwlzqSBoxdeLWcNf_u20S" +
      "5JG5iK0nsm1uZYu-02XN-w",
  });

  const wrongSignature = Buffer.from("APwj7CgHdXxQsdUFm-JpLib8ufFZMWM0JeG7OboIhKc", "base64url");
  const wrongMessage = Buffer.from("Bad message.", "utf8");

  describe("ML-DSA-44", () => {
    const backend = new MLDSADigitalSignatureBackend("ML-DSA-44");

    const publicJsonWebKey = new JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>({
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
    });

    const privateJsonWebKey = new JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>({
      ...publicJsonWebKey.parameters,
      priv: "ZTkT43SDkqU6sIJJCmSJKLekr6ZauI-2IENBguh-WZY",
    });

    let signature!: Buffer;

    const wrongAlgJsonWebKey = new JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>({
      alg: "ML-DSA-65",
      kty: "AKP",
      pub:
        "BRvAFTEZT5degYwfAMphWsDELFpHA3GFZv2skH6k4YZf1ekRZmwffMmSzF2EkGUv" +
        "OWqlFQ3yEP_wRPNKY-92JzTlFSwfvNFey-Y1AW2l4c1XzlD2x3fOWd9ASFRjzdz_" +
        "Ur5aCwFgXz7c4SwpOCy8xH6HKFTGHqfKVUI5fudZB95Gog8dY5u0vjk-nabwTy6d" +
        "fpc3ACZLBOAOrRrspsqUsRWDH0ESD_Ta08dPtVbKzn1igbzua2gsa1VRMlwzT1Tb" +
        "HP1Q0lCEufNuVbkvPor5jGyUZpJTvDNybxr-TKnVYoU-D9FDrTId9QoUhsmBqyCl" +
        "sUrt7GI-FW2_a9x0JI4nsw1xBHJbqeCXrXWSlmXPbsD8CmCwFmkS0Bcht13u3qsG" +
        "CbSVu6Ds5zZdejv-Qnl8BAayNrxt5KCUqvUv6DqefmgzFoyxmppvN5-HGgBUXPjp" +
        "PaUUQN1oIdcrMpEaVySz7VSV--Lf2yPen5oV3C5baIzDYW3MG7HPZQXLvvWXZTtS" +
        "NapuCLMyrLJdHAyLrg-7emjTKhNgKkftaeF4IWDZ0l08iaQbg_RYAObhQ7F91K70" +
        "k6_QedoLbhvZE6GlmBOlcLRTkZ5ZKeV25M4tFyYj4URq8UHN9ulTJ73tlQRGHHkT" +
        "mjf19fE1DJM1oDVl6z2OOMDlCPuCwESPHbbv71QfOb7o2sb-lPqxAXx1w4ygt69A" +
        "Bdh2ZOJJY1zPhm5SF32ndaOaSq5LpZgPzRPWD_0gFLysFirq5e0n6tpzZoA6nFvH" +
        "kwgLKTSlELZ2NpzqGUkL0m4V_qNvRp6z9wCWXCu54hFDCFP3G0hZJQFkogO8SChM" +
        "BLdMOaN3qOQZiGi8U8k-26hVSoHcVijept1y92w3z333hIBGH0UE0ssoqXso8Teq" +
        "ryXOEBR_lJJm0ZTNan7Dd7oJpMFHDXxnVlWAAlLgnqrUEPoJcnI6B7FEX-yZFm1v" +
        "sZ5-ZDc1vepvtThgpfWTDT1hk4v6Uvw7IiNzM3vF-gbhPr7LPh-D2i6rslrazVWG" +
        "XO9nQV0rsBJRS8UybX9AGMP8Q_XS6igblYEKhW59XdHWxRqaGAnt98UldZ7gPqzk" +
        "waJ2VFR8f0Q-q0Cwoh6XzxGNcRF7l-pxf7pI7ofFN9o7qPUXFswJDQdidEbiPLl4" +
        "DRHIJZHpNRfjYu_IhN57VdbJ73wbSL8b9cy1502By0k2KCLGlfHSc_MHBEjjlqK-" +
        "RIUEoFj5b1038s54N__2t4INGZDLVBju0eUoaCrZaeKbKcqu1zCCABK07uuxZNb3" +
        "mx591T42Vn9EsiuO37amWxPA9lNMYOU4s0UhPUe942XDEWCy2M9MUKRBGbUjIWXU" +
        "p-tsuCyxb6uHQ_cXfRknDBHGhlfMAIIIlEjToDOJtauFCwQFf1ycZotvCgEHHuJA" +
        "KRwiHaZZzUHvj9qYem2-kWWMlTzVtin7UgcHHfQz2kmU2LemIjjJmdVPAznqvMFj" +
        "bAD5ayw-BMz6VVc70qvyYSYCeEiDEOygJhEY9CdOn-zsDH1IViitSXEg0XFMCxXl" +
        "PaRvo9poNmq1kP9pGgFc-FLp_i5jc2fpip_Um-wchhDI3ymquPMkkZoF0avzywI4" +
        "F-RjOepzKvmpMRjgGAYstpU9wceuBdmkubZy_EwdOlyshKZv3e9RYrNYDyncIZs4" +
        "MEYhMB9p4dZd3bOi1aLxijod6ta9nyHwZQ5BCOkwNSPLhOOeEiHc0NDOhfeqHqfT" +
        "-DaFhJjWCqwWBJwZuIpIgCfTYMfaB-4qOl3PEiNtqOeduNi3lSxerLJx3QyS6RDD" +
        "u2c4YoTEF0YBSBb1gdT-dlLGkhZ44OCgrinAzXESHfplygrvaur1fTWDUnUYT81_" +
        "WeLYHYucD0Nv26yoOYuoK8w3OVyaMcArJzuBmEiLCDEMWLQsTf5Jx6OYMRXY3fUW" +
        "oLUrrdT9Y8BUqFJLsiHSkD76EvXJ7wn83xr1BrKTGkH1u2MSVDkyFjcP3aAcJCvg" +
        "shjYvYkHtRrWA8DGQCF_T9ML7-eHLZ0BvWS7oMnmaVxCweFqpzTulDJyWYVZLsuz" +
        "u-asKeYFm-VR-tYvFp2l6lTS9gWugVyX8vPVpYE9wT_4zkM-lxIt6eHHYThKILpz" +
        "dUTaz2QoakQTOEvX8q0CCYRS_S63uHWha7ya3yGdygdI8BujC800MUrJRyybjyRU" +
        "_Xv8liramlrYafcbefMJ0PB0ROz84g8_NKxsi0AljWsqTXXCvv5M1naaujbJTAx9" +
        "GYSy7tcJrgEDRhxTDZkat_o3SzXqCFaMdlhdDzXvoHA5L3HBU6TtVAVuiir1SXNK" +
        "0Qy4qct74CtXgTgQDzVaaiWyzsV-pt37xGEq9LBR6_MKO3jVkT5cnjTE5CwIGg0n" +
        "Z4meMLuWXtcFBTwzza_qRG4e_bQFgX5StdzddndeFZR4e4KFZfmuTfYkRtX69ZXk" +
        "Zzx7f25YfyR_d5RIwScvfxgSdQFcLM7kR54TZKkfef9onUWltvD9M4kO3ck8CHN1" +
        "M3pMJ8pSc-HwDWoDVXLtE-KpgM-oPIQGaCLmAfqqYR64QrwBl7HuHVDUZcSAo54k" +
        "nNiShLMpBlZ2RuWq9mbQYhJFyCyuS256ZgSeY9UnD2Y",
    });

    const wrongJsonWebKey = new JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>({
      alg: "ML-DSA-44",
      kty: "AKP",
      pub:
        "ndUR9399Y4yddhhmo9nHXNflWxW8xoCmJPbyXhc6kCmPZSPsL5KgEQuKinbtVyDD" +
        "0JdYopIE2Xmsccq3hFNOTKbq8vYBXrKgZbcLVAtlKr_GlvSYfB0ow6N8zXf_hmuW" +
        "B_bfBLx-TkTbrzwUUGMbTwgJblUW69GbDihtKHX8Dqnpo8jyj-L6OMYd4O-vmSLs" +
        "AFJC3FjLNrMjYNP0gePYAMQDlWhggGcfK6nGjhtfKiwwNTeA5UFTIqVy46z_XES2" +
        "zjvcekZnj01rRLvoY-ShIBewQF3V430xRfF5XbPduLPwM7LqByWAI4INwA7FQzRq" +
        "M6hIQAZ2bjESRvEJlSkhGyO_vUVesUZhn2YPPhyi8xAJQu3RjRqr6rPqgekcol8u" +
        "_hyqIc9KVO3DNE-Kp68JhLYqt8zNsr_Y5MfrlptZBZQwrwLpkV7pbvfbvXGyIwtn" +
        "M18zCPy0hyvnk5yfGZg9DnUtadbaBYEQ-zfU20sLYGbLkVsqBT_193Iebn2hSZR6" +
        "eUIV1DufrFOEyPtV1CxVbr5uFlUHhGk3zCo6jg0TLy_otFY1jV3VoSgjGSjSO-FT" +
        "5PqXrITyq-x37oeUhyueKVuxpRIRR7Z9ZIgGEJ25k3ctFszYYHWJm4gl6SNEfLXu" +
        "1OXqsL8xcOfYzy6_E4QBAgn0X2_jGG8AM2e755uuRBc6XO7aw47gJ6pg1VE_x7BV" +
        "g_Bdyb9jm48UeY3JiSaHsui1IZvkR2XOxK3QJzPqa1wtl96v4ANszuVZT3snz_qd" +
        "z6ZPePHSu_F2QDGOcfL0G0NspC-zz62pO9yMUUiKxhP_WN5Ez6WosLBZJFmAUMpn" +
        "T9yhlebakTeLe-jpGjarzyUhdX97GvocYRDPNQ7VsjHwYQrLB7Mo7XeFFRp09dsY" +
        "9x2QqQieju-4Fnn_NzIxYBGoW4nAEuv6ad6anWKAVpqKydxOotT3Z12HLCDqwAbS" +
        "AuYIw7eoxvCuFhsFZSSUCUq2jbH1rMwk5P6sFxwBgakM-5eYTvZmriui7rdF1j0T" +
        "MOjayIcqDFETdU48M3XWUaclLRMRxTTpWTl__eWK7A_Ofuaud1roce8ggotCvWZf" +
        "arWarLrdO2YsbQJIdb9qoxOdophK1FsnM5DUjD9Ww0fpjJf_Pf-L7Rct0_2sslFs" +
        "kkdrZTaPkWITNF5hYzgkUdCuKB6o-PpjgjDUVkRLzhz4N-58Eo2txO0ypbQH9Ibt" +
        "qqzgK1xt-pfegq0z-OWMW_WCJOFy4Gd9EZCq0loj0aaxXoZ5wbrwv5lvnIU4-xku" +
        "r8mi2wPJOuqDuTEAFK3F67QWPUVwZvsDH1uOP4QeM2HGLjAe7EZYEsV9g5_cLAVQ" +
        "lXGQbtwAHGaZjf_nHnw7jbkPM-P2t87TFEbHrGrc13cza12QYTdfCaUoyBVzXh97" +
        "YAwovy91sdQk0SqJ2gVz3n0GMq8s7s-kQflBQCW7YXAh1cktJXxXz2Arxdlk_FNw" +
        "DohT7HaSD8R9MuZPAf7Qs4ujlFlHZ1q10Kz9ylTtCF5ujN-kkUrEciY0EjK0T79l" +
        "iApA3ODVMLRwRaG2yKDBcvIWqeOAVrm-8Tqp5uT6LvoyoDkf9E8fPOlV12FR0J9V" +
        "AduM4ZjGSCtJF_BOsbJ4m6Wi9elZAQL2rxqbbW3Zn5EAiFydpYQ04u2eswqeqXMR" +
        "SaioKbn39_ZjoMnbhKkglG1r7VmIzQcqR0fxr-9L5mI5sxR7SxSpj_kOi_h8jKt8" +
        "kbi2Xkc83KZE31jkqV-BWw",
    });

    describe("name", () => {
      it('should have "ML-DSA-44" as its value.', () => {
        expect(backend.name).toBe<DigitalSignatureAlgorithm>("ML-DSA-44");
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
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "AKP" JSON Web Keys.');
        await expect(backend.sign(message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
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
        expect(signature).toHaveLength(2420);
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
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "AKP" JSON Web Keys.');
        await expect(backend.verify(signature, message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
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

  describe("ML-DSA-65", () => {
    const backend = new MLDSADigitalSignatureBackend("ML-DSA-65");

    const publicJsonWebKey = new JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>({
      alg: "ML-DSA-65",
      kty: "AKP",
      pub:
        "BRvAFTEZT5degYwfAMphWsDELFpHA3GFZv2skH6k4YZf1ekRZmwffMmSzF2EkGUv" +
        "OWqlFQ3yEP_wRPNKY-92JzTlFSwfvNFey-Y1AW2l4c1XzlD2x3fOWd9ASFRjzdz_" +
        "Ur5aCwFgXz7c4SwpOCy8xH6HKFTGHqfKVUI5fudZB95Gog8dY5u0vjk-nabwTy6d" +
        "fpc3ACZLBOAOrRrspsqUsRWDH0ESD_Ta08dPtVbKzn1igbzua2gsa1VRMlwzT1Tb" +
        "HP1Q0lCEufNuVbkvPor5jGyUZpJTvDNybxr-TKnVYoU-D9FDrTId9QoUhsmBqyCl" +
        "sUrt7GI-FW2_a9x0JI4nsw1xBHJbqeCXrXWSlmXPbsD8CmCwFmkS0Bcht13u3qsG" +
        "CbSVu6Ds5zZdejv-Qnl8BAayNrxt5KCUqvUv6DqefmgzFoyxmppvN5-HGgBUXPjp" +
        "PaUUQN1oIdcrMpEaVySz7VSV--Lf2yPen5oV3C5baIzDYW3MG7HPZQXLvvWXZTtS" +
        "NapuCLMyrLJdHAyLrg-7emjTKhNgKkftaeF4IWDZ0l08iaQbg_RYAObhQ7F91K70" +
        "k6_QedoLbhvZE6GlmBOlcLRTkZ5ZKeV25M4tFyYj4URq8UHN9ulTJ73tlQRGHHkT" +
        "mjf19fE1DJM1oDVl6z2OOMDlCPuCwESPHbbv71QfOb7o2sb-lPqxAXx1w4ygt69A" +
        "Bdh2ZOJJY1zPhm5SF32ndaOaSq5LpZgPzRPWD_0gFLysFirq5e0n6tpzZoA6nFvH" +
        "kwgLKTSlELZ2NpzqGUkL0m4V_qNvRp6z9wCWXCu54hFDCFP3G0hZJQFkogO8SChM" +
        "BLdMOaN3qOQZiGi8U8k-26hVSoHcVijept1y92w3z333hIBGH0UE0ssoqXso8Teq" +
        "ryXOEBR_lJJm0ZTNan7Dd7oJpMFHDXxnVlWAAlLgnqrUEPoJcnI6B7FEX-yZFm1v" +
        "sZ5-ZDc1vepvtThgpfWTDT1hk4v6Uvw7IiNzM3vF-gbhPr7LPh-D2i6rslrazVWG" +
        "XO9nQV0rsBJRS8UybX9AGMP8Q_XS6igblYEKhW59XdHWxRqaGAnt98UldZ7gPqzk" +
        "waJ2VFR8f0Q-q0Cwoh6XzxGNcRF7l-pxf7pI7ofFN9o7qPUXFswJDQdidEbiPLl4" +
        "DRHIJZHpNRfjYu_IhN57VdbJ73wbSL8b9cy1502By0k2KCLGlfHSc_MHBEjjlqK-" +
        "RIUEoFj5b1038s54N__2t4INGZDLVBju0eUoaCrZaeKbKcqu1zCCABK07uuxZNb3" +
        "mx591T42Vn9EsiuO37amWxPA9lNMYOU4s0UhPUe942XDEWCy2M9MUKRBGbUjIWXU" +
        "p-tsuCyxb6uHQ_cXfRknDBHGhlfMAIIIlEjToDOJtauFCwQFf1ycZotvCgEHHuJA" +
        "KRwiHaZZzUHvj9qYem2-kWWMlTzVtin7UgcHHfQz2kmU2LemIjjJmdVPAznqvMFj" +
        "bAD5ayw-BMz6VVc70qvyYSYCeEiDEOygJhEY9CdOn-zsDH1IViitSXEg0XFMCxXl" +
        "PaRvo9poNmq1kP9pGgFc-FLp_i5jc2fpip_Um-wchhDI3ymquPMkkZoF0avzywI4" +
        "F-RjOepzKvmpMRjgGAYstpU9wceuBdmkubZy_EwdOlyshKZv3e9RYrNYDyncIZs4" +
        "MEYhMB9p4dZd3bOi1aLxijod6ta9nyHwZQ5BCOkwNSPLhOOeEiHc0NDOhfeqHqfT" +
        "-DaFhJjWCqwWBJwZuIpIgCfTYMfaB-4qOl3PEiNtqOeduNi3lSxerLJx3QyS6RDD" +
        "u2c4YoTEF0YBSBb1gdT-dlLGkhZ44OCgrinAzXESHfplygrvaur1fTWDUnUYT81_" +
        "WeLYHYucD0Nv26yoOYuoK8w3OVyaMcArJzuBmEiLCDEMWLQsTf5Jx6OYMRXY3fUW" +
        "oLUrrdT9Y8BUqFJLsiHSkD76EvXJ7wn83xr1BrKTGkH1u2MSVDkyFjcP3aAcJCvg" +
        "shjYvYkHtRrWA8DGQCF_T9ML7-eHLZ0BvWS7oMnmaVxCweFqpzTulDJyWYVZLsuz" +
        "u-asKeYFm-VR-tYvFp2l6lTS9gWugVyX8vPVpYE9wT_4zkM-lxIt6eHHYThKILpz" +
        "dUTaz2QoakQTOEvX8q0CCYRS_S63uHWha7ya3yGdygdI8BujC800MUrJRyybjyRU" +
        "_Xv8liramlrYafcbefMJ0PB0ROz84g8_NKxsi0AljWsqTXXCvv5M1naaujbJTAx9" +
        "GYSy7tcJrgEDRhxTDZkat_o3SzXqCFaMdlhdDzXvoHA5L3HBU6TtVAVuiir1SXNK" +
        "0Qy4qct74CtXgTgQDzVaaiWyzsV-pt37xGEq9LBR6_MKO3jVkT5cnjTE5CwIGg0n" +
        "Z4meMLuWXtcFBTwzza_qRG4e_bQFgX5StdzddndeFZR4e4KFZfmuTfYkRtX69ZXk" +
        "Zzx7f25YfyR_d5RIwScvfxgSdQFcLM7kR54TZKkfef9onUWltvD9M4kO3ck8CHN1" +
        "M3pMJ8pSc-HwDWoDVXLtE-KpgM-oPIQGaCLmAfqqYR64QrwBl7HuHVDUZcSAo54k" +
        "nNiShLMpBlZ2RuWq9mbQYhJFyCyuS256ZgSeY9UnD2Y",
    });

    const privateJsonWebKey = new JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>({
      ...publicJsonWebKey.parameters,
      priv: "lYMqsHI9TaN8W1AxNedeatdA9wKxldJrbAEmQ45L9PA",
    });

    let signature!: Buffer;

    const wrongAlgJsonWebKey = new JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>({
      alg: "ML-DSA-87",
      kty: "AKP",
      pub:
        "eaQhziYfDB6CwsAJ81DZuLX-wVxkJdiL3Gbf2aPKVxxLMLvZ-IQUCgKWCWc_BBDG" +
        "Q4p8uF-Za9XCuGLsIYv5YcC0nLX4prUStQ-kQdb-ZV-XNnrLwd-XbSQATeCu8fCH" +
        "F8_C7yLgyC_YXk_sQ9CDTwFb7D2sDYI887GZpwBNtspMF8RrC5-jt9y_bOK-y8Ad" +
        "72lYSER0yrNLDZcj6-1dgI5IoS6mn0KIl1epG4Y6vKmx64cDtEN5RctL0Eenc8TN" +
        "rT9M9wedMp5o4NFe3bybG3HDjRjpMBNW4K6X0-YhdwdYiM1hr7kd4k4TizHbIKVv" +
        "qeC3xK4v0UWD8FQ5xmtS49wLwVBxyPa3KTSNdoB9-X2mQituLbJQBzKDvrKFvHe1" +
        "K-H35QjqkpfRJz1LhqyCGMsFmjOIzTRjAtjuZvWxVU7dIhoa_1ewRb1w8taDGaKz" +
        "pnL9t-gv8jqOUQwwj5gwa98rRUa_jU9Ss0aLrjx75bFQjug9nRXkVt6zbbtxl6UE" +
        "5xF7udcwi7VY_sNc612NOleKYrPT-oGPf6bMT7n5xPtJDSX2DpufpIdmAlMiYqSZ" +
        "KQvKUwywRMvVBiTQMa8GF7Vzgj63QZ1vzh5E0D6ow8T2TBDT0Ic8RVxT39jB-lm_" +
        "_ebV2nEc4gy-TsCEphWfAYwCXSStLSZMQFLMBHZCfsPoI9t2nMV-klSjUQqMVw7v" +
        "GGXmox9-qn_Ln6huX7T7Jojlcl9cWESqhvyNpUv2-zKNW4xSTE1zilU1i3eQwXj0" +
        "YGoX3PYjSB2iEJx_qTmU0K-NFMhpOiV4RdWlaoN3bOKMGF2b-eis2GYEq-Kn_-bH" +
        "3LXOrJ8CjfzTHRonD-oteee0KH0O_2mgElxkSQPeXNGMc4m6B1M6Ndz434pRcu3q" +
        "Byk0iRXbLLNhtNGPTL_wniiS8Wf6vwizKc6lV9nV8yxhS875MXaSCkvE0b2ZhavA" +
        "4wjEAQoB6HmUz0rTuYJ2arY1u0vTSzd8rZPU3kz_H5iAiwI6a46cXmZrTHU2p-2Q" +
        "O8yUdKlkoY1sZTStzCf4Ioc-GQ8CmVOAC8I06ho6vtWJAq2L0Z0swg_WXjYpNnXc" +
        "i3yXLIsZFsIfPPXj7Q0-YdQAH8WoNB3voEes5QAnPFzGxWSb9EdDO4Mf67w7Svh_" +
        "AmGwv0FbYcS4e1DBNiSbA4AuSABJTacxBUxyDDquUHHwDmHgrXKeScMSh72kkY1n" +
        "OJC_MUmqs3jF--n2og2URcAqZgBo3Aqf5VpZ95inzibpSv4l2AGoFbQAjUYw_420" +
        "Za_YS5cohAiEueC8XT5RJAZwDVJY4MvXewhIb9VS219vsBDkHP07PPEE-3S-MS-S" +
        "oMpKjJ3x5sVY4JX-34deuePO0xQvOZHLjrunBbqoJO7Gur7EmVpLxWq2fN8GOrAe" +
        "J2JzRnpUqLzWHnN5OWt6J4IQJWqJA2hMTd40a8W5AksFs6mwQt-iyO3lyyn1DK2w" +
        "M7Fs7RaB5eMBX-3BSPcuVOkWvDOY4rAT1siUauxMvBbCm66mgpF1PXJpVPkOhbn8" +
        "Ky-pUwJfliNb-fWRDP2hYYTicMJSHYU3iPhufCV61xVs3aOJKO0VP9DBdLfSTiuG" +
        "7wMd8-NEHJsZdvrMm36ClLitVbnA_IijNEbZ9zSWoXn_viwKJNom4TAOsC7O6C1-" +
        "nCvyGhyjX_WYRKJzca6aFf0PX7dZexkV2XCpZCYWN_YMBQ7KK6vmoUQ8zaWvyRcK" +
        "MFHRgGZeqNwjokrpNb0NRprHrT14pSyI-0MRuvuhYsfU8fuRE_3opltMg2ytCDcJ" +
        "VsHeaflIhNgji5ItkGJv9HuvD8XqWLKXIulclHQ2NepudICRmZHreeXVKdiIpyIe" +
        "ttziYy-7eIhZ5za5q9Ak1rEmYLutkjp9BRQ5pgrwi3KMpTx6bmDrJyAn_J39SzPc" +
        "sdnTpd0bECeJZ7gf0rnZtMNLIqmnlm7P9QjIrJb9QQYxtPA55aYmmXl60vkIL3q-" +
        "s8N5X4ZMdut7IHtWLkbT0RBbWZUpqZ7y1ia8A1HN0dLox8_nXKV-ER99En0Mv4y6" +
        "Jv3sJ_RNIe2x9QjMj_3A9gmcbJcSfLPElHWZHNKrNtB5ebDJy2yf8g7H886IFhv5" +
        "JS_KxxLbgsFsiTGaHUldlhEWmHjJnk7M9sPhVVBq25wv4bJXz07awKQUziglLIIr" +
        "cEaTio7ntn2DPpDj4_vwyrPGeDgc7dE3kbYLfBKONIAAnyai49IiwgtAFT8MwHYm" +
        "xfO3TX-W3Hwty9SquWu3OpbzyM_JZ7PZQSQItnDikyBzKNQtkT2bQr3eyZW_U4Ur" +
        "vM7Vql8StWMii5aoBSecjRqMZ-ukE67DWMi93rJjNpgi_SSSNAy07w0WjX3fULQb" +
        "1rozv1IyWpJd54F5nPF3TBoib3fp8WzDrGXKcfxYRg17i4uOJZvY-zYukpqW5W2V" +
        "bxULBfXbuwsA5PwG4OsqaslVLIZ2_IWH99U0N6ycyfUXPbIGqDA-nAGb5DvYG7FD" +
        "XIwDJ31nE354olPk3Vrw2SbpNS3m5KHM-NYAMtp-YQYnVIoujRVmU8lpCq_FJaqK" +
        "I7ZA8H_9Ddrmk1r0ijbNiwHlHnB8DQvHuv0Sa1D0ve-dy_xHimiTKu0dlw_fP--I" +
        "2ieSM3JNgFvGypnpThqkPhNJ0ZJTv9FYzqea_RnchIX0aNkL3HHSDFUgShx0XI2N" +
        "4vr4cpOphAlQ_MixE-zcFo9vu4BqEBCmkLEIkY2tD5p0X5HVp33ahFqWRypRzAGo" +
        "yFtlWW_S1vIdeTWsm7epQecwRAswLIdW10YyUNarwjh6-ZCYE01cyTwdnijuDg9d" +
        "rc9TWT5cn-adcWh4qIV7ZsC1-nxOGHGhBFo_pHrfrgxfiSWlhiF7vCKJYSik88bh" +
        "66py2954aCsmxO6JtUfIJ2561LVNx7nBq7F-p1vUJIpK1eDiPHzBn65xLFKixlw5" +
        "JXTvBP6Whw5fnIP680xypgUF_4WVAMim2qoVdzcbKRxarxvTkbMIZQ5k0q8LXXcb" +
        "c1Pl63xhFEvOA-6kdYe6sXFUe_EdFHkSWpkcgFAtsXLRkZFcdTNkKtsVcQUBOBQx" +
        "JijIi-mrdINib3ZqtlISlxdnXkbCflCJ-aroL6loWa41D3hC5WYGbrK84YXCqBp1" +
        "PFM_hN-siLY_PFsn-pQvOxePRnGf5VGvLBM1PQJWuvMToZFxMrdFOJ8xrY7E_xBp" +
        "-80MtW5SiWkZKwcYX63EcJq-srZc3jTYWxtbKmzJBNW74kbjLT0ciklRoe5b44yW" +
        "uioB8WqDdT3le5asTWhie2UXcuG1lQMiJyQkaSomgg3OzLGlvIWIZQDdVozQhjOB" +
        "-esUvepyuXG9ajJyCZ5Qj5PYEoHirZ6mGi4YkJP9De9kT2fH43o-xRvnqn4HvZ2O" +
        "mGH3JoJw7MSwED5X07YngfP-vWGffL5mfTGOByBiPTzYBk6YkLntfpHmT7ZQ27t3",
    });

    const wrongJsonWebKey = new JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>({
      alg: "ML-DSA-65",
      kty: "AKP",
      pub:
        "84tzaNsuI0RN6jSWZIv2X3wtiXX8njnGZW7yfMoY3orfY6Gf7xF-DSCFREYozOnv" +
        "-xEraWCVYwW0UaSNMtGmQikg1q4JSSTVMdJJ2WzJqFGzY49FdtznUdkFAcAfuVcN" +
        "5PGFiPs9wn2OMFQjK5Dd-suS89d7_WwEwif6OH_VAlludBDOi_D89sxjU3zJvzHP" +
        "2V4QmdBWqzAo6iZPr77Z5TyAPFm7zVwr4WbmsBA_YAiFXalJ_tE7S0ROe5IH2f1R" +
        "VPPqXsm86carbz19jtH8FTGv8gGIuIX4nlhQkWnJ8E0Qsh-aPzP9GPc-X9YTFiOr" +
        "L7cUBw2N01T48jFYjdL13S6AhlhO3hjRULx4l-YsNwZXwcrzvI4sbv9XlktO7WQw" +
        "OSTBQkO-2uAT7q092cdgPgxcRARac2ljBlvqCBCZMEN7b3tjzmCqVXMdOhel3p4-" +
        "8W319Kl25A96_CqfWHmcjMla_LTG5S1WzJqzMkaafv9-eDhgNNhQ1Qtf6Zrejq5m" +
        "IWvNEp5WiI3AOgvhMMjvEq9F9aY-tsjzK333EBTBfNvpF7Zt_PHsE3yXF-0RegUI" +
        "mPXBAKeF_Dsx2LefEeeboI8Wp5rfKIuVyAdnTW-FuzaC1IExDgjxVZKPhgaxnf0X" +
        "7O6suTUf5NPq8qgLwDOJX9mCOMhbWERsqgMc53CNBv1nuWLs6SKcmJFcCJ1IqN-c" +
        "CWmgN9gikJy2zaoYYEGKolrDVPSAz9L6TR6s-_MtAE4qdn4Xqxu_WFTylFK0TP4i" +
        "CnxlqfPm0AMCTCmOBp_jlDyzWX6wWNFZU7TgKX5DB2G8-x9biyw9cCnrc1-kWyxR" +
        "lH2-Z47iH_y0M4RA0C2sSBj3juwo4g55nDT3jkqB9EEdWjhxuUUUpK3xOV01onX-" +
        "7jiPw0RRg6UIx2QqS-sH6qtMgFGp3XuQXw1lo_pz6qvPn9F2jHS9sdR8wNt5CZ_t" +
        "OFfP5Wx8KKXiVLXyFw7DlxKgW_iI4Nv3Lep9i6FUAsmIocnWKXFcIQqKXZYQNe0l" +
        "byQghDkOWCU0Egomu-hArpb_qCudyB-4e2Bh3UlR3wdMryUuqicv1LfabVfjSkEx" +
        "T5vBJFIQMQutsBT3TGFx-4oRMc66MxjSZ-xmxvJzpCkGgMhdvkPt3U24-iAjhi9g" +
        "fLHHEX54RBZS7gOEJeozr5zKjqzKemJ4S2Gmkvx9jnda4AJfixrIdu8IpTs1KtDF" +
        "72wmm6wDRU8AMHUa1egww9MGLDu1-Et7ODIqG6jSri9lbHVoYLN8ovQzUVCC2k6H" +
        "fr0-Vw6y4GGP3ADmK279YqDd1x-wVg1mwfYIW78q2bdJQrldaoOpuULiZS6FWQcY" +
        "7YwEKjOFY7JWDkZVlzYv3hpSFPl1jJwUjbGIA4AJt3lHLCG42A1pUX8hq8hgIS62" +
        "AWybNXipUAKL2gmYVDREjaz_YDs5nAJJOI89ouFMdWduwySjVA8_EnyhvqeAfIfT" +
        "kz6kbSQx44UI-VZiN1SXkhv0y3HdY577Zx3J9LfNKCSxycDB144PoDxhvbMVrPGF" +
        "75aL7cwHQOB2qBHK6r6KYky71f7QxACllYSa3-a-Sq-Y-7-_4Z1rA7ZdnyGMysaS" +
        "Yi4uYEYOafe9t1yLNTO4JirOWtmjC86xrN-jt0jWKaY2BMkPFeaKfwK9kgUwFgIi" +
        "tH1YATH8AGtZJOulm-eLpaibr5uxu7HUUT4_YNoqsLOfTKJ7eG1zEAzeWbw_lZI3" +
        "YMNhzLpYhr9_4Wzb1DuLxYamqFfBcxFRts2nuNKhYA8aK37xN-PQJTV6zTE3Svsl" +
        "7UbmyQVJQUA_Yd-R2JTJnUrs_B10IKBmQLDw9pB472ZXYKreNc2EKelNpeUg7dnS" +
        "J2D6nkY-K49bon9Uxck30LUWvDwbGP1AuFeOUrzH49BlO2TK1tHRqayDgjJtdtx5" +
        "6XJEFZUxOR25UwwfSDWfjiTZeMVquGFrwAvT3Jt9PivDCjA1yQ3PD0P8DSB0JQmO" +
        "wiTp0czbXzflVdqoVtfnMLYCusecMs8HhYsMDmBBpZeEPMseu3-FhkiMxrPC6yPg" +
        "SKI5xOoLTwZXBRmoh599tUYiYFC18aPOx-tie-tDhPCDqOORHiJ5_oExvQUYF56d" +
        "K-ZrlX5c4aaNag0v1wyrwsz29luqelydbU0aMmJbzWhA38Qw99NznxeFDGHocvD5" +
        "aM5ek7fzGsX_4pqjilYjo0WnIvNaXMKHeE5a6adJfugF9yf9nRArc9pZsWQNkGE_" +
        "dXcfFD6kAeB2Y9tmHxEhCLGjopNAhz_11K1yCLyxzq33_4NYuqD5FaixcHFZGdXW" +
        "lTUDKoD8wcz_JBZl7naAVfTYSVZh2vw9PvrOQFlUz6rZcc3HxfSHFAdsSsTbvMh-" +
        "XUVdIgcWwhaf-KuKZS28PZwD-2AKcHp3BQ70lXgjs0lKuhUfc0oWzVWoQTuKEGKF" +
        "e71zamX2r5oSplnezgxpJrLfWk9CfPkLgB40iwz7APEP1UdHedyowNEOQvB_Wuu5" +
        "tVIuZJLImmZWR9mO2UcG8I2pEYoTYZe5ZZ4HN6GXBnFwboGwKVuul0uTYoqHFYO-" +
        "kYKRQzKIfQnScNuNR3SbZDDjT3OEGVTN6jGS_UKhEoE",
    });

    describe("name", () => {
      it('should have "ML-DSA-65" as its value.', () => {
        expect(backend.name).toBe<DigitalSignatureAlgorithm>("ML-DSA-65");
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
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "AKP" JSON Web Keys.');
        await expect(backend.sign(message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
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
        expect(signature).toHaveLength(3309);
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
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "AKP" JSON Web Keys.');
        await expect(backend.verify(signature, message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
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

  describe("ML-DSA-87", () => {
    const backend = new MLDSADigitalSignatureBackend("ML-DSA-87");

    const publicJsonWebKey = new JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>({
      alg: "ML-DSA-87",
      kty: "AKP",
      pub:
        "Jktmn0V2ZCHnzDBeO7mKGGXNQZ84jj-vJEbj1DXSriFaPmYBwkh4_VdyUq0hU8FN" +
        "FwTQKn8MoiRrvXbubfBSdmhdc9XAy9VLESwjOlSGDTK-1oQ-a_B0MR99DDDn0LDi" +
        "2tmH9GElmtybGFjcYdl1FWWUK34iHS0DU8wzygVEtk2yLvtVZZ1X_Xx18Zrsmku3" +
        "ZlVZjHwDCKSwgmXBdFwXmkot2LS9WmHw3iFpLyvl_md0op82FbVq3cxsIQoZ7s9a" +
        "1hssok5oGUVuNRR6wVPml32PJitWnsIRxqgBpBjz60yvFqeXWtxRhPUUYP_yUiTc" +
        "oDCG_cyVNKxABIRaD57WEDcsXIvyMiQ7P1C0zJ5SuiVIDVxe3WHKT4PKsJQky_z0" +
        "anhWp1Z9bIdvX_d510oob-y2ydNMI6PQlu8KU9R0y46Jfzmmi5fFrZltvE0ALQJ_" +
        "1jSWJ0NraU50WJ5aHV9GOzJ7Htva6-7G1GZUVSQFPAY5Q9lUS36mgUSabXSCq4Uf" +
        "6rZBvkIo29xE22mD4Wnz4Y-hy-kY92S4mYyCeZOu081gvShNL3Y1LyMiZx2mA8cy" +
        "EEGosAaAq2mn2eMcuNhYO6gGbd1IfXOK4mhfrDr5Xq8-_O-q5uJkmKuTqb7rsb59" +
        "kNCkS4nzVDcCHqguxFGnxrAYwpa-UAI0OV9aLglTrMiWoUQWCkqZnD3LBjbHI9Tb" +
        "AnVCkDF9c5eyz9a6pnugAZulvI_V5Pe48xyOnJnEk5RvOhPAMudph-JkvcNo-TX9" +
        "9yYKI2dOVfCgb--pRcga_bP8cMDfbhk7KDZz3ggtOTptio2PsUl4Y2NNFeNC_OyU" +
        "WiMV2VxU-3XIeGHYbw3tNzRXWqqcCIscfsKEuSpWKtv16xNHxifo6Z5lk-iDcX5J" +
        "ahpcVSLZgbDh9zyN_ZBOemJMvnDyhaO52uwsUCa9bg-DCEpSGJd1RReIbJCNonM1" +
        "IkwlAaRkHfiXFpBhjbXfLJyD3pyu14362tB47lLhdeFJBWnEWKSS3k9stVAmRsDn" +
        "zDNpUL4RR5QXP4vZR1Ru6Sg3_0IuyEU7L7MPgH-h6PSvdZEoD7gLI9vpcVMwShTB" +
        "-0wwxvnSpFh37ly6WC2YxzaKzNJwXe_cLsz8P9kDqX1QuMCqI3Uo1t3FU5hSchxu" +
        "5oUZf4INtRj-JneJHB8IpLZ_BpCOE_uxDqxWQtueI79NiHg2As_YfYp-T1ESQo15" +
        "8Ei2TSCKdld6nI4gK2vqiE2epzPA-BgwBIvl76xTlZZkHapC7XO4dA3m7ngRsesy" +
        "sQKePXqTUSbFmKUd18gvrssPZmZKxI3rxps1SoyXHeuLal-uxeQmMNXqYlUTt-rI" +
        "AqYtBAIx0-BuHkB3Ggjjt0v_85F9wtD6lW-fjCb_OWEW9YCZO55NWDEx3rh0ga5n" +
        "ZDaduH0hLffGs2EEeWj2_yy0Ov8aNOtvTqROt3dBZGLvAS-vQfrU3VCITaJWlER9" +
        "ByEZkLwQ7H989UmA6eyhZjsXVDrwDRC8LlN2xBBSodrTrZ9lS_dgMvkQDI4cZ3WH" +
        "CgSAJ1Rj1CGrwZn3Mg8SVSCfRebUMQFtPBmk0jOoL29uVistXpi3mTWjnYquVuXl" +
        "OC6DAoPp1wuB2Xk0CSMIqbQH4jXpjZtdh1nA5JxsZaoiQr2ipHm-PGoNmnp0ixct" +
        "XcwEY5PA-G1hqKo_KL2DOoJ75KHuAkgm592fmM9bVoRfVswCI12gJQkxrn2wJ339" +
        "wKmvfuaO44_mNWiMr_ixl2k9zwJELwkb9asOzQloPWnX4CzCbrbMbjqFCFOAaSIB" +
        "FBD9mUgTnqENA3cIN7AjXK8Xs1EDX5EkjE46Vw2UT6b0jTfyLGjr9tBipdRjhVzX" +
        "Gu3ljKOay_-N7tDJ5O6NEDvmJt26UNa5f1v8bKC1WGlwtqm7kw_M0qCfXAxmW-o8" +
        "gBh6F0j_trARV5aCTQjlKZuEtAqdrqJINWAYfJKxl54C4A7lWkhEewCt1tbTQ2nO" +
        "KGl10vp1c3TOoGl1GgHVyn46G5jAjLRrORCACPLG0sQjUmCvJ1WdprxfNwH6Doh9" +
        "UH5GfPjMTtlD7AdcangqudcFqrLOpjAaJNjq2dNVsmLMWZpjjCiNryeuCphvPRdG" +
        "s33_aiIu5vuOQ_zkSItHkf9J4HYnCx0ZUbaiuQJl1TC5cya694LuJ22qYd87lHwg" +
        "uVVXADF8hHFLsgfHOU2PAUKP60r-2AB7vSV3KR-5OlErVybYYCcMRS33Cht9aax6" +
        "U0-EYtvLfPrwkQOEpXqnhBh6GR_0nrlXAhHqgphvh4U0RHvG7hYBxIe-hS5fbCTu" +
        "iusVO-G2CoDSnZS-XAsLfGcO4c7cA_fR6gMDexeJogFGdM1-5nMT_I31bGZ1Ll3a" +
        "RAEwFR1HXjlOxu8zySwBGYbCGQP3IAdCKEVek8rtKxm00KrlY3HpoKpNKj8lFF_v" +
        "jmLGeC5F7FlIfNJIELWFSaAweX-KEko2-EIk2BRBDd06ZD_2wC4f81_Rd77G9drv" +
        "djiOakswLBuBcjkT4bzqVCs5Ma0F0OkLyY4oZfD2_kNLpoCBy_hL_kAoy_ys-03x" +
        "u8YtIpztHZAm8Urhu7Rx4qR2WstOJLwaJ61wzKiQ3QpKj_zJ9Wq3iYpinidJo-g5" +
        "2LwCY2K64Q_9TMN3iyBbOcG6v2J1-_qIExwvfmF4DfH-wHdUM9zgjz-eWwtlhCkO" +
        "4JY3s4Osjvp1adlQCJDUgVOijjfFgqypcwVJHTJfHR-pQ-qic4uGCYHKvbk_YoT5" +
        "kr_rmekkhF9m_XtcTCfbnQFc7gaNbpfapiJlBnhPFHdGG4WGM0PH_titiF1dk1tH" +
        "NQqh9Zrvg5vqMO9OB5wbqWENChCNvq0iV30pyqKWy3kiIl-W5IzLfguFmHLYqKTR" +
        "fCUfYvFPoOQ4GU052ouH34ET5GvEOcKEM6w2uI42MKpthS4rQl84WWKb17aWIq6M" +
        "ieJZ5TlMWbgx17bwGhzctv9FEsQ5eIqgp6z5zjbpI5plpww3Lr-y-hGlxrEWhXNk" +
        "OM5k5_-vNERMjoko6ofcYZo6ubP2tcjHyN5w0k2DjsxPYSlNuI1MdjZvy3rQJ-Dn" +
        "Xbew3CavxRC2FiXyvk5omz3TPDtsIKHw-ou3CtrNGXFZTNorZRLYfWUiHzszNwNM" +
        "Hh_A71C2T80UWRqCeIcsPjcwLGMKRShDuyBFA7Rsf8TXTSOshx6T2t65ALkcXuus" +
        "RRznvXqYTMAx_-j3annbHDZ74KHV6drnHFgfs8NGtkaaYfgVdmE1zIjRjY4nI2ye" +
        "dD3_oD1mWfw0j6zdJYVOH47UQ3clU4Y4OLggz2Z5N-pkWcFWGnTYVdd3Q3vdytPy" +
        "YOtkKIMB9668jpXz58GN9KZNdooROS9zfOKw9Xc8JkkWuuLVpETcnRheTZEERxz_" +
        "dNhOVlk-Wwqk8RnqT7unwNjFgwWbmRnYP74i7D7j4BpIHLCSKWbiodgAZyrm5LIM",
    });

    const privateJsonWebKey = new JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>({
      ...publicJsonWebKey.parameters,
      priv: "_KMDXcXkWSIsyy1YHRVxxpuCWmpPLf_M0fTuOnLCHLo",
    });

    let signature!: Buffer;

    const wrongAlgJsonWebKey = new JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>({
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
    });

    const wrongJsonWebKey = new JsonWebKey<AlgorithmKeyPairJsonWebKeyParameters>({
      alg: "ML-DSA-87",
      kty: "AKP",
      pub:
        "yrWQl5d4gpxW1x6EGwoD88hfoKMpEhIntGjIyRDBqQcw9iOuryUggNpZvjU6Kc5Q" +
        "gnY3q9vnhCNGnY8Q8KGya0PGvH8TfGQEDWaslkWVi5XSNoOmFwoWwq6MiCGTn90e" +
        "kkgMjTtMY_eBYNTs6fw38YfwCMJnliWOFbNNzCAZ1L_IS3cSuWYPeylE8MGVCmeq" +
        "Z-f6dSk9-1WELDRv228AV7RpHad774c3FmJsbwduK6O3nxFaWl6FPik_agc-RYQF" +
        "fcD_H_wYQsZY9uoxwnEX3QVAQTD7FKwhlmMqEX7I4kAYs7HF7LtUHdDeAW9Wu-u_" +
        "Nsis0In57mSkeNZOflDlN_gG8iohHOOFue7b8MajG-6AY0U9jhDFwIpS-oaGFKEW" +
        "g6sHUIKXrki5ddMLWMJdXFxqJnh5rmoY-9aEeYTlN-jLmbKwxJhpO6DXAvQNcvmA" +
        "KXe3R4a80gCJM5Iu6ILf2dcWeV3a0B9mhRcE5442NAfBaLIbRX0cyV-3tQ9OnBHH" +
        "573pY4mHnkaVeCpS-6fXoc8QIoj8RVx0dCXli0Te1jhf8kwzvLVtvWZwCFk3L5AZ" +
        "k0eDJYwhK0GfyhN9LlUN2kc6_T-7jmovJB-Yve5oHe_0tHT8d-3-aG-80TBRevJp" +
        "fz6YtIFQ4BuNKO6qWE8kNEwfR5sbWJCcaI8l5xfw2GltoEsIJ1WXjfvs--fuB5qt" +
        "0ISQESZtQvq7mi8n8FVq0gbTrVxHI1sKdFc4fWlOMmfW5HLSw9Gj2ImuHwNgA7FM" +
        "-e1HTlgx1Zh_ituCKbxKQO60OTLwczJdXH531ZnxGWhaYDC6Wpd7xb9Wy7MTdJE2" +
        "uVe4yh5MsntDBDE9xsw7bxa3880nXpAePJ0pTkvbSQWw0vDxmupVEMId-dg454ek" +
        "IaKEQiMMxMyYh7zPEdKpvHFRJqPq72VGgDY-0KZgHadv7A9jdUj9o06DQz2K3zYz" +
        "cwsbPt91mjzVGDFx9XqGFZwK9IHX6YGb_nrRywiAp9hbrjujudJPP_Fz7OvmO1cx" +
        "xa0EaGCgJUGiFOgycsDe2P-y97LtfY9OkdTK9F-ge5it5ydJb2WHUPawwaro-RdN" +
        "9gco9WulGaNAEnbqCZLa05EJr2F58xpgG8H-sJ2X2r3NCT1cVPpEJUOfv2_-GmVG" +
        "x60dMnLctpTYJf47pA34Xua9Cq3svDxJ0IsxvQuV0nyYzNEEgPIhum92gar6ga0e" +
        "hT-0DKjmpTBQb53z-wCAXf9d7_HzDtv1mLr6DnlZI_I9uYFRvBwuZHoG2118ge9N" +
        "7UVuypU_Vdl3v-AU4zfi7ZCz4zmNyi8GtlbGwg671YEUcXR-B4ACVbvWHYqdNtL6" +
        "Zizj27DXZKPWEGXmFRyCv0s3CM1LhrxzPydtlyine5Hqy1RCHacoQZ6g83fPiKCD" +
        "iHZki2kJ-ORiEzXWoK2-7eddu7RYssMkv-wRj4QIEeVKqfwNZ4Nojz0ZXwuFqEdW" +
        "CZz4QMGwik5y2dbnkS7kBaO1belEbalwtwOGfpveCedQHqXVQGDS69Eqa1ApvGjy" +
        "xD7ALYGgccQ6lDHx4c2lFeqma5Kq-a_QyInvkjY-5tWkgWmc-aZov9BuDMJgfUhY" +
        "tcjBreWbdFPEHm68thBh3YpkX5ykxyOuMGXZ2ePsULsIRr7g0feoT8rYW-10pg-X" +
        "xUtaPH0_X7toQ3IlHkQk-nWFix3TR55cPJ00o1T-yuXNhahHYoNB5CNStUT4GieH" +
        "7h0Zf-bhIc41n8jaitsClBTe3-Vog0uHh9kHk4QLD_hy8I4btRZu97nujIDg2PhY" +
        "6SBIwJeIojxgSh8NQsozeoaSpz7JlZ9raDl2dZzz4rlyiE6QIfyf6DwR-t7CMINB" +
        "-G6Pn48EFgIDXAkZBSNycyyEFkyaAeny4Fjdb_yVEt4DzcsHWwWZVfDVZ6-VYIp6" +
        "AtK1RZkDq-6eHEIP3xeEhKcEZuIJ_zQpRjYo_lSBVYCxkZNbqfQhVHM_H98RWbiH" +
        "bblQe9eJE1y2ubgBcNzuUVwbvU7Ay4eyaNFOlvuziOXmtPOV7VvwxESvmHPEsM9d" +
        "Wk6ymcg_NFxkJsOpGF3bnG9mgtczsLTUVX3ik2lQpRfd_2LyPOEL2gZsLssyLDwh" +
        "dN-DSTI6luyNRNZDkix-IfwVHOuSAdKDEWExo8zaDRrdVttOcYgOz3SFy_sP0Pff" +
        "c_F7yRjAWUARQD693wq7cr-PYgduhY7sCRMv9cW2158jpcjxR1x8pF_fXpl-SCBF" +
        "7n-0aJGXEDzuvWSyq7KboXo8xiWyfQLriw_oaQO_ClhFmmeVtisOrYvuwWnMNGS6" +
        "iGIsQc-Lh7dIandYJeNzt6f5NgO2bRqqYzIvOFrEWWT6Rau-3csSEzQnc8bcHE-h" +
        "1p24pLE8TiHBMGU-x3EbGEXYjR0ggwKF9X3FDIG_AjnAh_ol48rcoxizhIHvinph" +
        "U1zo0etPyULBnghPFB6EUpFzljzivZ9UJBYmuJq7hFgAJQAiRSMU7kmRS70syWef" +
        "ZwUwSV76DwHWf7aaSWxlb0jFjDBKcEOp5TaZYBLK4xUDKDdnzcyGuHb-QJsb54AM" +
        "Z6Q1-7AergZNTYquS3NrkO4CaTrsjHCZaMvKJOi0yjG2FgqTtRIomX0031F0-zV-" +
        "IaWTCKug9UgGBudW3S9HtbAMFtmx1OOJfOUTOND9upzJIB_PjHYfkk0vadfONA-i" +
        "83eKPRDToQnmDpoHmR2fa5T8zydtJnooDVDUG4wnfZABKrtzAN0UPkOci9HWegg3" +
        "XK-kS6_cDl1ZRLi1Vb9lDrtPKS8tm25d4QfSD5fKHxBX87VcHDNL5gprGhN-ryzV" +
        "kFxB2LnO5Th9qL4Dvo7wFbBws45ZSNWYaTinNVyCI71NFxrYH8uNBnkNwZuUHBcH" +
        "PM7TVl4AfBs0XENR-k_1ihwbZ_GA631SeWMX4flLyB7rADfp6UAr6wnDKQeKYND5" +
        "IaY8a100DjIWQte-Se2SwgPo1TWc1FfwmazFPpsnvzX7amXIJXg8rzw3FKP_Tj90" +
        "Z7NMfaUiYqhnBWGSK2zD70ZcKpdGnXqv7aSlfaRQoU4bYVUHH4Hdc65jdO6tJVX5" +
        "ca5_bkxZ7MQSJNzr3FX2Or5Dw8FpRjhFAt-w3B-HlL-kDVNN8TazHUH1bPt4EG-Q" +
        "Y4MVeo0TAeE8EjcsaOqWBCZTmKvGG_4GdqWb8vyk5OAO8wcQronNQo5Sb3b_rcvs" +
        "RLhWycsB2FzuRPi2ncUwjmmQy9X8GaGGX1peFtt7MUxq2hu5Uim3i_UiIxi7-XxB" +
        "jWRz2BeDXVkQWkobfoFXLvKHOkGz_wwJrIKhxX_Tkc5MSInGPblN8zIE7nryXW7D" +
        "9vRv6m4KYbn_8aNqWfirTOikFIgj-dpc6_I0cKqCpUEspO5KXqJ2dIdmWpX7NiQb" +
        "KBLYgxQIaqEpa_K5coJM7c2NW2pfq0eb6seSjbkV2kaCALDlS06QjXDbLSZXZegC",
    });

    describe("name", () => {
      it('should have "ML-DSA-87" as its value.', () => {
        expect(backend.name).toBe<DigitalSignatureAlgorithm>("ML-DSA-87");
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
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "AKP" JSON Web Keys.');
        await expect(backend.sign(message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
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
        expect(signature).toHaveLength(4627);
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
        const error = new InvalidJsonWebKeyError('The Digital Signature Algorithm only accepts "AKP" JSON Web Keys.');
        await expect(backend.verify(signature, message, wrongKtyJsonWebKey as any)).rejects.toThrow(error);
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
