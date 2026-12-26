import { Buffer } from "node:buffer";
import { URL } from "node:url";

import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { InvalidJsonWebKeyError, InvalidJsonWebTokenClaimsError } from "@avarin/jose/errors";
import type {
  DigitalSignatureAlgorithm,
  EllipticCurveJsonWebKeyParameters,
  KeyType,
  RsaJsonWebKeyParameters,
} from "@avarin/jose/jwa";
import { jwe } from "@avarin/jose/jwe";
import { JsonWebKey, jwk } from "@avarin/jose/jwk";
import { JsonWebKeySet } from "@avarin/jose/jwks";
import { JsonWebSignatureHeader } from "@avarin/jose/jws";
import { jwt } from "@avarin/jose/jwt";
import type { SignedJsonWebToken, SignedJsonWebTokenParameters } from "@avarin/jose/jwt";
import { createMock } from "@golevelup/ts-vitest";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import type { IdTokenClaimsParameters } from "../../claims/id-token/id-token.claims.parameters.ts";
import { IdTokenClaims } from "../../claims/id-token/id-token.claims.ts";
import type { UserinfoClaimsParameters } from "../../claims/userinfo/userinfo.claims.parameters.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import type { AccessToken } from "../../entities/access-token.ts";
import type { AuthorizationCode } from "../../entities/authorization-code.ts";
import type { Client } from "../../entities/client.ts";
import type { Consent } from "../../entities/consent.ts";
import type { Login } from "../../entities/login.ts";
import type { User } from "../../entities/user.ts";
import { Logger } from "../../loggers/logger.ts";
import { Settings } from "../../settings/settings.ts";
import { SubjectType } from "../../subject-types/subject-type.ts";
import type { GenerateIdTokenOptions } from "./generate-id-token.options.ts";
import { IdTokenHandler } from "./id-token.handler.ts";

const jwkGenerationOptions: [KeyType, DigitalSignatureAlgorithm, NodeJS.Dict<unknown>][] = [
  ["AKP", "ML-DSA-44", { algorithm: "ML-DSA-44" }],
  ["AKP", "ML-DSA-65", { algorithm: "ML-DSA-65" }],
  ["AKP", "ML-DSA-87", { algorithm: "ML-DSA-87" }],
  ["EC", "ES256", { curve: "P-256" }],
  ["EC", "ES384", { curve: "P-384" }],
  ["EC", "ES512", { curve: "P-521" }],
  ["EC", "ES256K", { curve: "secp256k1" }],
  ["OKP", "Ed25519", { curve: "Ed25519" }],
  ["OKP", "EdDSA", { curve: "Ed25519" }],
  ["OKP", "Ed448", { curve: "Ed448" }],
  ["OKP", "EdDSA", { curve: "Ed448" }],
  ["RSA", "PS256", { modulus: 2048 }],
  ["RSA", "PS384", { modulus: 2048 }],
  ["RSA", "PS512", { modulus: 2048 }],
  ["RSA", "RS256", { modulus: 2048 }],
  ["RSA", "RS384", { modulus: 2048 }],
  ["RSA", "RS512", { modulus: 2048 }],
  ["oct", "HS256", { length: 256 }],
  ["oct", "HS384", { length: 384 }],
  ["oct", "HS512", { length: 512 }],
];

describe("ID Token Handler", () => {
  let handler: IdTokenHandler;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();
  const dataAccessMock = createMock<DataAccess>();

  const settingsMock = createMock<Settings>({
    idTokenContentEncryptionAlgorithms: ["A128CBC-HS256"],
    idTokenKeyWrapAlgorithms: ["RSA-OAEP"],
    idTokenSignatureAlgorithms: ["ES256", "RS256"],
    issuer: new URL("https://provider.example.com"),
  });

  const subjectTypeMock = createMock<SubjectType>({ name: "public" });

  const ellipticCurveSignJsonWebKey = new JsonWebKey<EllipticCurveJsonWebKeyParameters>({
    alg: "ES256",
    crv: "P-256",
    d: "bwVX6Vx-TOfGKYOPAcu2xhaj3JUzs-McsC-suaHnFBo",
    kid: "ec-sign-key",
    kty: "EC",
    use: "sig",
    x: "4c_cS6IT6jaVQeobt_6BDCTmzBaBOTmmiSCpjd5a6Og",
    y: "mnrPnCFTDkGdEwilabaqM7DzwlAFgetZTmP9ycHPxF8",
  });

  const rsaSignJsonWebKey = new JsonWebKey<RsaJsonWebKeyParameters>({
    alg: "RS256",
    d:
      "cc2YrWia9LGRad0SMe0PrlmeeHSyRe5-u--QJcP4uF_5LYYzXIsjDJ9_iYh0S_YY" +
      "e6bLjqHOSp44OHvJqoXMX5j3-ECKnNjnUHMtRB2awXGBqBOhB8TqoQXgmXDi1jx_" +
      "6Fu8xH-vaSfpwrsN-0QzIcYHil6b8hwE0f0r6istBmL7iayJbnONp7na9ow2fUQl" +
      "nr41vsHZa4knTZ2E2kq5ntgaXlF6AIdc4DD_BZpf2alEbhQMX9T168ZsSyAs7wKS" +
      "d3ivhHRQayXEapUfZ_ykvnF4-DoVI1iRoowgZ-dlnv4Ff3YrKQ3Zv3uHJcF1BtWQ" +
      "VipOIHx4GyIc4bmTSA5PEQ",
    dp:
      "vqtDX-2DjgtZY_3Y-eiJMRBjmVgfiZ4r1RWjrCddWEVrauafPVKULy6F09s6tqnq" +
      "rqvBgjZk0ROtgCCHZB0NNRNqkdlJWUP1vWdDsf8FyjBfU_J2OlmSOOydV_zjVbX_" +
      "-vumYUsN2M5b3Vk1nmiLgplryhLq_JDzghnnqG6CN-0",
    dq:
      "tKczxBhSwbcpu5i70fLH1iJ5BNAkSyTbdSCNYQYAqKee2Elo76lbhixmuP6upIdb" +
      "SHO9mZd8qov0MXTV1lEOrNc2KbH5HTkb1wRZ1dwlReDFdKUxxjYBtb9zpM93_XVx" +
      "btSgPPbnBBL-S_OCPVtyzS_f-49hGoF52KHGns3v0hE",
    e: "AQAB",
    kid: "rsa-sign-key",
    kty: "RSA",
    n:
      "xjpFydzTbByzL5jhEa2yQO63dpS9d9SKaN107AR69skKiTR4uK1c4SzDt4YcurDB" +
      "yhgKNzeBo6Vq3IRrkrltp97LKWfeZdM-leGt8-UTZEWqrNf3UGOEj8kI6lbjiG-S" +
      "n_yNHcVA9qBV22norZkgXctHLeFbY6TmpD-I8_UiplZUHoc9KlYc7crCQRa-O7tK" +
      "FDULNTMjjifc0dmuYP7ZcYAZXmRmoOpQuDr8s7OZY7TAqN0btMfA7RpUCWLT6TMR" +
      "QPX8GcyTxfbkOrSTFueKMHVNdXDtl068XXJ9mkjORiEmwlzqSBoxdeLWcNf_u20S" +
      "5JG5iK0nsm1uZYu-02XN-w",
    p:
      "-ZFuDg38cG-e5L6h1Jbn8ngifWgHx8m1gybkY7yEpU1V02fvQAMI1XG-1WpZm2xj" +
      "j218wNCj0BCEdmdBqZMk5RlzLagtfzQ3rPO-ucYPZ_SDmy8Udzr-sZLCqMFyLtxk" +
      "gMfGo4QZ6UJWYpTCCmZ92nS_pa4ePrQdlpnS4DLv_SM",
    q:
      "y1YdZtsbYfCOdsYBZrDpcvubwMN2fKRAzETYW5sqYv8XkxHG1J1zHH-zWJBQfZhT" +
      "biHPgHvoaFykEm9xhuA77RFGRXxFUrGBtfqIx_OG-kRWudmH83EyMzMoKQaW98RX" +
      "WqRO1JDlcs4_vzf_KN63zQKv5i4UdiiObQkZCYIOVUk",
    qi:
      "C4q9uIi-1fYhE0NTWVNzdhSi7fA3uznTWaW1X5LWBF4gBOcWvMMTfOZEaPjtY2WP" +
      "XaTWU4bdVN0GgktVLUDPLrSj533W1cOQZb_mm_7BFNrleelruT87bZhWPYQ979kl" +
      "6590ySgbH81pEM8FQW1JBATz0MYtUNZAt8N360vayE4",
    use: "sig",
  });

  const rsaKeyUnwrapJsonWebKey = new JsonWebKey<RsaJsonWebKeyParameters>({
    alg: "RSA-OAEP",
    d:
      "XI15UDD02xSi-dyINIs7a5m-PJm-xB71S3mqjAwuCJXFPmF-kWrjIUZcne9aDIGV" +
      "d01tmKKChnZ-iyY5oOgGx8j6deVFf4t8q1D13pID50JhhVCkZAY3bVMRpUhK1yJ3" +
      "AlYwxoi9oXdS5suwaRfimpqO4EMkGWpfTnWjW22NaPoxGDqE9g0KnQlViYGIknBT" +
      "1fHsPGQe_KYqk5mqHDu9SjNf4iVTtM_h6edOGpiwjh5pEkTbZ2MXmSwxZFLbjET5" +
      "Aehlsd09q0k9YAgJS9j9aeOht6ryxUdqkQHK_1RKl2QACELxe4b-7xjn_q7qXZiQ" +
      "wE7uim6LTnZGYKWRGmEXGQ",
    dp:
      "2aJP1fDGYOaq5SH2kxmkAi9kYcipK2UaXfB0Co2M9td4InSjCfnAEL2Ry0_sYkhm" +
      "f5-lQ9rt3by5aaUyuliubdj0hNbCrSBXHUD11I-z_HkkKVvrvtvcZ9-6VKyV5pBm" +
      "M0bY6pPOZsuO3dE5xoegmAyo2LPemIoqT_r-mnwq4NE",
    dq:
      "M5XcxrbWnUkcku3gWt11m6tUdHyeIDMyzsItXperUXhuWvaUsboyeTTPrtgJZg3R" +
      "x4jXkxnxs1YjStdva23C2YQfyzsqtPvUIXodO9OZDGN1BVeePoOaT5nAb2aiNkmU" +
      "RUAmHWjIsZ7iPh5Qg0_ygRUaavCXQaKVsTmzL7eOSg8",
    e: "AQAB",
    kid: "rsa-keyunwrap-key",
    kty: "RSA",
    n:
      "zyfamCy0FswfsGY03GgYFecW92-hNP5P1hgoO53Dnl-sYhFzW-f_F5auPgOTZJkt" +
      "bp7BP12v7mILVioxHpNg259f0WozVmBkx3FKD_j1D32hgvMzt2c8tj5sxmVk1SYU" +
      "2-6y08uheOcHXfZHkYaZu5iVQCJzXnfUU7-4PyHvQwOx29uYWq6KvtwH-CHj0J2x" +
      "SRcBVM12WXzFJkwEriodrnQoE3ykNaCnFShqtLjMiFuPiP-ckd378vGEY4rZaU7-" +
      "dNF2pVyswFnPxYbV0ul9eRqg9ajiR7iYaFYyMru41W1xsGarLxdNRIu42r86E2hP" +
      "qkYR6wTFRIYeuzhwv0Xtlw",
    p:
      "8dZanZEFWKGFhlP2nI7I2PmzLSw-WUCshqzRDnGZoglamMH_JKoFg8L_36TYlpZp" +
      "9n6lLwtWIQ1JiAl_tQs-2q1FDKU38yo3vYCXNz7CQFmXv-X6ghhE-szwJCTRyUif" +
      "IAMb1FYw9LbZyFqYY4cD07bE7inJy90u8tYW9aNTTOk",
    q:
      "20mMvMKAF-gentFxtQIu4NCPuvDZiijMeUyzaehaWbJAlWUAuBktNKSJne0KgzM5" +
      "SxTslneJVBGUHd4yS1-REPhM52QC28sU5OvWMACcwFx69QBgAzgFw-yKG1ECdMvi" +
      "0nWWHm90bLkLW56J8tK_iioAobd48DS5-S6NABho1n8",
    qi:
      "Rph0Jz5hK97-Ow-BNBdAW9kJbYDm8FZxwpVy3w7fd4N-IPvwObKUM1OU46Gk2Rh0" +
      "mgzSOfTsh-piki3WeCL1XDjL_1VZGQWSGcNdWc6QeqEwQBA4wU4u3Oh1HSgB_ZAa" +
      "dKAIX12ZOURDRKtzNVTsv0kCBVLIgx7Y_6F923Iv8tg",
    use: "enc",
  });

  const clientRsaKeyWrapJsonWebKey = new JsonWebKey<RsaJsonWebKeyParameters>({
    alg: "RSA-OAEP",
    d:
      "VFCWOqXr8nvZNyaaJLXdnNPXZKRaWCjkU5Q2egQQpTBMwhprMzWzpR8Sxq1OPThh" +
      "_J6MUD8Z35wky9b8eEO0pwNS8xlh1lOFRRBoNqDIKVOku0aZb-rynq8cxjDTLZQ6" +
      "Fz7jSjR1Klop-YKaUHc9GsEofQqYruPhzSA-QgajZGPbE_0ZaVDJHfyd7UUBUKun" +
      "FMScbflYAAOYJqVIVwaYR5zWEEceUjNnTNo_CVSj-VvXLO5VZfCUAVLgW4dpf1Sr" +
      "tZjSt34YLsRarSb127reG_DUwg9Ch-KyvjT1SkHgUWRVGcyly7uvVGRSDwsXypdr" +
      "NinPA4jlhoNdizK2zF2CWQ",
    dp:
      "w0kZbV63cVRvVX6yk3C8cMxo2qCM4Y8nsq1lmMSYhG4EcL6FWbX5h9yuvngs4iLE" +
      "Fk6eALoUS4vIWEwcL4txw9LsWH_zKI-hwoReoP77cOdSL4AVcraHawlkpyd2TWjE" +
      "5evgbhWtOxnZee3cXJBkAi64Ik6jZxbvk-RR3pEhnCs",
    dq:
      "o_8V14SezckO6CNLKs_btPdFiO9_kC1DsuUTd2LAfIIVeMZ7jn1Gus_Ff7B7IVx3" +
      "p5KuBGOVF8L-qifLb6nQnLysgHDh132NDioZkhH7mI7hPG-PYE_odApKdnqECHWw" +
      "0J-F0JWnUd6D2B_1TvF9mXA2Qx-iGYn8OVV1Bsmp6qU",
    e: "AQAB",
    kid: "rsa-keywrap-key",
    kty: "RSA",
    n:
      "sXchDaQebHnPiGvyDOAT4saGEUetSyo9MKLOoWFsueri23bOdgWp4Dy1WlUzewbg" +
      "BHod5pcM9H95GQRV3JDXboIRROSBigeC5yjU1hGzHHyXss8UDprecbAYxknTcQkh" +
      "slANGRUZmdTOQ5qTRsLAt6BTYuyvVRdhS8exSZEy_c4gs_7svlJJQ4H9_NxsiIoL" +
      "wAEk7-Q3UXERGYw_75IDrGA84-lA_-Ct4eTlXHBIY2EaV7t7LjJaynVJCpkv4LKj" +
      "TTAumiGUIuQhrNhZLuF_RJLqHpM2kgWFLU7-VTdL1VbC2tejvcI2BlMkEpk1BzBZ" +
      "I0KQB0GaDWFLN-aEAw3vRw",
    p:
      "9gY2w6I6S6L0juEKsbeDAwpd9WMfgqFoeA9vEyEUuk4kLwBKcoe1x4HG68ik918h" +
      "dDSE9vDQSccA3xXHOAFOPJ8R9EeIAbTi1VwBYnbTp87X-xcPWlEPkrdoUKW60tgs" +
      "1aNd_Nnc9LEVVPMS390zbFxt8TN_biaBgelNgbC95sM",
    q:
      "uKlCKvKv_ZJMVcdIs5vVSU_6cPtYI1ljWytExV_skstvRSNi9r66jdd9-yBhVfuG" +
      "4shsp2j7rGnIio901RBeHo6TPKWVVykPu1iYhQXw1jIABfw-MVsN-3bQ76WLdt2S" +
      "DxsHs7q7zPyUyHXmps7ycZ5c72wGkUwNOjYelmkiNS0",
    qi:
      "eNho5yRBEBxhGBtQRww9QirZsB66TrfFReG_CcteI1aCneT0ELGhYlRlCtUkTRcl" +
      "IfuEPmNsNDPbLoLqqCVznFbvdB7x-Tl-m0l_eFTj2KiqwGqE9PZB9nNTwMVvH3VR" +
      "RSLWACvPnSiwP8N5Usy-WRXS-V7TbpxIhvepTfE0NNo",
    use: "enc",
  });

  const user: User = createMock<User>({ id: "user_id" });

  const scopes = ["openid", "email"];

  const signedClient: Client = createMock<Client>({
    id: "signed_client_id",
    idTokenEncryptedResponseKeyWrap: null,
    idTokenSignedResponseAlgorithm: "RS256",
    subjectType: "public",
  });

  const nestedClient: Client = createMock<Client>({
    id: "nested_client_id",
    idTokenEncryptedResponseContentEncryption: "A128CBC-HS256",
    idTokenEncryptedResponseKeyWrap: "RSA-OAEP",
    idTokenSignedResponseAlgorithm: "ES256",
    jwks: new JsonWebKeySet([clientRsaKeyWrapJsonWebKey]).toJSON(),
    subjectType: "public",
  });

  beforeAll(() => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date("2026-08-12T00:00:00Z"));
  });

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(DataAccess).toValue(dataAccessMock);
    container.bind(Settings).toValue(settingsMock);
    container.bind(SubjectType).toValue(subjectTypeMock);
    container.bind(IdTokenHandler).toSelf().asSingleton();

    handler = container.resolve(IdTokenHandler);
  });

  afterEach(() => {
    container.clear();

    vi.resetAllMocks();
    vi.restoreAllMocks();
  });

  afterAll(() => {
    vi.clearAllTimers();
    vi.useRealTimers();
  });

  describe("constructor", () => {
    it("should throw when not implementing the method JsonWebKeyRepository.getClientIdTokenWrapJsonWebKey().", () => {
      container.clear();

      const noEncryptionSettingsMock = createMock<Settings>({
        idTokenKeyWrapAlgorithms: ["RSA-OAEP"],
        idTokenSignatureAlgorithms: ["ES256", "RS256"],
        issuer: new URL("https://provider.example.com"),
      });

      const noClientWrapDataAccessMock = createMock<DataAccess>({
        jsonWebKeyRepository: { getClientIdTokenWrapJsonWebKey: undefined! },
      });

      container.bind(Logger).toValue(loggerMock);
      container.bind(DataAccess).toValue(noClientWrapDataAccessMock);
      container.bind(Settings).toValue(noEncryptionSettingsMock);
      container.bind(SubjectType).toValue(subjectTypeMock);
      container.bind(IdTokenHandler).toSelf().asSingleton();

      const error = new TypeError(
        'Missing implementation of required method "JsonWebKeyRepository.getClientIdTokenWrapJsonWebKey".',
      );

      expect(() => container.resolve(IdTokenHandler)).toThrow(error);

      expect(loggerMock.fatal).toHaveBeenCalledExactlyOnceWith(
        '[IdTokenHandler] Missing implementation of required method "JsonWebKeyRepository.getClientIdTokenWrapJsonWebKey"',
        "942b0f49-6892-47fc-966c-1522afbd1d2d",
        null,
        error,
      );
    });

    it("should throw when not implementing the method JsonWebKeyRepository.getIdTokenUnwrapJsonWebKey().", () => {
      container.clear();

      const noEncryptionSettingsMock = createMock<Settings>({
        idTokenKeyWrapAlgorithms: ["RSA-OAEP"],
        idTokenSignatureAlgorithms: ["ES256", "RS256"],
        issuer: new URL("https://provider.example.com"),
      });

      const noUnwrapDataAccessMock = createMock<DataAccess>({
        jsonWebKeyRepository: { getClientIdTokenWrapJsonWebKey: vi.fn(), getIdTokenUnwrapJsonWebKey: undefined! },
      });

      container.bind(Logger).toValue(loggerMock);
      container.bind(DataAccess).toValue(noUnwrapDataAccessMock);
      container.bind(Settings).toValue(noEncryptionSettingsMock);
      container.bind(SubjectType).toValue(subjectTypeMock);
      container.bind(IdTokenHandler).toSelf().asSingleton();

      const error = new TypeError(
        'Missing implementation of required method "JsonWebKeyRepository.getIdTokenUnwrapJsonWebKey".',
      );

      expect(() => container.resolve(IdTokenHandler)).toThrow(error);

      expect(loggerMock.fatal).toHaveBeenCalledExactlyOnceWith(
        '[IdTokenHandler] Missing implementation of required method "JsonWebKeyRepository.getIdTokenUnwrapJsonWebKey"',
        "b82866ad-9981-47ae-a2fa-ebeb1a13b9bf",
        null,
        error,
      );
    });

    it("should not throw when not supporting ID Token Encryption.", () => {
      container.clear();

      const noEncryptionSettingsMock = createMock<Settings>({
        idTokenSignatureAlgorithms: ["ES256", "RS256"],
        issuer: new URL("https://provider.example.com"),
      });

      container.bind(Logger).toValue(loggerMock);
      container.bind(DataAccess).toValue(dataAccessMock);
      container.bind(Settings).toValue(noEncryptionSettingsMock);
      container.bind(SubjectType).toValue(subjectTypeMock);
      container.bind(IdTokenHandler).toSelf().asSingleton();

      expect(() => container.resolve(IdTokenHandler)).not.toThrow();
    });
  });

  describe("generateIdToken()", () => {
    it("should return a signed ID Token with the minimum required Claims.", async () => {
      const login: Login = createMock<Login>({ amr: [], createdAt: new Date(), id: "login_id" });
      const consent: Consent = createMock<Consent>({ client: signedClient, id: "consent_id", scopes, user });

      const claims: IdTokenClaimsParameters & UserinfoClaimsParameters = {
        aud: ["signed_client_id"],
        azp: "signed_client_id",
        email: "john.doe@email.com",
        exp: Math.ceil(Date.now() / 1000) + 86_400,
        iat: Math.ceil(Date.now() / 1000),
        iss: "https://provider.example.com/",
        sub: "user_id",
      };

      dataAccessMock.jsonWebKeyRepository.getIdTokenSignJsonWebKey.mockResolvedValueOnce(rsaSignJsonWebKey);
      dataAccessMock.userRepository.getUserinfo.mockResolvedValueOnce({ email: "john.doe@email.com" });
      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const idToken = await handler.generateIdToken(login, consent);

      expect(jwt.signed.decode(idToken)).toStrictEqual<SignedJsonWebTokenParameters>({
        claims,
        joseHeader: { alg: "RS256", kid: "rsa-sign-key", typ: "JWT" },
        signature: expect.any(Buffer),
      });

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed generateIdToken()",
        "53ba02db-3809-4533-bf0a-fe531afa23f7",
        { consent, id_token: expect.any(String), login, options: {} },
      );
    });

    it("should return a signed ID Token with all supported Claims.", async () => {
      const login: Login = createMock<Login>({
        acr: "urn:guarani:acr:2fa",
        amr: ["pwd", "sms"],
        createdAt: new Date(),
        id: "login_id",
      });

      const consent: Consent = createMock<Consent>({ client: signedClient, id: "consent_id", scopes, user });
      const accessToken: AccessToken = createMock<AccessToken>({ id: "access_token" });
      const authorizationCode: AuthorizationCode = createMock<AuthorizationCode>({ id: "authorization_code" });

      const options: GenerateIdTokenOptions = {
        accessToken,
        authorizationCode,
        maxAge: 1_296_000,
        nonce: "nonce",
      };

      const claims: IdTokenClaimsParameters & UserinfoClaimsParameters = {
        acr: "urn:guarani:acr:2fa",
        amr: ["pwd", "sms"],
        at_hash: "hrOQHuo3oE6FR82RIiX1SA",
        aud: ["signed_client_id"],
        auth_time: Math.ceil(Date.now() / 1000),
        azp: "signed_client_id",
        c_hash: "pk3JJWstBOegJTRDDozDaw",
        email: "john.doe@email.com",
        exp: Math.ceil(Date.now() / 1000) + 86_400,
        iat: Math.ceil(Date.now() / 1000),
        iss: "https://provider.example.com/",
        nonce: "nonce",
        sub: "user_id",
      };

      dataAccessMock.jsonWebKeyRepository.getIdTokenSignJsonWebKey.mockResolvedValueOnce(rsaSignJsonWebKey);
      dataAccessMock.userRepository.getUserinfo.mockResolvedValueOnce({ email: "john.doe@email.com" });
      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const idToken = await handler.generateIdToken(login, consent, options);

      expect(jwt.signed.decode(idToken)).toStrictEqual<SignedJsonWebTokenParameters>({
        claims,
        joseHeader: { alg: "RS256", kid: "rsa-sign-key", typ: "JWT" },
        signature: expect.any(Buffer),
      });

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed generateIdToken()",
        "53ba02db-3809-4533-bf0a-fe531afa23f7",
        { consent, id_token: expect.any(String), login, options },
      );
    });

    it("should return a nested ID Token with the minimum required Claims.", async () => {
      const login: Login = createMock<Login>({ amr: [], createdAt: new Date(), id: "login_id" });
      const consent: Consent = createMock<Consent>({ client: nestedClient, id: "consent_id", scopes, user });

      const claims: IdTokenClaimsParameters & UserinfoClaimsParameters = {
        aud: ["nested_client_id"],
        azp: "nested_client_id",
        email: "john.doe@email.com",
        exp: Math.ceil(Date.now() / 1000) + 86_400,
        iat: Math.ceil(Date.now() / 1000),
        iss: "https://provider.example.com/",
        sub: "user_id",
      };

      dataAccessMock.jsonWebKeyRepository.getIdTokenSignJsonWebKey.mockResolvedValueOnce(ellipticCurveSignJsonWebKey);
      dataAccessMock.userRepository.getUserinfo.mockResolvedValueOnce({ email: "john.doe@email.com" });
      dataAccessMock.jsonWebKeyRepository.getClientIdTokenWrapJsonWebKey!.mockResolvedValueOnce(
        clientRsaKeyWrapJsonWebKey,
      );

      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const idToken = await handler.generateIdToken(login, consent);

      const { plaintext } = await jwe.compact.deserialize(idToken, {
        jsonWebKey: clientRsaKeyWrapJsonWebKey,
      });

      await expect(
        jwt.signed.deserialize(plaintext.toString("ascii"), {
          ClaimsConstructor: IdTokenClaims,
          jsonWebKey: ellipticCurveSignJsonWebKey,
        }),
      ).resolves.toStrictEqual<Partial<SignedJsonWebToken>>({
        claims: new IdTokenClaims(claims),
        header: expect.any(JsonWebSignatureHeader),
      });

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed generateIdToken()",
        "1c40d3b1-a7a6-4351-a331-00e85cf43041",
        { consent, id_token: expect.any(String), login, options: {} },
      );
    });

    it("should return a nested ID Token with all supported Claims.", async () => {
      const login: Login = createMock<Login>({
        acr: "urn:guarani:acr:2fa",
        amr: ["pwd", "sms"],
        createdAt: new Date(),
        id: "login_id",
      });

      const consent: Consent = createMock<Consent>({ client: nestedClient, id: "consent_id", scopes, user });
      const accessToken: AccessToken = createMock<AccessToken>({ id: "access_token" });
      const authorizationCode: AuthorizationCode = createMock<AuthorizationCode>({ id: "authorization_code" });

      const options: GenerateIdTokenOptions = {
        accessToken,
        authorizationCode,
        maxAge: 1_296_000,
        nonce: "nonce",
      };

      const claims: IdTokenClaimsParameters & UserinfoClaimsParameters = {
        acr: "urn:guarani:acr:2fa",
        amr: ["pwd", "sms"],
        at_hash: "hrOQHuo3oE6FR82RIiX1SA",
        aud: ["nested_client_id"],
        auth_time: Math.ceil(Date.now() / 1000),
        azp: "nested_client_id",
        c_hash: "pk3JJWstBOegJTRDDozDaw",
        email: "john.doe@email.com",
        exp: Math.ceil(Date.now() / 1000) + 86_400,
        iat: Math.ceil(Date.now() / 1000),
        iss: "https://provider.example.com/",
        nonce: "nonce",
        sub: "user_id",
      };

      dataAccessMock.jsonWebKeyRepository.getIdTokenSignJsonWebKey.mockResolvedValueOnce(ellipticCurveSignJsonWebKey);
      dataAccessMock.userRepository.getUserinfo.mockResolvedValueOnce({ email: "john.doe@email.com" });
      dataAccessMock.jsonWebKeyRepository.getClientIdTokenWrapJsonWebKey!.mockResolvedValueOnce(
        clientRsaKeyWrapJsonWebKey,
      );

      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const idToken = await handler.generateIdToken(login, consent, options);

      const { plaintext } = await jwe.compact.deserialize(idToken, {
        jsonWebKey: clientRsaKeyWrapJsonWebKey,
      });

      await expect(
        jwt.signed.deserialize(plaintext.toString("ascii"), {
          ClaimsConstructor: IdTokenClaims,
          jsonWebKey: ellipticCurveSignJsonWebKey,
        }),
      ).resolves.toStrictEqual<Partial<SignedJsonWebToken>>({
        claims: new IdTokenClaims(claims),
        header: expect.any(JsonWebSignatureHeader),
      });

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed generateIdToken()",
        "1c40d3b1-a7a6-4351-a331-00e85cf43041",
        { consent, id_token: expect.any(String), login, options },
      );
    });

    it("should throw when using an unsupported Digital Signature Algorithm.", async () => {
      const clientIdTokenSignedResponseAlgorithm = signedClient.idTokenSignedResponseAlgorithm;

      Reflect.set(signedClient, "idTokenSignedResponseAlgorithm", "none");

      const login: Login = createMock<Login>({
        acr: "urn:guarani:acr:2fa",
        amr: ["pwd", "sms"],
        createdAt: new Date(),
        id: "login_id",
      });

      const consent: Consent = createMock<Consent>({ client: signedClient, id: "consent_id", scopes, user });
      const accessToken: AccessToken = createMock<AccessToken>({ id: "access_token" });
      const authorizationCode: AuthorizationCode = createMock<AuthorizationCode>({ id: "authorization_code" });

      const options: GenerateIdTokenOptions = {
        accessToken,
        authorizationCode,
        maxAge: 1_296_000,
        nonce: "nonce",
      };

      dataAccessMock.jsonWebKeyRepository.getIdTokenSignJsonWebKey.mockResolvedValueOnce(ellipticCurveSignJsonWebKey);
      dataAccessMock.userRepository.getUserinfo.mockResolvedValueOnce({ email: "john.doe@email.com" });
      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const error = new InvalidJsonWebTokenClaimsError('Unsupported Left Hash Digital Signature Algorithm "none".');
      await expect(handler.generateIdToken(login, consent, options)).rejects.toThrow(error);

      Reflect.set(signedClient, "idTokenSignedResponseAlgorithm", clientIdTokenSignedResponseAlgorithm);
    });

    it('should throw when using an unsupported Edwards Curve for the "EdDSA" Digital Signature Algorithm.', async () => {
      const clientIdTokenSignedResponseAlgorithm = signedClient.idTokenSignedResponseAlgorithm;

      Reflect.set(signedClient, "idTokenSignedResponseAlgorithm", "EdDSA");

      const login: Login = createMock<Login>({
        acr: "urn:guarani:acr:2fa",
        amr: ["pwd", "sms"],
        createdAt: new Date(),
        id: "login_id",
      });

      const consent: Consent = createMock<Consent>({ client: signedClient, id: "consent_id", scopes, user });
      const accessToken: AccessToken = createMock<AccessToken>({ id: "access_token" });
      const authorizationCode: AuthorizationCode = createMock<AuthorizationCode>({ id: "authorization_code" });

      const options: GenerateIdTokenOptions = {
        accessToken,
        authorizationCode,
        maxAge: 1_296_000,
        nonce: "nonce",
      };

      const jsonWebKey = await jwk.generate("OKP", { curve: "X25519" }, { alg: "EdDSA", kid: "jsonwebkey" });

      dataAccessMock.jsonWebKeyRepository.getIdTokenSignJsonWebKey.mockResolvedValueOnce(jsonWebKey);
      dataAccessMock.userRepository.getUserinfo.mockResolvedValueOnce({ email: "john.doe@email.com" });
      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const error = new InvalidJsonWebKeyError(
        'The JSON Web Key "jsonwebkey" cannot be used with Digital Signature Algorithm "EdDSA".',
      );

      await expect(handler.generateIdToken(login, consent, options)).rejects.toThrow(error);

      Reflect.set(signedClient, "idTokenSignedResponseAlgorithm", clientIdTokenSignedResponseAlgorithm);
    });

    it.each(jwkGenerationOptions)(
      "should return an ID Token for each of the supported Digital Signature Algorithms.",
      async (keyType, alg, generateJwkOptions) => {
        const clientIdTokenSignedResponseAlgorithm = signedClient.idTokenSignedResponseAlgorithm;

        Reflect.set(signedClient, "idTokenSignedResponseAlgorithm", alg);

        const login: Login = createMock<Login>({
          acr: "urn:guarani:acr:2fa",
          amr: ["pwd", "sms"],
          createdAt: new Date(),
          id: "login_id",
        });

        const consent: Consent = createMock<Consent>({ client: signedClient, id: "consent_id", scopes, user });
        const accessToken: AccessToken = createMock<AccessToken>({ id: "access_token" });
        const authorizationCode: AuthorizationCode = createMock<AuthorizationCode>({ id: "authorization_code" });

        const options: GenerateIdTokenOptions = {
          accessToken,
          authorizationCode,
          maxAge: 1_296_000,
          nonce: "nonce",
        };

        const claims: IdTokenClaimsParameters & UserinfoClaimsParameters = {
          acr: "urn:guarani:acr:2fa",
          amr: ["pwd", "sms"],
          at_hash: expect.any(String),
          aud: ["signed_client_id"],
          auth_time: Math.ceil(Date.now() / 1000),
          azp: "signed_client_id",
          c_hash: expect.any(String),
          email: "john.doe@email.com",
          exp: Math.ceil(Date.now() / 1000) + 86_400,
          iat: Math.ceil(Date.now() / 1000),
          iss: "https://provider.example.com/",
          nonce: "nonce",
          sub: "user_id",
        };

        const jsonWebKey = await jwk.generate(keyType, generateJwkOptions, { alg, kid: "jsonwebkey" });

        dataAccessMock.jsonWebKeyRepository.getIdTokenSignJsonWebKey.mockResolvedValueOnce(jsonWebKey);
        dataAccessMock.userRepository.getUserinfo.mockResolvedValueOnce({ email: "john.doe@email.com" });
        subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

        const idToken = await handler.generateIdToken(login, consent, options);

        expect(jwt.signed.decode(idToken)).toStrictEqual<SignedJsonWebTokenParameters>({
          claims,
          joseHeader: { alg, kid: "jsonwebkey", typ: "JWT" },
          signature: expect.any(Buffer),
        });

        expect(loggerMock.debug).toHaveBeenLastCalledWith(
          "[IdTokenHandler] Completed generateIdToken()",
          "53ba02db-3809-4533-bf0a-fe531afa23f7",
          { consent, id_token: expect.any(String), login, options },
        );

        Reflect.set(signedClient, "idTokenSignedResponseAlgorithm", clientIdTokenSignedResponseAlgorithm);
      },
    );
  });

  describe("checkIdTokenHint()", () => {
    const nestedIdToken =
      "eyJhbGciOiJSU0EtT0FFUCIsImN0eSI6IkpXVCIsImVuYyI6IkExMjhDQkMtSFMy" +
      "NTYiLCJraWQiOiJyc2Eta2V5dW53cmFwLWtleSJ9." +
      "svFhf1iSp1AQjsxr13SxPQhai2UNrliWYSoBsKzzWwbDpUvbMhAGYKion_gl621D" +
      "ILVEI53oaZmdh3q3noyri2El9o9LgaxmdRYDvT-sh9pL8VOBmsHXEPmfHF3uL13K" +
      "715mgtVONl2_CYyO_HL4uMdcgoDg-g3nxiWH7pXHVp88qYzL2C1W9wnJBzwMpd4G" +
      "W5YYUqwpUKxiEpvTWOHWOnRlvAgOyH5YqldmZQmrcKDoUCoUumrfz-O3KqC9yrnj" +
      "AFGGsbdJAKpyDd8f8ZkIV0PDMO0DH2riW__fQyACygmJ5o08XaQo6QeDa1RmASR9" +
      "464uJVNO3piyXWwQ5ffKDg." +
      "7mjB1iGSKHFfGbzK6gOmxg." +
      "IdHKwUagE3-hHXH15lTcjPRx2HI-HMMoQEjZZpZR30eIx0ilxUZH4HcF3nGsdxAx" +
      "KJa3GllqwLbYmiGWgLJ6_sItIBsuoUPAmtIgiNy5NQQmujhRN3dhiBPr5-yASOY4" +
      "6HrEtTLPm81YQeSGDsM2E0v6V7HoCoXLWEWedyZc3Y3j15fNk4QKXuXsIBlexYND" +
      "G7vY3xjp82FGGOo7IN72eCAIEwMnJfe-n2Z3HsWQyP9cKBNR2C785gY6jan9Us7H" +
      "ZrDl5cffw4WySwkupvN_a0H8R0RBloaK9Huv7tqom6KdhNjUoTvfICAls1KwjIGl" +
      "OjKoAwZO4APLDhJcqoDdUnZTkAse1WNLyModL1F-9uOofO73Ji6hPquS8jyu6Nyt" +
      "KN_xDNYGaZJdcZP4I2Dr_zlYHVcjZqZMQq3qfz46QIQ-YTKIQEQoYMuCreCa8K1L" +
      "GaWn6Ic9P8Ye5AdvkfHoakSGl0ZjjwmkdCYqdn490qgUrxWpAE_1Fy7etmhPthO1" +
      "." +
      "y1pfw66H-VALC5RxwPLjOg";

    const nestedInnerIdToken =
      "eyJhbGciOiJFUzI1NiIsImtpZCI6ImVjLXNpZ24ta2V5IiwidHlwIjoiSldUIn0." +
      "eyJhdWQiOlsibmVzdGVkX2NsaWVudF9pZCJdLCJhenAiOiJuZXN0ZWRfY2xpZW50" +
      "X2lkIiwiZXhwIjoxNzg2NTc5MjAwLCJpYXQiOjE3ODY0OTI4MDAsImlzcyI6Imh0" +
      "dHBzOi8vcHJvdmlkZXIuZXhhbXBsZS5jb20vIiwic3ViIjoidXNlcl9pZCIsImVt" +
      "YWlsIjoiam9obi5kb2VAZW1haWwuY29tIn0." +
      "CnxPqISArAOclG4UTPkZGH9Y7goOAt4hV_0wWXLUTfZJqGNvT81iR9mMP2rPsnSb" +
      "8Mzs-f4rEuwnOoK9465O2w";

    const signedIdToken =
      "eyJhbGciOiJSUzI1NiIsImtpZCI6InJzYS1zaWduLWtleSIsInR5cCI6IkpXVCJ9" +
      "." +
      "eyJpc3MiOiJodHRwczovL3Byb3ZpZGVyLmV4YW1wbGUuY29tLyIsInN1YiI6InVz" +
      "ZXJfaWQiLCJhdWQiOlsic2lnbmVkX2NsaWVudF9pZCJdLCJleHAiOjE3ODY1Nzky" +
      "MDAsImlhdCI6MTc4NjQ5MjgwMCwiYXpwIjoic2lnbmVkX2NsaWVudF9pZCIsImVt" +
      "YWlsIjoiam9obi5kb2VAZW1haWwuY29tIn0." +
      "W8lmr7qV3kNNaGV0e_5r8_mt2UTZVeAQV_z2-XRCNNd5Je0iy-JkqrhPcxqH3mlQ" +
      "RIMoMcwi0C-vZ1CeGbrJHnFJ7l2DlR5LubpFRlOGEdYsiAFFEEt5BUNei7aPLsJF" +
      "JbIARXL00DrYF3-g3oXbtDpufOPTnpDsGCOtR1WgI_rTMSM2dZMnvxGZM-BphKck" +
      "PZEa5eeQA09DNMaH4Cz2stUFzAnlpcFcDeBXB1JfSoLy8z9ktJxg8fUlykhMgO3r" +
      "wW5OGIaOopkD7u4ldidZCmaKKvUZPDqvk3m6ezc06PZ7Y2nhQZEInoEzpFWM8UOC" +
      "d2G-qrtfE3yQkxNZTtf6cQ";

    it("should return false when failing to deserialize the encrypted part of the provided nested ID Token.", async () => {
      const login: Login = createMock<Login>({ createdAt: new Date(), id: "login_id", user });

      dataAccessMock.jsonWebKeyRepository.getIdTokenUnwrapJsonWebKey!.mockResolvedValueOnce(rsaKeyUnwrapJsonWebKey);
      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const error = new Error("Mock Error.");
      const jweDeserializeSpy = vi.spyOn(jwe.compact, "deserialize").mockRejectedValueOnce(error);

      await expect(handler.checkIdTokenHint(nestedIdToken, nestedClient, login)).resolves.toBe(false);

      expect(jweDeserializeSpy).toHaveBeenCalledExactlyOnceWith(nestedIdToken, {
        expectedContentEncryptionAlgorithms: [nestedClient.idTokenEncryptedResponseContentEncryption!],
        expectedKeyManagementAlgorithms: [nestedClient.idTokenEncryptedResponseKeyWrap!],
        jsonWebKey: rsaKeyUnwrapJsonWebKey,
      });

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed checkIdTokenHint()",
        "38262405-94c5-4c0b-88cc-b73ade6f3aed",
        { client: nestedClient, error, id_token: nestedIdToken, login, result: false },
      );
    });

    it("should return false when failing to decode the signed part of the provided nested ID Token.", async () => {
      const login: Login = createMock<Login>({ createdAt: new Date(), id: "login_id", user });

      dataAccessMock.jsonWebKeyRepository.getIdTokenUnwrapJsonWebKey!.mockResolvedValueOnce(rsaKeyUnwrapJsonWebKey);
      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const error = new Error("Mock Error.");
      const jwtDecodeSpy = vi.spyOn(jwt.signed, "decode").mockThrowOnce(error);

      await expect(handler.checkIdTokenHint(nestedIdToken, nestedClient, login)).resolves.toBe(false);

      expect(jwtDecodeSpy).toHaveBeenCalledExactlyOnceWith(nestedInnerIdToken);

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed checkIdTokenHint()",
        "38262405-94c5-4c0b-88cc-b73ade6f3aed",
        { client: nestedClient, error, id_token: nestedIdToken, login, result: false },
      );
    });

    it("should return false when failing to decode the provided signed ID Token.", async () => {
      const login: Login = createMock<Login>({ createdAt: new Date(), id: "login_id", user });

      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const error = new Error("Mock Error.");
      const jwtDecodeSpy = vi.spyOn(jwt.signed, "decode").mockThrowOnce(error);

      await expect(handler.checkIdTokenHint(signedIdToken, nestedClient, login)).resolves.toBe(false);

      expect(jwtDecodeSpy).toHaveBeenCalledExactlyOnceWith(signedIdToken);

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed checkIdTokenHint()",
        "38262405-94c5-4c0b-88cc-b73ade6f3aed",
        { client: nestedClient, error, id_token: signedIdToken, login, result: false },
      );
    });

    it("should return false when failing to obtain the JSON Web Key represented by the provided Key ID of the nested ID Token.", async () => {
      const login: Login = createMock<Login>({ createdAt: new Date(), id: "login_id", user });

      dataAccessMock.jsonWebKeyRepository.getIdTokenUnwrapJsonWebKey!.mockResolvedValueOnce(rsaKeyUnwrapJsonWebKey);
      dataAccessMock.jsonWebKeyRepository.findByKeyId.mockResolvedValueOnce(null);
      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const error = new InvalidJsonWebKeyError('Could not find the JSON Web Key "ec-sign-key".');
      await expect(handler.checkIdTokenHint(nestedIdToken, nestedClient, login)).resolves.toBe(false);

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed checkIdTokenHint()",
        "38262405-94c5-4c0b-88cc-b73ade6f3aed",
        { client: nestedClient, error, id_token: nestedIdToken, login, result: false },
      );
    });

    it("should return false when failing to obtain the JSON Web Key represented by the provided Key ID of the signed ID Token.", async () => {
      const login: Login = createMock<Login>({ createdAt: new Date(), id: "login_id", user });

      dataAccessMock.jsonWebKeyRepository.getIdTokenUnwrapJsonWebKey!.mockResolvedValueOnce(rsaKeyUnwrapJsonWebKey);
      dataAccessMock.jsonWebKeyRepository.findByKeyId.mockResolvedValueOnce(null);
      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const error = new InvalidJsonWebKeyError('Could not find the JSON Web Key "rsa-sign-key".');
      await expect(handler.checkIdTokenHint(signedIdToken, signedClient, login)).resolves.toBe(false);

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed checkIdTokenHint()",
        "38262405-94c5-4c0b-88cc-b73ade6f3aed",
        { client: signedClient, error, id_token: signedIdToken, login, result: false },
      );
    });

    it("should return false when failing to deserialize the signed part of the provided nested ID Token.", async () => {
      const login: Login = createMock<Login>({ createdAt: new Date(), id: "login_id", user });

      dataAccessMock.jsonWebKeyRepository.getIdTokenUnwrapJsonWebKey!.mockResolvedValueOnce(rsaKeyUnwrapJsonWebKey);
      dataAccessMock.jsonWebKeyRepository.findByKeyId.mockResolvedValueOnce(ellipticCurveSignJsonWebKey);
      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const error = new Error("Mock Error.");
      const jwtDeserializeSpy = vi.spyOn(jwt.signed, "deserialize").mockRejectedValueOnce(error);

      await expect(handler.checkIdTokenHint(nestedIdToken, nestedClient, login)).resolves.toBe(false);

      expect(jwtDeserializeSpy).toHaveBeenCalledExactlyOnceWith(nestedInnerIdToken, {
        ClaimsConstructor: IdTokenClaims,
        claimsOptions: {
          ignoreExpired: true,
          validationOptions: {
            aud: { essential: true, values: [nestedClient.id, [nestedClient.id]] },
            iss: { essential: true, value: settingsMock.issuer.href },
            sub: { essential: true, value: user.id },
          },
        },
        expectedDigitalSignatureAlgorithms: [...settingsMock.idTokenSignatureAlgorithms],
        jsonWebKey: ellipticCurveSignJsonWebKey,
      });

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed checkIdTokenHint()",
        "38262405-94c5-4c0b-88cc-b73ade6f3aed",
        { client: nestedClient, error, id_token: nestedIdToken, login, result: false },
      );
    });

    it("should return false when failing to deserialize the provided signed ID Token.", async () => {
      const login: Login = createMock<Login>({ createdAt: new Date(), id: "login_id", user });

      dataAccessMock.jsonWebKeyRepository.getIdTokenUnwrapJsonWebKey!.mockResolvedValueOnce(rsaKeyUnwrapJsonWebKey);
      dataAccessMock.jsonWebKeyRepository.findByKeyId.mockResolvedValueOnce(rsaSignJsonWebKey);
      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      const error = new Error("Mock Error.");
      const jwtDeserializeSpy = vi.spyOn(jwt.signed, "deserialize").mockRejectedValueOnce(error);

      await expect(handler.checkIdTokenHint(signedIdToken, signedClient, login)).resolves.toBe(false);

      expect(jwtDeserializeSpy).toHaveBeenCalledExactlyOnceWith(signedIdToken, {
        ClaimsConstructor: IdTokenClaims,
        claimsOptions: {
          ignoreExpired: true,
          validationOptions: {
            aud: { essential: true, values: [signedClient.id, [signedClient.id]] },
            iss: { essential: true, value: settingsMock.issuer.href },
            sub: { essential: true, value: user.id },
          },
        },
        expectedDigitalSignatureAlgorithms: [...settingsMock.idTokenSignatureAlgorithms],
        jsonWebKey: rsaSignJsonWebKey,
      });

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed checkIdTokenHint()",
        "38262405-94c5-4c0b-88cc-b73ade6f3aed",
        { client: signedClient, error, id_token: signedIdToken, login, result: false },
      );
    });

    it("should return true when successfully checking the provided nested ID Token.", async () => {
      const login: Login = createMock<Login>({ createdAt: new Date(), id: "login_id", user });

      dataAccessMock.jsonWebKeyRepository.getIdTokenUnwrapJsonWebKey!.mockResolvedValueOnce(rsaKeyUnwrapJsonWebKey);
      dataAccessMock.jsonWebKeyRepository.findByKeyId.mockResolvedValueOnce(ellipticCurveSignJsonWebKey);
      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      await expect(handler.checkIdTokenHint(nestedIdToken, nestedClient, login)).resolves.toBe(true);

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed checkIdTokenHint()",
        "492bfa48-4c2e-473d-9e74-8ec6982195d8",
        { client: nestedClient, id_token: nestedIdToken, login, result: true },
      );
    });

    it("should return true when successfully checking the provided signed ID Token.", async () => {
      const login: Login = createMock<Login>({ createdAt: new Date(), id: "login_id", user });

      dataAccessMock.jsonWebKeyRepository.getIdTokenUnwrapJsonWebKey!.mockResolvedValueOnce(rsaKeyUnwrapJsonWebKey);
      dataAccessMock.jsonWebKeyRepository.findByKeyId.mockResolvedValueOnce(rsaSignJsonWebKey);
      subjectTypeMock.calculateSubjectIdentifier.mockReturnValueOnce(user.id);

      await expect(handler.checkIdTokenHint(signedIdToken, signedClient, login)).resolves.toBe(true);

      expect(loggerMock.debug).toHaveBeenLastCalledWith(
        "[IdTokenHandler] Completed checkIdTokenHint()",
        "492bfa48-4c2e-473d-9e74-8ec6982195d8",
        { client: signedClient, id_token: signedIdToken, login, result: true },
      );
    });
  });
});
