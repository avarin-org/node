import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
import type { HashOptions } from "node:crypto";

import { Inject, InjectAll, Injectable } from "@avarin/dependency-injection";
import { InvalidJsonWebKeyError, InvalidJsonWebTokenClaimsError } from "@avarin/jose/errors";
import type { DigitalSignatureAlgorithm } from "@avarin/jose/jwa";
import { jwe } from "@avarin/jose/jwe";
import type { JsonWebEncryptionHeaderParameters } from "@avarin/jose/jwe";
import type { JsonWebKey } from "@avarin/jose/jwk";
import type { JsonWebSignatureHeaderParameters } from "@avarin/jose/jws";
import { jwt } from "@avarin/jose/jwt";
import { Objects } from "@avarin/primitives/objects";
import { Strings } from "@avarin/primitives/strings";

import type { IdTokenClaimsParameters } from "../../claims/id-token/id-token.claims.parameters.ts";
import { IdTokenClaims } from "../../claims/id-token/id-token.claims.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import type { Client } from "../../entities/client.ts";
import type { Consent } from "../../entities/consent.ts";
import type { Login } from "../../entities/login.ts";
import type { User } from "../../entities/user.ts";
import { Logger } from "../../loggers/logger.ts";
import { Settings } from "../../settings/settings.ts";
import { SubjectType } from "../../subject-types/subject-type.ts";
import type { GenerateIdTokenOptions } from "./generate-id-token.options.ts";

/**
 * Handler used to aggregate the operations of the OpenID Connect ID Token.
 */
@Injectable()
export class IdTokenHandler {
  /**
   * Instantiates a new ID Token Handler.
   *
   * @param logger Logger of the Identity Provider.
   * @param dataAccess Data Access of the Identity Provider.
   * @param settings Settings of the Identity Provider.
   * @param subjectTypes Subject Types of the Identity Provider.
   * @throws {TypeError} Missing required implementations.
   */
  public constructor(
    @Inject(Logger) private readonly logger: Logger,
    @Inject(DataAccess) private readonly dataAccess: DataAccess,
    @Inject(Settings) private readonly settings: Settings,
    @InjectAll(SubjectType) private readonly subjectTypes: SubjectType[],
  ) {
    if (this.settings.idTokenKeyWrapAlgorithms.length > 0) {
      if (typeof this.dataAccess.jsonWebKeyRepository.getClientIdTokenWrapJsonWebKey !== "function") {
        const error = new TypeError(
          'Missing implementation of required method "JsonWebKeyRepository.getClientIdTokenWrapJsonWebKey".',
        );

        this.logger.fatal(
          `[${this.constructor.name}] Missing implementation of required method "JsonWebKeyRepository.getClientIdTokenWrapJsonWebKey"`,
          "942b0f49-6892-47fc-966c-1522afbd1d2d",
          null,
          error,
        );

        throw error;
      }

      if (typeof this.dataAccess.jsonWebKeyRepository.getIdTokenUnwrapJsonWebKey !== "function") {
        const error = new TypeError(
          'Missing implementation of required method "JsonWebKeyRepository.getIdTokenUnwrapJsonWebKey".',
        );

        this.logger.fatal(
          `[${this.constructor.name}] Missing implementation of required method "JsonWebKeyRepository.getIdTokenUnwrapJsonWebKey"`,
          "b82866ad-9981-47ae-a2fa-ebeb1a13b9bf",
          null,
          error,
        );

        throw error;
      }
    }
  }

  /**
   * Generates an ID Token to be used by the Client for authentication purposes.
   *
   * @param login Login containing the currently Authenticated User.
   * @param consent Consent granted by the Authenticated User.
   * @param options ID Token Generation Options.
   * @returns Generated ID Token.
   */
  // NOTE: this shouldn't throw because the client must register with support for all used algorithms.
  public async generateIdToken(login: Login, consent: Consent, options: GenerateIdTokenOptions = {}): Promise<string> {
    this.logger.debug(`[${this.constructor.name}] Called generateIdToken()`, "f8f8da4c-a20d-44ee-a97d-b7093f248a88", {
      consent,
      login,
      options,
    });

    const { client, scopes, user } = consent;

    const signKey = await this.dataAccess.jsonWebKeyRepository.getIdTokenSignJsonWebKey();
    const userinfo = await this.dataAccess.userRepository.getUserinfo(user, scopes);

    const claims: IdTokenClaimsParameters = Object.assign(
      this.createIdTokenClaims(user, client, login, signKey, options),
      userinfo,
    );

    const jwsHeader = Objects.removeNullishValues<JsonWebSignatureHeaderParameters>({
      alg: client.idTokenSignedResponseAlgorithm,
      kid: signKey.parameters.kid!,
      typ: "JWT",
    });

    const signedJwt = await jwt.signed.serialize(claims, jwsHeader, {
      ClaimsConstructor: IdTokenClaims,
      jsonWebKey: signKey,
    });

    if (client.idTokenEncryptedResponseKeyWrap === null) {
      this.logger.debug(
        `[${this.constructor.name}] Completed generateIdToken()`,
        "53ba02db-3809-4533-bf0a-fe531afa23f7",
        { consent, id_token: signedJwt, login, options },
      );

      return signedJwt;
    }

    const keyWrapKey = await this.dataAccess.jsonWebKeyRepository.getClientIdTokenWrapJsonWebKey!(client);

    const jweHeader = Objects.removeNullishValues<JsonWebEncryptionHeaderParameters>({
      alg: client.idTokenEncryptedResponseKeyWrap,
      cty: "JWT",
      enc: client.idTokenEncryptedResponseContentEncryption!,
      kid: keyWrapKey.parameters.kid!,
    });

    const encryptedJwt = await jwe.compact.serialize(Buffer.from(signedJwt, "ascii"), jweHeader, {
      jsonWebKey: keyWrapKey,
    });

    this.logger.debug(
      `[${this.constructor.name}] Completed generateIdToken()`,
      "1c40d3b1-a7a6-4351-a331-00e85cf43041",
      { consent, id_token: encryptedJwt, login, options },
    );

    return encryptedJwt;
  }

  /**
   * Checks the provided ID Token and verifies that the currently Authenticated User matches the User represented by the
   * ID Token provided by the Client.
   *
   * @param idToken ID Token provided by the Client as a hint to the expected Authenticated User.
   * @param client Client of the Request.
   * @param login Login containing the currently Authenticated User.
   * @returns Whether or not the Authenticated User matches the User represented by the ID Token.
   */
  public async checkIdTokenHint(idToken: string, client: Client, login: Login): Promise<boolean> {
    this.logger.debug(`[${this.constructor.name}] Called checkIdTokenHint()`, "492bfa48-4c2e-473d-9e74-8ec6982195d8", {
      client,
      id_token: idToken,
      login,
    });

    let result: boolean;

    try {
      const signedIdToken = await this.decryptIdToken(idToken, client);

      const { joseHeader } = jwt.signed.decode(signedIdToken);

      const jsonWebKey = await this.dataAccess.jsonWebKeyRepository.findByKeyId(joseHeader.kid!);

      if (jsonWebKey === null) {
        throw new InvalidJsonWebKeyError(`Could not find the JSON Web Key "${joseHeader.kid!}".`);
      }

      await jwt.signed.deserialize(signedIdToken, {
        ClaimsConstructor: IdTokenClaims,
        claimsOptions: {
          ignoreExpired: true,
          validationOptions: {
            aud: { essential: true, values: [client.id, [client.id]] },
            iss: { essential: true, value: this.settings.issuer.href },
            sub: {
              essential: true,
              value: this.getSubjectType(client).calculateSubjectIdentifier(login.user, client),
            },
          },
        },
        expectedDigitalSignatureAlgorithms: this.settings.idTokenSignatureAlgorithms,
        jsonWebKey,
      });

      result = true;

      this.logger.debug(
        `[${this.constructor.name}] Completed checkIdTokenHint()`,
        "492bfa48-4c2e-473d-9e74-8ec6982195d8",
        { client, id_token: idToken, login, result },
      );
    } catch (error: unknown) {
      result = false;

      this.logger.debug(
        `[${this.constructor.name}] Completed checkIdTokenHint()`,
        "38262405-94c5-4c0b-88cc-b73ade6f3aed",
        { client, error, id_token: idToken, login, result },
      );
    }

    return result;
  }

  /**
   * Returns the Subject Type of the Client.
   *
   * @param client Client of the Request.
   * @returns Subject Type of the Client.
   */
  private getSubjectType(client: Client): SubjectType {
    this.logger.debug(`[${this.constructor.name}] Called getSubjectType()`, "e3ae5bc6-2180-4683-9056-743a868aacab", {
      client,
    });

    const subjectType = this.subjectTypes.find(
      (registeredSubjectType) => registeredSubjectType.name === client.subjectType,
    )!;

    this.logger.debug(`[${this.constructor.name}] Completed getSubjectType()`, "9c9b27e8-e5fd-4255-8c62-b1b4996ca34e", {
      client,
      subject_type: subjectType.name,
    });

    return subjectType;
  }

  /**
   * Creates an ID Token Claims object based on the provided arguments.
   *
   * @param user Authenticated User.
   * @param client Client of the Request.
   * @param login Login containing the current Authentication.
   * @param signKey Signature JSON Web Key.
   * @param options ID Token Generation Options.
   * @returns ID Token Claims.
   */
  private createIdTokenClaims(
    user: User,
    client: Client,
    login: Login,
    signKey: JsonWebKey,
    options: GenerateIdTokenOptions,
  ): IdTokenClaimsParameters {
    this.logger.debug(
      `[${this.constructor.name}] Called createIdTokenClaims()`,
      "31e113ec-eaf5-44fe-96d0-45010396afb7",
      { client, login, options, user },
    );

    const now = Math.ceil(Date.now() / 1000);

    const idTokenClaims: IdTokenClaimsParameters = {
      aud: [client.id],
      azp: client.id,
      exp: now + 86_400,
      iat: now,
      iss: this.settings.issuer.href,
      sub: this.getSubjectType(client).calculateSubjectIdentifier(user, client),
    };

    if ("nonce" in options) {
      idTokenClaims.nonce = options.nonce;
    }

    if ("maxAge" in options) {
      idTokenClaims.auth_time = Math.ceil(login.createdAt.getTime() / 1000);
    }

    if (login.amr.length > 0) {
      idTokenClaims.amr = login.amr;
    }

    if (Strings.isNonEmpty(login.acr)) {
      idTokenClaims.acr = login.acr;
    }

    if ("accessToken" in options) {
      idTokenClaims.at_hash = this.getLeftHash(options.accessToken.id, client.idTokenSignedResponseAlgorithm, signKey);
    }

    if ("authorizationCode" in options) {
      idTokenClaims.c_hash = this.getLeftHash(
        options.authorizationCode.id,
        client.idTokenSignedResponseAlgorithm,
        signKey,
      );
    }

    this.logger.debug(
      `[${this.constructor.name}] Completed createIdTokenClaims()`,
      "fe8adb9b-19ef-4603-b1b0-28b28c8d0f28",
      { client, id_token_claims: idTokenClaims, login, options, user },
    );

    return idTokenClaims;
  }

  /**
   * Creates a left hash of the provided Identifier.
   *
   * A left hash is created by hashing the provided Identifier with a SHA-2 algorithm based on the provided JSON Web
   * Signature Algorithm (i.e. the algorithm RS256 uses SHA-256), then Base64Url encoding the left-most portion of the
   * hash.
   *
   * @param token Identifier used to create the left hash.
   * @param alg JSON Web Signature Algorithm used to create the ID Token.
   * @param signKey Signature JSON Web Key.
   * @returns Base64Url encoded left hash of the provided Identifier.
   */
  private getLeftHash(token: string, alg: Exclude<DigitalSignatureAlgorithm, "none">, signKey: JsonWebKey): string {
    this.logger.debug(`[${this.constructor.name}] Called getLeftHash()`, "180356e0-2325-4956-9b76-57c5af4ec8df", {
      alg,
      token,
    });

    const [hashAlgorithm, hashOptions] = this.getHashAlgorithm(alg, signKey);
    const hash = createHash(hashAlgorithm, hashOptions).update(token, "ascii").digest();
    const leftHash = hash.subarray(0, hash.length / 2).toString("base64url");

    this.logger.debug(`[${this.constructor.name}] Completed getLeftHash()`, "6c55f3c5-d02d-43fd-8c03-9894467e0568", {
      alg,
      left_hash: leftHash,
      token,
    });

    return leftHash;
  }

  /**
   * Decrypts the provided Nested ID Token.
   *
   * @param idToken Nested ID Token.
   * @param client Client of the Request.
   * @returns Decrypted ID Token.
   */
  private async decryptIdToken(idToken: string, client: Client): Promise<string> {
    this.logger.debug(`[${this.constructor.name}] Called decryptIdToken()`, "5456fa44-ba0d-4d12-a0b6-032ec1167fa4", {
      client,
      id_token: idToken,
    });

    if (idToken.split(".").length === 3) {
      this.logger.debug(
        `[${this.constructor.name}] Completed decryptIdToken()`,
        "31256083-3c6a-4f00-b6b3-ea16318ba5cb",
        { client, decrypted_id_token: idToken, id_token: idToken },
      );

      return idToken;
    }

    const jsonWebKey = await this.dataAccess.jsonWebKeyRepository.getIdTokenUnwrapJsonWebKey!();

    const { plaintext } = await jwe.compact.deserialize(idToken, {
      expectedContentEncryptionAlgorithms: this.settings.idTokenContentEncryptionAlgorithms,
      expectedKeyManagementAlgorithms: this.settings.idTokenKeyWrapAlgorithms,
      jsonWebKey,
    });

    const decryptedIdToken = plaintext.toString("ascii");

    this.logger.debug(`[${this.constructor.name}] Completed decryptIdToken()`, "78721235-68b8-4bab-8562-65708dce3eb0", {
      client,
      decrypted_id_token: decryptedIdToken,
      id_token: idToken,
    });

    return decryptedIdToken;
  }

  /**
   * Resolves the Hash Algorithm to be used to generate a Left Hash.
   *
   * @param alg Digital Signature Algorithm.
   * @param signKey Signing JSON Web Key.
   * @returns Hash Algorithm used to generate a Left Hash.
   */
  private getHashAlgorithm(
    alg: Exclude<DigitalSignatureAlgorithm, "none">,
    signKey: JsonWebKey,
  ): [string, HashOptions] {
    switch (alg) {
      case "ES256":
      case "ES256K":
      case "HS256":
      case "PS256":
      case "RS256": {
        return ["sha256", {}];
      }

      case "ES384":
      case "HS384":
      case "PS384":
      case "RS384": {
        return ["sha384", {}];
      }

      case "ES512":
      case "Ed25519":
      case "HS512":
      case "PS512":
      case "RS512": {
        return ["sha512", {}];
      }

      case "Ed448": {
        return ["shake256", { outputLength: 114 }];
      }

      case "ML-DSA-44":
      case "ML-DSA-65":
      case "ML-DSA-87": {
        return ["shake256", { outputLength: 64 }];
      }

      case "EdDSA": {
        switch (signKey.parameters["crv"]) {
          case "Ed25519": {
            return ["sha512", {}];
          }

          case "Ed448": {
            return ["shake256", { outputLength: 114 }];
          }

          default: {
            throw new InvalidJsonWebKeyError(
              `The JSON Web Key "${signKey.parameters.kid}" cannot be used with Digital Signature Algorithm "EdDSA".`,
            );
          }
        }
      }

      default: {
        throw new InvalidJsonWebTokenClaimsError(`Unsupported Left Hash Digital Signature Algorithm "${alg}".`);
      }
    }
  }
}
