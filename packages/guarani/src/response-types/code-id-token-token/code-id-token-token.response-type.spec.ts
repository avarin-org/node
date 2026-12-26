import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { CodeIdTokenTokenAuthorizationContext } from "../../contexts/authorization/code-id-token-token/code-id-token-token.authorization-context.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import type { AccessToken } from "../../entities/access-token.ts";
import type { AuthorizationCode } from "../../entities/authorization-code.ts";
import type { AuthorizationTicket } from "../../entities/authorization-ticket.ts";
import type { Client } from "../../entities/client.ts";
import type { Consent } from "../../entities/consent.ts";
import type { Login } from "../../entities/login.ts";
import type { Session } from "../../entities/session.ts";
import type { User } from "../../entities/user.ts";
import { IdTokenHandler } from "../../handlers/id-token/id-token.handler.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { CodeIdTokenTokenAuthorizationResponse } from "../../responses/authorization/code-id-token-token/code-id-token-token.authorization-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { CodeIdTokenTokenResponseType } from "./code-id-token-token.response-type.ts";

describe("Code & ID Token & Token Response Type", () => {
  let responseType: CodeIdTokenTokenResponseType;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();
  const dataAccessMock = createMock<DataAccess>();
  const idTokenHandlerMock = createMock<IdTokenHandler>();

  const client: Client = createMock<Client>({ id: "client_id" });
  const user: User = createMock<User>({ id: "user_id" });
  const activeLogin: Login = createMock<Login>({ id: "login_id" });
  const scopes = ["openid", "foo", "bar"];
  const consent: Consent = createMock<Consent>({ client, id: "consent_id", scopes, user });

  const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
    consent,
    id: "authorization_ticket_id",
  });

  const session: Session = createMock<Session>({ activeLogin, authorizationTicket, id: "session_id" });

  const accessToken: AccessToken = createMock<AccessToken>({
    expiresAt: new Date(Date.now() + 3_600_000),
    id: "access_token",
    scopes,
    type: "Bearer",
  });

  const authorizationCode: AuthorizationCode = createMock<AuthorizationCode>({ id: "authorization_code" });

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(DataAccess).toValue(dataAccessMock);
    container.bind(IdTokenHandler).toValue(idTokenHandlerMock);
    container.bind(CodeIdTokenTokenResponseType).toSelf().asSingleton();

    responseType = container.resolve(CodeIdTokenTokenResponseType);
  });

  afterEach(() => {
    container.clear();
    vi.resetAllMocks();
  });

  describe("name", () => {
    it('should have "code id_token token" as its value.', () => {
      expect(responseType.name).toBe<ResponseTypeName>("code id_token token");
    });
  });

  describe("defaultResponseMode", () => {
    it('should have "fragment" as its value.', () => {
      expect(responseType.defaultResponseMode).toBe<ResponseModeName>("fragment");
    });
  });

  describe("forbiddenResponseModes", () => {
    it('should have ["query"] as its value.', () => {
      expect(responseType.forbiddenResponseModes).toStrictEqual<ResponseModeName[]>(["query"]);
    });
  });

  describe("createAuthorizationResponse()", () => {
    it("should return a Code & ID Token & Token Authorization Response.", async () => {
      const context = { maxAge: 300, nonce: "nonce", parameters: {}, session } as CodeIdTokenTokenAuthorizationContext;

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.accessTokenRepository.create.mockResolvedValueOnce(accessToken);
      dataAccessMock.authorizationCodeRepository.create.mockResolvedValueOnce(authorizationCode);
      idTokenHandlerMock.generateIdToken.mockResolvedValueOnce("id_token");

      await expect(
        responseType.createAuthorizationResponse(context),
      ).resolves.toStrictEqual<CodeIdTokenTokenAuthorizationResponse>({
        access_token: "access_token",
        code: "authorization_code",
        expires_in: 3600,
        id_token: "id_token",
        scope: "openid foo bar",
        token_type: "Bearer",
      });

      expect(dataAccessMock.accessTokenRepository.create).toHaveBeenCalledExactlyOnceWith(
        scopes,
        client,
        user,
        activeLogin,
        null,
      );

      expect(dataAccessMock.authorizationCodeRepository.create).toHaveBeenCalledExactlyOnceWith(
        {},
        activeLogin,
        consent,
      );

      expect(idTokenHandlerMock.generateIdToken).toHaveBeenCalledExactlyOnceWith(activeLogin, consent, {
        accessToken,
        authorizationCode,
        maxAge: context.maxAge,
        nonce: context.nonce,
      });
    });

    it("should return a Code & ID Token & Token Authorization Response with default Generate ID Token Options.", async () => {
      const context = { parameters: {}, session } as CodeIdTokenTokenAuthorizationContext;

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.accessTokenRepository.create.mockResolvedValueOnce(accessToken);
      dataAccessMock.authorizationCodeRepository.create.mockResolvedValueOnce(authorizationCode);
      idTokenHandlerMock.generateIdToken.mockResolvedValueOnce("id_token");

      await expect(
        responseType.createAuthorizationResponse(context),
      ).resolves.toStrictEqual<CodeIdTokenTokenAuthorizationResponse>({
        access_token: "access_token",
        code: "authorization_code",
        expires_in: 3600,
        id_token: "id_token",
        scope: "openid foo bar",
        token_type: "Bearer",
      });

      expect(dataAccessMock.accessTokenRepository.create).toHaveBeenCalledExactlyOnceWith(
        scopes,
        client,
        user,
        activeLogin,
        null,
      );

      expect(dataAccessMock.authorizationCodeRepository.create).toHaveBeenCalledExactlyOnceWith(
        {},
        activeLogin,
        consent,
      );

      expect(idTokenHandlerMock.generateIdToken).toHaveBeenCalledExactlyOnceWith(activeLogin, consent, {
        accessToken,
        authorizationCode,
      });
    });
  });
});
