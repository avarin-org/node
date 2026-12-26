import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { TokenAuthorizationContext } from "../../contexts/authorization/token/token.authorization-context.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import type { AccessToken } from "../../entities/access-token.ts";
import type { AuthorizationTicket } from "../../entities/authorization-ticket.ts";
import type { Client } from "../../entities/client.ts";
import type { Consent } from "../../entities/consent.ts";
import type { Login } from "../../entities/login.ts";
import type { Session } from "../../entities/session.ts";
import type { User } from "../../entities/user.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { TokenAuthorizationResponse } from "../../responses/authorization/token/token.authorization-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { TokenResponseType } from "./token.response-type.ts";

describe("Token Response Type", () => {
  let responseType: TokenResponseType;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();
  const dataAccessMock = createMock<DataAccess>();

  const client: Client = createMock<Client>({ id: "client_id" });
  const user: User = createMock<User>({ id: "user_id" });
  const activeLogin: Login = createMock<Login>({ id: "login_id" });
  const scopes = ["foo", "bar"];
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

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(DataAccess).toValue(dataAccessMock);
    container.bind(TokenResponseType).toSelf().asSingleton();

    responseType = container.resolve(TokenResponseType);
  });

  afterEach(() => {
    container.clear();
    vi.resetAllMocks();
  });

  describe("name", () => {
    it('should have "token" as its value.', () => {
      expect(responseType.name).toBe<ResponseTypeName>("token");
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
    const context = createMock<TokenAuthorizationContext>({ session });

    it("should return a Token Authorization Response.", async () => {
      dataAccessMock.accessTokenRepository.create.mockResolvedValueOnce(accessToken);

      await expect(
        responseType.createAuthorizationResponse(context),
      ).resolves.toStrictEqual<TokenAuthorizationResponse>({
        access_token: "access_token",
        expires_in: 3600,
        scope: "foo bar",
        token_type: "Bearer",
      });

      expect(dataAccessMock.accessTokenRepository.create).toHaveBeenCalledExactlyOnceWith(
        scopes,
        client,
        user,
        activeLogin,
        null,
      );
    });
  });
});
