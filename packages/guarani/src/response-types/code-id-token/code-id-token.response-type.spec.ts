import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { CodeIdTokenAuthorizationContext } from "../../contexts/authorization/code-id-token/code-id-token.authorization-context.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import type { AuthorizationCode } from "../../entities/authorization-code.ts";
import type { AuthorizationTicket } from "../../entities/authorization-ticket.ts";
import type { Consent } from "../../entities/consent.ts";
import type { Login } from "../../entities/login.ts";
import type { Session } from "../../entities/session.ts";
import { IdTokenHandler } from "../../handlers/id-token/id-token.handler.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { CodeIdTokenAuthorizationResponse } from "../../responses/authorization/code-id-token/code-id-token.authorization-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { CodeIdTokenResponseType } from "./code-id-token.response-type.ts";

describe("Code & ID Token Response Type", () => {
  let responseType: CodeIdTokenResponseType;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();
  const dataAccessMock = createMock<DataAccess>();
  const idTokenHandlerMock = createMock<IdTokenHandler>();

  const activeLogin: Login = createMock<Login>({ id: "login_id" });
  const consent: Consent = createMock<Consent>({ id: "consent_id" });

  const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
    consent,
    id: "authorization_ticket_id",
  });

  const session: Session = createMock<Session>({ activeLogin, authorizationTicket, id: "session_id" });
  const authorizationCode: AuthorizationCode = createMock<AuthorizationCode>({ id: "authorization_code" });

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(DataAccess).toValue(dataAccessMock);
    container.bind(IdTokenHandler).toValue(idTokenHandlerMock);
    container.bind(CodeIdTokenResponseType).toSelf().asSingleton();

    responseType = container.resolve(CodeIdTokenResponseType);
  });

  afterEach(() => {
    container.clear();
    vi.resetAllMocks();
  });

  describe("name", () => {
    it('should have "code id_token" as its value.', () => {
      expect(responseType.name).toBe<ResponseTypeName>("code id_token");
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
    it("should return a Code & ID Token Authorization Response.", async () => {
      const context = { maxAge: 300, nonce: "nonce", parameters: {}, session } as CodeIdTokenAuthorizationContext;

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationCodeRepository.create.mockResolvedValueOnce(authorizationCode);
      idTokenHandlerMock.generateIdToken.mockResolvedValueOnce("id_token");

      await expect(
        responseType.createAuthorizationResponse(context),
      ).resolves.toStrictEqual<CodeIdTokenAuthorizationResponse>({
        code: "authorization_code",
        id_token: "id_token",
      });

      expect(dataAccessMock.authorizationCodeRepository.create).toHaveBeenCalledExactlyOnceWith(
        {},
        activeLogin,
        consent,
      );

      expect(idTokenHandlerMock.generateIdToken).toHaveBeenCalledExactlyOnceWith(activeLogin, consent, {
        authorizationCode,
        maxAge: context.maxAge,
        nonce: context.nonce,
      });
    });

    it("should return a Code & ID Token Authorization Response with default Generate ID Token Options.", async () => {
      const context = { parameters: {}, session } as CodeIdTokenAuthorizationContext;

      dataAccessMock.atomic.mockImplementationOnce(async (operations) => await operations());
      dataAccessMock.authorizationCodeRepository.create.mockResolvedValueOnce(authorizationCode);
      idTokenHandlerMock.generateIdToken.mockResolvedValueOnce("id_token");

      await expect(
        responseType.createAuthorizationResponse(context),
      ).resolves.toStrictEqual<CodeIdTokenAuthorizationResponse>({
        code: "authorization_code",
        id_token: "id_token",
      });

      expect(dataAccessMock.authorizationCodeRepository.create).toHaveBeenCalledExactlyOnceWith(
        {},
        activeLogin,
        consent,
      );

      expect(idTokenHandlerMock.generateIdToken).toHaveBeenCalledExactlyOnceWith(activeLogin, consent, {
        authorizationCode,
      });
    });
  });
});
