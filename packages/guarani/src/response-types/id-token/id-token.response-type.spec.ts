import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { IdTokenAuthorizationContext } from "../../contexts/authorization/id-token/id-token.authorization-context.ts";
import type { AuthorizationTicket } from "../../entities/authorization-ticket.ts";
import type { Consent } from "../../entities/consent.ts";
import type { Login } from "../../entities/login.ts";
import type { Session } from "../../entities/session.ts";
import { IdTokenHandler } from "../../handlers/id-token/id-token.handler.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { IdTokenAuthorizationResponse } from "../../responses/authorization/id-token/id-token.authorization-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { IdTokenResponseType } from "./id-token.response-type.ts";

describe("ID Token Response Type", () => {
  let responseType: IdTokenResponseType;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();
  const idTokenHandlerMock = createMock<IdTokenHandler>();

  const activeLogin: Login = createMock<Login>({ id: "login_id" });
  const consent: Consent = createMock<Consent>({ id: "consent_id" });

  const authorizationTicket: AuthorizationTicket = createMock<AuthorizationTicket>({
    consent,
    id: "authorization_ticket_id",
  });

  const session: Session = createMock<Session>({ activeLogin, authorizationTicket, id: "session_id" });

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(IdTokenHandler).toValue(idTokenHandlerMock);
    container.bind(IdTokenResponseType).toSelf().asSingleton();

    responseType = container.resolve(IdTokenResponseType);
  });

  afterEach(() => {
    container.clear();
    vi.resetAllMocks();
  });

  describe("name", () => {
    it('should have "id_token" as its value.', () => {
      expect(responseType.name).toBe<ResponseTypeName>("id_token");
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
    it("should return an ID Token Authorization Response.", async () => {
      const context = { maxAge: 300, nonce: "nonce", session } as IdTokenAuthorizationContext;

      idTokenHandlerMock.generateIdToken.mockResolvedValueOnce("id_token");

      await expect(
        responseType.createAuthorizationResponse(context),
      ).resolves.toStrictEqual<IdTokenAuthorizationResponse>({
        id_token: "id_token",
      });

      expect(idTokenHandlerMock.generateIdToken).toHaveBeenCalledExactlyOnceWith(activeLogin, consent, {
        maxAge: context.maxAge,
        nonce: context.nonce,
      });
    });

    it("should return an ID Token Authorization Response with default Generate ID Token Options.", async () => {
      const context = { session } as IdTokenAuthorizationContext;

      idTokenHandlerMock.generateIdToken.mockResolvedValueOnce("id_token");

      await expect(
        responseType.createAuthorizationResponse(context),
      ).resolves.toStrictEqual<IdTokenAuthorizationResponse>({
        id_token: "id_token",
      });

      expect(idTokenHandlerMock.generateIdToken).toHaveBeenCalledExactlyOnceWith(activeLogin, consent, {});
    });
  });
});
