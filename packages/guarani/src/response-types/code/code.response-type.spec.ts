import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { CodeAuthorizationContext } from "../../contexts/authorization/code/code.authorization-context.ts";
import { DataAccess } from "../../data-access/data-access.ts";
import type { AuthorizationCode } from "../../entities/authorization-code.ts";
import type { AuthorizationTicket } from "../../entities/authorization-ticket.ts";
import type { Consent } from "../../entities/consent.ts";
import type { Login } from "../../entities/login.ts";
import type { Session } from "../../entities/session.ts";
import { Logger } from "../../loggers/logger.ts";
import type { ResponseModeName } from "../../response-modes/response-mode-name.type.ts";
import type { CodeAuthorizationResponse } from "../../responses/authorization/code/code.authorization-response.ts";
import type { ResponseTypeName } from "../response-type-name.type.ts";
import { CodeResponseType } from "./code.response-type.ts";

describe("Code Response Type", () => {
  let responseType: CodeResponseType;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();
  const dataAccessMock = createMock<DataAccess>();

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
    container.bind(CodeResponseType).toSelf().asSingleton();

    responseType = container.resolve(CodeResponseType);
  });

  afterEach(() => {
    container.clear();
    vi.resetAllMocks();
  });

  describe("name", () => {
    it('should have "code" as its value.', () => {
      expect(responseType.name).toBe<ResponseTypeName>("code");
    });
  });

  describe("defaultResponseMode", () => {
    it('should have "query" as its value.', () => {
      expect(responseType.defaultResponseMode).toBe<ResponseModeName>("query");
    });
  });

  describe("forbiddenResponseModes", () => {
    it("should have [] as its value.", () => {
      expect(responseType.forbiddenResponseModes).toStrictEqual<ResponseModeName[]>([]);
    });
  });

  describe("createAuthorizationResponse()", () => {
    const context = { parameters: {}, session } as CodeAuthorizationContext;

    it("should return a Code Authorization Response.", async () => {
      dataAccessMock.authorizationCodeRepository.create.mockResolvedValueOnce(authorizationCode);

      await expect(responseType.createAuthorizationResponse(context)).resolves.toStrictEqual<CodeAuthorizationResponse>(
        { code: "authorization_code" },
      );

      expect(dataAccessMock.authorizationCodeRepository.create).toHaveBeenCalledExactlyOnceWith(
        {},
        activeLogin,
        consent,
      );
    });
  });
});
