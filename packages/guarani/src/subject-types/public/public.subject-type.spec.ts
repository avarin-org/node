import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { beforeEach, describe, expect, it } from "vitest";

import type { Client } from "../../entities/client.ts";
import type { User } from "../../entities/user.ts";
import { Logger } from "../../loggers/logger.ts";
import type { SubjectTypeName } from "../subject-type-name.type.ts";
import { PublicSubjectType } from "./public.subject-type.ts";

describe("Public Subject Type", () => {
  let subjectType: PublicSubjectType;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();

  const user = createMock<User>({ id: "user_id" });
  const client = createMock<Client>({ id: "client_id" });

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(PublicSubjectType).toSelf().asSingleton();

    subjectType = container.resolve(PublicSubjectType);
  });

  describe("name", () => {
    it('should have "public" as its value.', () => {
      expect(subjectType.name).toBe<SubjectTypeName>("public");
    });
  });

  describe("calculateSubjectIdentifier()", () => {
    it("should return the User Identifier as the Subject Identifier.", () => {
      expect(subjectType.calculateSubjectIdentifier(user, client)).toBe(user.id);
    });
  });

  describe("retrieveSubjectIdentifier()", () => {
    it("should return the provided Subject Identifier as the Local Subject Identifier.", () => {
      expect(subjectType.retrieveSubjectIdentifier("user_id", client)).toBe(user.id);
    });
  });
});
