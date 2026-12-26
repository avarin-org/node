import { URL } from "node:url";

import { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { beforeEach, describe, expect, it } from "vitest";

import type { Client } from "../../entities/client.ts";
import type { User } from "../../entities/user.ts";
import { Logger } from "../../loggers/logger.ts";
import { Settings } from "../../settings/settings.ts";
import type { SubjectTypeName } from "../subject-type-name.type.ts";
import { PairwiseSubjectType } from "./pairwise.subject-type.ts";

describe("Pairwise Subject Type", () => {
  let subjectType: PairwiseSubjectType;
  const container = new DependencyInjectionContainer();

  const loggerMock = createMock<Logger>();
  const settingsMock = createMock<Settings>({ secretKey: "0123456789abcdef" });

  const user = createMock<User>({ id: "user_id" });

  const client = createMock<Client>({
    id: "client_id",
    sectorIdentifierUri: new URL("https://client.example.com/redirect_uris.json"),
  });

  beforeEach(() => {
    container.bind(Logger).toValue(loggerMock);
    container.bind(Settings).toValue(settingsMock);
    container.bind(PairwiseSubjectType).toSelf().asSingleton();

    subjectType = container.resolve(PairwiseSubjectType);
  });

  describe("name", () => {
    it('should have "pairwise" as its value.', () => {
      expect(subjectType.name).toBe<SubjectTypeName>("pairwise");
    });
  });

  describe("calculateSubjectIdentifier()", () => {
    it("should return the aes-128-cbc encrypted digest of the User Identifier as the Subject Identifier.", () => {
      expect(subjectType.calculateSubjectIdentifier(user, client)).toBe("RJnbyZmX5RN85M5QV9glUsR8tDsSdYGmdrCeDqQ3iuk");
    });
  });

  it("should return the aes-128-cbc decrypted digest of the provided Subject Identifier as the Local Subject Identifier.", () => {
    expect(subjectType.retrieveSubjectIdentifier("RJnbyZmX5RN85M5QV9glUsR8tDsSdYGmdrCeDqQ3iuk", client)).toBe(user.id);
  });
});
