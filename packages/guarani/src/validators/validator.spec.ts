import { DependencyInjectionContainer, Injectable } from "@avarin/dependency-injection";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { IdentityProviderError } from "../errors/identity-provider.error.ts";
import { asIdentityProviderError } from "../utils/as-identity-provider-error/as-identity-provider-error.ts";
import type { FailedValidationResult, SuccessfulValidationResult } from "./validation-result.type.ts";
import { Validator } from "./validator.ts";

const errors: Error[] = [
  new Error("Plain Error."),
  new IdentityProviderError("identity_provider_error", "Identity Provider Error."),
  new IdentityProviderError("fatal_identity_provider_error", "Fatal Identity Provider Error.", { fatal: true }),
];

describe("Validator", () => {
  let validator: Validator<unknown>;
  const container = new DependencyInjectionContainer();

  beforeAll(() => {
    Reflect.decorate([Injectable()], Validator);
  });

  beforeEach(() => {
    container.bind(Validator).toSelf().asSingleton();

    validator = container.resolve(Validator);
  });

  afterEach(() => {
    container.clear();
  });

  describe("createFailedValidationResult()", () => {
    it.each(errors)("should return a Failed Validation Result.", (error) => {
      expect(validator["createFailedValidationResult"](error)).toStrictEqual<FailedValidationResult>({
        error: asIdentityProviderError(error),
        isValid: false,
      });
    });

    it("should return a Successful Validation Result.", () => {
      const context = { message: "Successful Validation Result." };

      expect(validator["createSuccessfulValidationResult"](context)).toStrictEqual<SuccessfulValidationResult<unknown>>(
        { context, isValid: true },
      );
    });
  });
});
