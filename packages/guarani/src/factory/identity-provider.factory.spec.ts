import { Buffer } from "node:buffer";
import { URL } from "node:url";

import type { DependencyInjectionContainer } from "@avarin/dependency-injection";
import { Injectable } from "@avarin/dependency-injection";
import { createMock } from "@golevelup/ts-vitest";
import { beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";

import type { EndpointName } from "../endpoints/endpoint-name.type.ts";
import { Endpoint } from "../endpoints/endpoint.ts";
import { IdentityProvider } from "../http/identity-provider.ts";
import type { HttpRoute } from "../http/route/http-route.ts";
import { ConsoleLogger } from "../loggers/console/console.logger.ts";
import { Logger } from "../loggers/logger.ts";
import type { IdentityProviderFactoryEntry } from "./identity-provider-factory.entry.ts";
import { IdentityProviderFactory } from "./identity-provider.factory.ts";

abstract class AbstractClass {}

@Injectable()
class Class extends AbstractClass {}

@Injectable()
class CustomEndpoint extends Endpoint {
  public readonly name: EndpointName = "custom";
  public readonly path: string = "/oidc/custom";
  public readonly routes: HttpRoute[] = [];
}

const invalidTokens: any[] = [undefined, null, true, 1, 1.2, 1n, Buffer.alloc(1), () => 1, {}, []];

const loggerEntries: IdentityProviderFactoryEntry<Logger>[] = [
  ConsoleLogger,
  { inject: [], useFactory: () => Object.create(ConsoleLogger.prototype) },
  Object.create(ConsoleLogger.prototype),
];

describe("Identity Provider Factory", () => {
  let factory: IdentityProviderFactory;
  let container: DependencyInjectionContainer;

  let containerDeleteSpy: MockInstance;
  let addContainerProviderSpy: MockInstance;

  beforeEach(() => {
    factory = new IdentityProviderFactory();
    container = factory["container"];

    globalThis.console = createMock<Console>();

    containerDeleteSpy = vi.spyOn(container, "delete");
    addContainerProviderSpy = vi.spyOn(factory, "addContainerProvider");
  });

  describe("addContainerProvider()", () => {
    it.each(invalidTokens)("should throw when the provided Token is invalid.", (token) => {
      const error = new TypeError("The provided Token is invalid.");
      expect(() => factory["addContainerProvider"](token, expect.anything())).toThrow(error);
    });

    it("should throw when binding a non-Class Token to itself.", () => {
      const error = new TypeError('The Token "TOKEN" is not a valid class.');
      expect(() => factory["addContainerProvider"]("TOKEN")).toThrow(error);
    });

    it("should add the provided Class Provider under itself.", () => {
      expect(() => factory["addContainerProvider"](Class)).not.toThrow();
      expect(container.resolve(Class)).toBeInstanceOf(Class);
    });

    it("should throw when the provided Class Provider is the provided Class Token.", () => {
      const error = new TypeError('The class "Buffer" does not inherit from the Token "Buffer".');
      expect(() => factory["addContainerProvider"](Buffer, { useClass: Buffer })).toThrow(error);
    });

    it("should throw when the provided Class Provider does not inherit from the provided Class Token.", () => {
      const error = new TypeError('The class "URL" does not inherit from the Token "Buffer".');
      expect(() => factory["addContainerProvider"](Buffer, { useClass: URL as any })).toThrow(error);
    });

    it("should add the provided Class Provider under the provided Class Token.", () => {
      expect(() => factory["addContainerProvider"](AbstractClass, { useClass: Class })).not.toThrow();
      expect(container.resolve(AbstractClass)).toBeInstanceOf(Class);
    });

    it("should add the provided Factory Provider under the provided Token.", () => {
      expect(() =>
        factory["addContainerProvider"](AbstractClass, { inject: [], useFactory: () => new Class() }),
      ).not.toThrow();

      expect(container.resolve(AbstractClass)).toBeInstanceOf(Class);
    });

    it("should add the provided Token Provider under the provided Injectable Token.", () => {
      container.bind(Class).toSelf().asSingleton();

      expect(() => factory["addContainerProvider"]("Token", { useToken: Class })).not.toThrow();
      expect(container.resolve("Token")).toBe(container.resolve(Class));
    });

    it("should throw when the provided Object Provider does not inherit from the provided Class Token.", () => {
      const error = new TypeError('The object "URL" does not inherit from the Token "Buffer".');

      expect(() =>
        factory["addContainerProvider"](Buffer, { useValue: new URL("https://provider.example.com") as any }),
      ).toThrow(error);
    });

    it("should add the provided Object Provider under the provided Token.", () => {
      const buffer = Buffer.alloc(0);
      expect(() => factory["addContainerProvider"](Buffer, { useValue: buffer })).not.toThrow();
      expect(container.resolve(Buffer)).toBe(buffer);
    });
  });

  describe("addLogger()", () => {
    it.each(loggerEntries)("should add the provided Logger to the Identity Provider Factory.", (logger) => {
      expect(() => factory.addLogger(logger)).not.toThrow();

      expect(factory["container"].resolve(Logger)).toBeInstanceOf(Logger);

      expect(containerDeleteSpy).toHaveBeenCalledExactlyOnceWith(Logger);
      expect(addContainerProviderSpy).toHaveBeenCalledExactlyOnceWith(
        Logger,
        factory["createProviderFromEntry"](logger),
      );
    });
  });

  describe("add()", () => {
    it("should add the provided Provider under the provided Token.", () => {
      expect(() => factory.add(Buffer, { useValue: Buffer.alloc(0) })).not.toThrow();

      expect(containerDeleteSpy).toHaveBeenCalledExactlyOnceWith(Buffer);
      expect(addContainerProviderSpy).toHaveBeenCalledExactlyOnceWith(
        Buffer,
        factory["createProviderFromEntry"](Buffer.alloc(0)),
      );
    });
  });

  describe("create()", () => {
    it("should create an Identity Provider with default values.", () => {
      let provider!: IdentityProvider;

      factory.add(CustomEndpoint).add(Endpoint, { useToken: CustomEndpoint });

      expect(() => (provider = factory.create())).not.toThrow();

      expect(provider).toBeDefined();
      expect(provider).toBeInstanceOf(IdentityProvider);
      expect(provider["endpoints"]).toStrictEqual<Endpoint[]>(
        expect.arrayContaining<Endpoint>([expect.any(CustomEndpoint)]),
      );
    });
  });
});
