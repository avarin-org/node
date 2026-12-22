import { DependencyInjectionContainer, Injectable } from "@avarin/dependency-injection";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { MockInstance } from "vitest";

import { LoggerLevel } from "./logger-level.enum.ts";
import { Logger } from "./logger.ts";

@Injectable()
class CustomLogger extends Logger {
  protected readonly loggerLevel: LoggerLevel = LoggerLevel.TRACE;
  // oxlint-disable-next-line no-empty-function
  protected log(_loggerLevel: LoggerLevel, _message: string, _location: string, ..._parameters: unknown[]): void {}
}

describe("Logger", () => {
  let logger: CustomLogger;
  const container = new DependencyInjectionContainer();

  let loggerLogSpy: MockInstance<CustomLogger["log"]>;

  beforeEach(() => {
    container.bind(CustomLogger).toSelf().asSingleton();

    logger = container.resolve(CustomLogger);
    loggerLogSpy = vi.spyOn(logger, "log");
  });

  afterEach(() => {
    container.clear();
    vi.restoreAllMocks();
  });

  describe("fatal()", () => {
    it("should log a Fatal Level Message.", () => {
      const message = "Fatal Error Message: Broken System.";
      const error = new Error("Fatal Error.");

      logger.fatal(message, "fatal-error-location", { data: "foobar" }, error, "parameter");

      expect(loggerLogSpy).toHaveBeenCalledWith(
        LoggerLevel.FATAL,
        message,
        "fatal-error-location",
        { data: "foobar" },
        error,
        "parameter",
      );
    });
  });

  describe("error()", () => {
    it("should not log an Error Level Message if the Logger Level does not allow it.", () => {
      Reflect.set(logger, "loggerLevel", LoggerLevel.FATAL);
      logger.error("Error Message.", "error-location", null, new Error("Error."), "parameter");
      expect(loggerLogSpy).not.toHaveBeenCalled();
    });

    it("should log an Error Level Message.", () => {
      const message = "Error Message: Business Rule Error.";
      const error = new Error("Error.");

      logger.error(message, "error-location", { data: "foobar" }, error, "parameter");

      expect(loggerLogSpy).toHaveBeenCalledWith(
        LoggerLevel.ERROR,
        message,
        "error-location",
        { data: "foobar" },
        error,
        "parameter",
      );
    });
  });

  describe("warn()", () => {
    it("should not log a Warn Level Message if the Logger Level does not allow it.", () => {
      Reflect.set(logger, "loggerLevel", LoggerLevel.ERROR);
      logger.warn("Warn Message.", "warn-location", null, null, "parameter");
      expect(loggerLogSpy).not.toHaveBeenCalled();
    });

    it("should log a Warn Level Message.", () => {
      const message = "Warn Message: Business Rule Warn.";
      const error = new Error("Warn.");

      logger.warn(message, "warn-location", { data: "foobar" }, error, "parameter");

      expect(loggerLogSpy).toHaveBeenCalledWith(
        LoggerLevel.WARN,
        message,
        "warn-location",
        { data: "foobar" },
        error,
        "parameter",
      );
    });
  });

  describe("info()", () => {
    it("should not log an Info Level Message if the Logger Level does not allow it.", () => {
      Reflect.set(logger, "loggerLevel", LoggerLevel.WARN);
      logger.info("Info Message.", "info-location", null, "parameter");
      expect(loggerLogSpy).not.toHaveBeenCalled();
    });

    it("should log an Info Level Message.", () => {
      const message = "Info Message: Business Rule Info.";
      logger.info(message, "info-location", { data: "foobar" }, "parameter");
      expect(loggerLogSpy).toHaveBeenCalledWith(
        LoggerLevel.INFO,
        message,
        "info-location",
        { data: "foobar" },
        "parameter",
      );
    });
  });

  describe("debug()", () => {
    it("should not log a Debug Level Message if the Logger Level does not allow it.", () => {
      Reflect.set(logger, "loggerLevel", LoggerLevel.INFO);
      logger.debug("Debug Message.", "debug-location", null, "parameter");
      expect(loggerLogSpy).not.toHaveBeenCalled();
    });

    it("should log a Debug Level Message.", () => {
      const message = "Debug Message: Business Rule Debug.";

      logger.debug(message, "debug-location", { data: "foobar" }, "parameter");

      expect(loggerLogSpy).toHaveBeenCalledWith(
        LoggerLevel.DEBUG,
        message,
        "debug-location",
        { data: "foobar" },
        "parameter",
      );
    });
  });

  describe("trace()", () => {
    it("should not log a Trace Level Message if the Logger Level does not allow it.", () => {
      Reflect.set(logger, "loggerLevel", LoggerLevel.DEBUG);
      logger.trace("Trace Message.", "trace-location", null, "parameter");
      expect(loggerLogSpy).not.toHaveBeenCalled();
    });

    it("should log a Trace Level Message.", () => {
      const message = "Trace Message: Business Rule Trace.";

      logger.trace(message, "trace-location", { data: "foobar" }, "parameter");

      expect(loggerLogSpy).toHaveBeenCalledWith(
        LoggerLevel.TRACE,
        message,
        "trace-location",
        { data: "foobar" },
        "parameter",
      );
    });
  });
});
