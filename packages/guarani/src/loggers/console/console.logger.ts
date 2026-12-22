import { Inject, Injectable, Optional } from "@avarin/dependency-injection";

import { LoggerLevel } from "../logger-level.enum.ts";
import { LOGGER_LEVEL } from "../logger-level.token.ts";
import { Logger } from "../logger.ts";

/**
 * Implementation of the Console Logger.
 */
@Injectable()
export class ConsoleLogger extends Logger {
  /**
   * Instantiates a new Console Logger.
   *
   * @default loggerLevel LoggerLevel.TRACE
   * @param loggerLevel Indicates the minimum severity that will be logged.
   */
  public constructor(
    @Optional() @Inject(LOGGER_LEVEL) protected readonly loggerLevel: LoggerLevel = LoggerLevel.TRACE,
  ) {
    super();

    this.warn(
      `[${this.constructor.name}] Using the default Console Logger. This is only recommended for development environments.`,
      "bd41fa1d-c43f-4e08-be2e-bbb5f6877dc5",
      null,
    );
  }

  /**
   * Logs a message with its parameters based on the provided Logger Level.
   *
   * @param loggerLevel Level of the message being logged.
   * @param message Message of the log.
   * @param location Code Location of the log.
   * @param parameters Parameters of the log.
   */
  protected log(loggerLevel: LoggerLevel, message: string, location: string, ...parameters: unknown[]): void {
    message = `[${new Date().toISOString()}] ${message}`;

    switch (loggerLevel) {
      case LoggerLevel.FATAL: {
        globalThis.console.error(`[Fatal] ${message}`, location, ...parameters);
        break;
      }

      case LoggerLevel.ERROR: {
        globalThis.console.error(`[Error] ${message}`, location, ...parameters);
        break;
      }

      case LoggerLevel.WARN: {
        globalThis.console.warn(`[Warn] ${message}`, location, ...parameters);
        break;
      }

      case LoggerLevel.INFO: {
        globalThis.console.info(`[Info] ${message}`, location, ...parameters);
        break;
      }

      case LoggerLevel.DEBUG: {
        globalThis.console.debug(`[Debug] ${message}`, location, ...parameters);
        break;
      }

      case LoggerLevel.TRACE: {
        globalThis.console.trace(`[Trace] ${message}`, location, ...parameters);
        break;
      }

      /* istanbul ignore next */
      default: {
        break;
      }
    }
  }
}
