/**
 * Supported Logging levels.
 */
export enum LoggerLevel {
  /**
   * Indicates an error that crashes the system.
   */
  FATAL = 0,

  /**
   * Indicates an error on the business rules of the system.
   */
  ERROR = 1,

  /**
   * Indicates that something happened on the system that should be further investigated.
   */
  WARN = 2,

  /**
   * Indicates an action performed by the system.
   */
  INFO = 3,

  /**
   * Displays information for debugging purposes.
   */
  DEBUG = 4,

  /**
   * Granular information about the process executed by the system.
   */
  TRACE = 5,
}
