/**
 * Supported Identity Provider Error Codes.
 */
export type ErrorCode =
  | "invalid_request"
  | "method_not_allowed"
  | "not_found"
  | "server_error"
  | "unsupported_media_type"
  | (string & {});
