/**
 * Supported Identity Provider Error Codes.
 */
export type ErrorCode =
  | "access_denied"
  | "account_selection_required"
  | "consent_required"
  | "interaction_required"
  | "invalid_client"
  | "invalid_request"
  | "login_required"
  | "method_not_allowed"
  | "not_found"
  | "server_error"
  | "unauthorized_client"
  | "unsupported_media_type"
  | "unsupported_response_type"
  | (string & {});
