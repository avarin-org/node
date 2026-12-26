/**
 * Supported Authentication Methods Reference Values.
 */
export type AuthenticationMethodReference =
  | "face"
  | "fpt"
  | "geo"
  | "hwk"
  | "iris"
  | "kba"
  | "mca"
  | "mfa"
  | "otp"
  | "pin"
  | "pop"
  | "pwd"
  | "rba"
  | "retina"
  | "sc"
  | "sms"
  | "swk"
  | "tel"
  | "user"
  | "vbm"
  | "wia"
  | (string & {});
