import type { Constructor } from "@avarin/primitives/types";

import type { KeyManagementAlgorithm } from "../../../../jwa/jwe/alg/key-management-algorithm.type.ts";
import type { ContentEncryptionAlgorithm } from "../../../../jwa/jwe/enc/content-encryption-algorithm.type.ts";
import type { CompressionAlgorithm } from "../../../../jwa/jwe/zip/compression-algorithm.type.ts";
import type { JsonWebKey } from "../../../../jwk/jsonwebkey.ts";
import type { JsonWebEncryptionHeader } from "../../../header/jsonwebencryption.header.ts";

/**
 * General JSON Web Encryption deserialize options Recipient.
 */
export interface DeserializeOptionsRecipient {
  /**
   * JSON Web Key.
   */
  readonly jsonWebKey?: JsonWebKey;

  /**
   * Expected JSON Web Encryption Key Management Algorithms.
   */
  readonly expectedKeyManagementAlgorithms?: KeyManagementAlgorithm[];

  /**
   * Expected JSON Web Encryption Content Encryption Algorithms.
   */
  readonly expectedContentEncryptionAlgorithms?: ContentEncryptionAlgorithm[];

  /**
   * Expected JSON Web Encryption Compression Algorithms.
   */
  readonly expectedCompressionAlgorithms?: CompressionAlgorithm[];
}

/**
 * General JSON Web Encryption deserialize options.
 */
export interface DeserializeOptions<T extends JsonWebEncryptionHeader = JsonWebEncryptionHeader> {
  /**
   * Detached Ciphertext.
   */
  readonly detachedCiphertext?: Buffer;

  /**
   * Custom JSON Web Encryption Header Constructor.
   */
  readonly HeaderConstructor?: Constructor<T>;

  /**
   * Recipients options.
   */
  readonly recipients?: DeserializeOptionsRecipient[];
}
