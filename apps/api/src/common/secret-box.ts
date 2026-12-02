import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { ProblemException } from './problem.filter.js';

/**
 * Encryption at rest for secrets the application must read back: TOTP seeds
 * and monitor secret headers. AES-256-GCM, a fresh 96-bit IV per value, and a
 * one-byte version so the key can be rotated.
 *
 * The key comes from DATA_ENCRYPTION_KEY (32 bytes, base64) in the platform's
 * secret store. Interim for ADR-008: AWS KMS will wrap per-record data keys
 * once the AWS account exists (decision DL-010). The ciphertext format is
 * versioned so stored values can be migrated.
 *
 * Layout: [version 1][iv 12][auth tag 16][ciphertext].
 */
const VERSION = 1;

export class SecretBox {
  private readonly key: Buffer | null;

  constructor(base64Key: string | undefined) {
    if (!base64Key) {
      this.key = null;
      return;
    }
    const key = Buffer.from(base64Key, 'base64');
    if (key.length !== 32) throw new Error('DATA_ENCRYPTION_KEY must be 32 bytes, base64-encoded');
    this.key = key;
  }

  get available(): boolean {
    return this.key !== null;
  }

  seal(plaintext: Buffer | string, context: string): Buffer {
    const key = this.requireKey();
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', key, iv);
    // The context (e.g. "totp:<user id>") is bound as associated data, so a
    // ciphertext copied onto another row fails to decrypt.
    cipher.setAAD(Buffer.from(context));
    const body = Buffer.concat([cipher.update(typeof plaintext === 'string' ? Buffer.from(plaintext) : plaintext), cipher.final()]);
    return Buffer.concat([Buffer.from([VERSION]), iv, cipher.getAuthTag(), body]);
  }

  open(sealed: Buffer, context: string): Buffer {
    const key = this.requireKey();
    if (sealed[0] !== VERSION || sealed.length < 29) throw new Error('unsupported ciphertext');
    const decipher = createDecipheriv('aes-256-gcm', key, sealed.subarray(1, 13));
    decipher.setAAD(Buffer.from(context));
    decipher.setAuthTag(sealed.subarray(13, 29));
    return Buffer.concat([decipher.update(sealed.subarray(29)), decipher.final()]);
  }

  private requireKey(): Buffer {
    if (!this.key) {
      throw new ProblemException(503, 'encryption-unavailable', 'Not available', 'This feature needs encryption to be configured on the server. Contact support.');
    }
    return this.key;
  }
}

export const SECRET_BOX = Symbol('SECRET_BOX');
