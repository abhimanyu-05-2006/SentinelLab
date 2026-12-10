import crypto from 'node:crypto';

// Ephemeral fallback key if SENTINELLAB_CREDENTIAL_KEY is not configured in process.env
const EPHEMERAL_KEY_SEED = crypto.randomBytes(32);

function resolveEncryptionKey(): Buffer {
  const configured =
    process.env.SENTINELLAB_CREDENTIAL_KEY?.trim() ||
    process.env.SENTINELLAB_SESSION_SECRET?.trim();
  if (configured && configured.length >= 16) {
    return crypto.createHash('sha256').update(configured).digest();
  }
  return EPHEMERAL_KEY_SEED;
}

export interface EncryptedPayload {
  alg: 'aes-256-gcm';
  iv: string;
  tag: string;
  ciphertext: string;
}

export function encryptCredentialSecret(plaintext: string): EncryptedPayload {
  const key = resolveEncryptionKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();

  return {
    alg: 'aes-256-gcm',
    iv: iv.toString('base64'),
    tag: tag.toString('base64'),
    ciphertext: encrypted.toString('base64'),
  };
}

export function decryptCredentialSecret(payload: EncryptedPayload): string {
  const key = resolveEncryptionKey();
  const iv = Buffer.from(payload.iv, 'base64');
  const tag = Buffer.from(payload.tag, 'base64');
  const ciphertext = Buffer.from(payload.ciphertext, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
  decipher.setAuthTag(tag);
  const decrypted = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
  return decrypted.toString('utf8');
}

export function maskSecretHint(secret: string): string {
  const trimmed = secret.trim();
  if (!trimmed) return '';
  if (trimmed.length <= 6) return '••••';
  return `••••${trimmed.slice(-4)}`;
}
