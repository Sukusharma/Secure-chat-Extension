// ============================================================
// crypto/crypto.ts — AES-256-GCM Encryption Engine
// Uses ONLY the browser's built-in Web Crypto API
// No external libraries. Zero dependencies.
// ============================================================

import {
  CRYPTO_CONFIG,
  type EncryptionKey,
  type EncryptionResult,
} from "@/types";

const { ENC_PREFIX, IV_LENGTH, KEY_LENGTH, ALGORITHM } = CRYPTO_CONFIG;

// ─────────────────────────────────────────────
// KEY GENERATION
// ─────────────────────────────────────────────

/**
 * Generates a cryptographically secure AES-256-GCM key.
 * Uses window.crypto.subtle — built into every modern browser.
 *
 * Why extractable: true?
 * So we can export it to Base64 for user to share with their contact.
 */
export async function generateKey(): Promise<EncryptionKey> {
  const cryptoKey = await window.crypto.subtle.generateKey(
    {
      name: ALGORITHM,
      length: KEY_LENGTH,
    },
    true, // extractable — needed for export
    ["encrypt", "decrypt"]
  );

  const base64 = await exportKeyToBase64(cryptoKey);

  return {
    cryptoKey,
    base64,
    createdAt: Date.now(),
  };
}

/**
 * Import a Base64 string back into a usable CryptoKey.
 * This is what happens when a user pastes in their shared key.
 */
export async function importKeyFromBase64(
  base64: string
): Promise<CryptoKey> {
  const raw = base64ToUint8Array(base64);

  return window.crypto.subtle.importKey(
    "raw",
    raw.buffer as ArrayBuffer,
    { name: ALGORITHM },
    true,
    ["encrypt", "decrypt"]
  );
}

/**
 * Export a CryptoKey to Base64 string for storage / display.
 */
export async function exportKeyToBase64(cryptoKey: CryptoKey): Promise<string> {
  const raw = await window.crypto.subtle.exportKey("raw", cryptoKey);
  return uint8ArrayToBase64(new Uint8Array(raw));
}

// ─────────────────────────────────────────────
// ENCRYPT
// ─────────────────────────────────────────────

/**
 * Encrypts a plaintext message using AES-256-GCM.
 *
 * How it works:
 * 1. Generate a random 96-bit IV (different every single message — critical!)
 * 2. Encrypt the message bytes using the shared key + IV
 * 3. Prepend the IV to the ciphertext (receiver needs it to decrypt)
 * 4. Base64-encode everything → safe for WhatsApp's text field
 * 5. Prepend [ENC] tag so receiver's extension knows to decrypt it
 *
 * Output format: "[ENC]<base64(iv + ciphertext)>"
 */
export async function encryptMessage(
  plaintext: string,
  cryptoKey: CryptoKey
): Promise<EncryptionResult> {
  try {
    // Random IV — NEVER reuse an IV with the same key (GCM requirement)
    const iv = window.crypto.getRandomValues(new Uint8Array(IV_LENGTH));

    // Encode string → bytes
    const encoded = new TextEncoder().encode(plaintext);

    // Encrypt
    const encryptedBuffer = await window.crypto.subtle.encrypt(
      { name: ALGORITHM, iv },
      cryptoKey,
      encoded
    );

    // Combine: [IV (12 bytes)] + [Ciphertext + Auth Tag]
    const cipherBytes = new Uint8Array(encryptedBuffer);
    const combined = new Uint8Array(IV_LENGTH + cipherBytes.length);
    combined.set(iv, 0);
    combined.set(cipherBytes, IV_LENGTH);

    // Base64 encode → prepend [ENC] tag
    const ciphertext = ENC_PREFIX + uint8ArrayToBase64(combined);

    return { success: true, ciphertext };
  } catch (err) {
    console.error("[SecureChat] Encryption failed:", err);
    return {
      success: false,
      error: err instanceof Error ? err.message : "Encryption failed",
    };
  }
}

// ─────────────────────────────────────────────
// DECRYPT
// ─────────────────────────────────────────────

/**
 * Decrypts an [ENC]-prefixed message using AES-256-GCM.
 *
 * How it works:
 * 1. Strip the [ENC] prefix tag
 * 2. Base64-decode → get raw bytes
 * 3. Extract the IV from the first 12 bytes
 * 4. Decrypt the remaining bytes using key + extracted IV
 * 5. Decode bytes → readable string
 *
 * Returns null if decryption fails (wrong key, corrupted message, etc.)
 */
export async function decryptMessage(
  ciphertext: string,
  cryptoKey: CryptoKey
): Promise<string | null> {
  try {
    // Validate prefix
    if (!ciphertext.startsWith(ENC_PREFIX)) {
      console.warn("[SecureChat] Not an encrypted message:", ciphertext.slice(0, 20));
      return null;
    }

    // Strip [ENC] prefix → decode Base64
    const base64Payload = ciphertext.slice(ENC_PREFIX.length);
    const combined = base64ToUint8Array(base64Payload);

    // Must be at least IV_LENGTH + 1 byte
    if (combined.length <= IV_LENGTH) {
      throw new Error("Ciphertext too short — corrupted message?");
    }

    // Extract IV and encrypted data
    const iv = combined.slice(0, IV_LENGTH);
    const encryptedData = combined.slice(IV_LENGTH);

    // Decrypt
    const decryptedBuffer = await window.crypto.subtle.decrypt(
      { name: ALGORITHM, iv },
      cryptoKey,
      encryptedData
    );

    // Decode bytes → string
    return new TextDecoder().decode(decryptedBuffer);
  } catch (err) {
    // Wrong key = this will throw. That's expected behaviour.
    console.warn("[SecureChat] Decryption failed (wrong key?):", err);
    return null;
  }
}

// ─────────────────────────────────────────────
// HELPERS — Base64 ↔ Uint8Array
// ─────────────────────────────────────────────

function uint8ArrayToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

function base64ToUint8Array(base64: string): Uint8Array {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

// ─────────────────────────────────────────────
// UTILITY
// ─────────────────────────────────────────────

/**
 * Quick check: does this string look like an encrypted SecureChat message?
 */
export function isEncryptedMessage(text: string): boolean {
  return text.startsWith(ENC_PREFIX) && text.length > ENC_PREFIX.length + 10;
}