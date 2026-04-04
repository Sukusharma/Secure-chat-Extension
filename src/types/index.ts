// ============================================================
// types/index.ts — Shared TypeScript types for SecureChat
// All modules import from here — single source of truth
// ============================================================

// --- Encryption State ---

export interface EncryptionKey {
  /** Raw CryptoKey object from Web Crypto API */
  cryptoKey: CryptoKey;
  /** Base64 representation for display/export */
  base64: string;
  /** When this key was created */
  createdAt: number;
}

export interface EncryptResult {
  success: true;
  ciphertext: string; // "[ENC]<base64>" format
}

export interface EncryptError {
  success: false;
  error: string;
}

export type EncryptionResult = EncryptResult | EncryptError;

// --- Extension Settings (stored in chrome.storage.sync) ---

export interface SecureChatSettings {
  /** Is encryption currently active? */
  isEnabled: boolean;
  /** Base64 encoded AES-256 key */
  keyBase64: string | null;
  /** Stats */
  stats: {
    messagesEncrypted: number;
    messagesDecrypted: number;
    sessionStart: number;
  };
}

export const DEFAULT_SETTINGS: SecureChatSettings = {
  isEnabled: false,
  keyBase64: null,
  stats: {
    messagesEncrypted: 0,
    messagesDecrypted: 0,
    sessionStart: Date.now(),
  },
};

// --- Message Bus (popup ↔ content script communication) ---

export type MessageType =
  | "SETTINGS_UPDATED"
  | "GET_SETTINGS"
  | "GET_STATS"
  | "PING";

export interface ExtensionMessage {
  type: MessageType;
  payload?: Partial<SecureChatSettings>;
}

export interface ExtensionResponse {
  success: boolean;
  data?: SecureChatSettings;
  error?: string;
}

// --- DOM Selectors (WhatsApp Web — update if WA changes) ---

export const WA_SELECTORS = {
  /** Main message input box */
  messageInput: '[data-testid="conversation-compose-box-input"]',
  /** Send button */
  sendButton: '[data-testid="send"]',
  /** Message text inside a bubble */
  messageText: ".selectable-text.copyable-text",
  /** Container where new messages appear */
  chatContainer: '[data-testid="msg-container"]',
  /** Individual message bubble */
  messageBubble: '[data-testid="msg-container"]',
} as const;

// --- Crypto Constants ---

export const CRYPTO_CONFIG = {
  /** Prefix tag to identify SecureChat encrypted messages */
  ENC_PREFIX: "[ENC]",
  /** AES-GCM IV length in bytes (96 bits recommended by NIST) */
  IV_LENGTH: 12,
  /** AES key length in bits */
  KEY_LENGTH: 256,
  /** Algorithm name */
  ALGORITHM: "AES-GCM",
} as const;