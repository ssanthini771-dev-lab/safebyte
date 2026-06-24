/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

// Hex utility
export function bufToHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBuf(hex: string): Uint8Array {
  const trimmed = hex.replace(/[\s:]/g, '');
  if (trimmed.length % 2 !== 0) throw new Error('Invalid hex format');
  const view = new Uint8Array(trimmed.length / 2);
  for (let i = 0; i < trimmed.length; i += 2) {
    view[i / 2] = parseInt(trimmed.substring(i, i + 2), 16);
  }
  return view;
}

// Base64 utility
export function bufToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binString = '';
  for (let i = 0; i < bytes.length; i++) {
    binString += String.fromCharCode(bytes[i]);
  }
  return btoa(binString);
}

export function base64ToBuf(b64: string): Uint8Array {
  const binString = atob(b64);
  const len = binString.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binString.charCodeAt(i);
  }
  return bytes;
}

/**
 * Modern Cryptography (AES-GCM with PBKDF2 Key Derivation)
 */

async function deriveKey(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const enc = new TextEncoder();
  const passwordKeyMaterial = await window.crypto.subtle.importKey(
    'raw',
    enc.encode(passphrase),
    { name: 'PBKDF2' },
    false,
    ['deriveKey']
  );

  return window.crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: salt,
      iterations: 100000,
      hash: 'SHA-256'
    },
    passwordKeyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

// Generates an packed structure: AES_GCM_v1:<hex(salt)>:<hex(iv)>:<hex(ciphertext)>
export async function encryptAESGCM(plaintext: string, passphrase: string): Promise<string> {
  if (!passphrase) throw new Error('Password or passphrase is required for AES-GCM');
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt);

  const enc = new TextEncoder();
  const encryptedBuffer = await window.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv,
      tagLength: 128
    },
    key,
    enc.encode(plaintext)
  );

  const hexSalt = bufToHex(salt.buffer);
  const hexIv = bufToHex(iv.buffer);
  const hexCiphertext = bufToHex(encryptedBuffer);

  return `AES_GCM_v1:${hexSalt}:${hexIv}:${hexCiphertext}`;
}

export async function decryptAESGCM(payload: string, passphrase: string): Promise<string> {
  if (!passphrase) throw new Error('Password is required for decryption');
  if (!payload.startsWith('AES_GCM_v1:')) {
    throw new Error('Unsupported payload format. Must begin with AES_GCM_v1:');
  }

  const parts = payload.split(':');
  if (parts.length !== 4) {
    throw new Error('Corrupted or invalid encrypted payload layout');
  }

  const [, hexSalt, hexIv, hexCiphertext] = parts;
  const salt = hexToBuf(hexSalt);
  const iv = hexToBuf(hexIv);
  const ciphertext = hexToBuf(hexCiphertext);

  const key = await deriveKey(passphrase, salt);

  const decryptedBuffer = await window.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: iv,
      tagLength: 128
    },
    key,
    ciphertext
  );

  return new TextDecoder().decode(decryptedBuffer);
}

/**
 * File Specific AES-GCM Operations
 * Bundled format saved as an ArrayBuffer containing:
 * - Signature: [16 bytes] "AES_GCM_FILE_v1" (padded with spaces)
 * - Salt: [16 bytes]
 * - IV: [12 bytes]
 * - Ciphertext: [Remaining bytes]
 */
const FILE_SIGNATURE_TEXT = "AES_GCM_FILE_v1 "; // exactly 16 bytes encoded in UTF-8
export async function encryptFileAESGCM(fileBuffer: ArrayBuffer, passphrase: string): Promise<ArrayBuffer> {
  const enc = new TextEncoder();
  const salt = window.crypto.getRandomValues(new Uint8Array(16));
  const iv = window.crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(passphrase, salt);

  const ciphertextBuffer = await window.crypto.subtle.encrypt(
    {
      name: 'AES-GCM',
      iv: iv,
      tagLength: 128
    },
    key,
    fileBuffer
  );

  const signatureBytes = enc.encode(FILE_SIGNATURE_TEXT);
  const totalLength = signatureBytes.byteLength + salt.byteLength + iv.byteLength + ciphertextBuffer.byteLength;
  const resultBuffer = new ArrayBuffer(totalLength);
  const resultView = new Uint8Array(resultBuffer);

  let offset = 0;
  resultView.set(signatureBytes, offset); offset += signatureBytes.byteLength;
  resultView.set(salt, offset); offset += salt.byteLength;
  resultView.set(iv, offset); offset += iv.byteLength;
  resultView.set(new Uint8Array(ciphertextBuffer), offset);

  return resultBuffer;
}

export async function decryptFileAESGCM(encryptedBuffer: ArrayBuffer, passphrase: string): Promise<ArrayBuffer> {
  const dataView = new Uint8Array(encryptedBuffer);
  if (dataView.byteLength < 44) {
    throw new Error('File is too small to be a valid ciphertext payload');
  }

  const dec = new TextDecoder();
  const signatureBytes = dataView.slice(0, 16);
  const signature = dec.decode(signatureBytes);

  if (signature !== FILE_SIGNATURE_TEXT) {
    throw new Error('Invalid file format. The uploaded file is either not encrypted or is corrupted.');
  }

  const salt = dataView.slice(16, 32);
  const iv = dataView.slice(32, 44);
  const ciphertext = dataView.slice(44);

  const key = await deriveKey(passphrase, salt);

  return window.crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: iv,
      tagLength: 128
    },
    key,
    ciphertext
  );
}

/**
 * Classical Cryptography
 */

export function caesarEncrypt(text: string, shift: number): string {
  const s = ((shift % 26) + 26) % 26;
  return text.split('').map(char => {
    const code = char.charCodeAt(0);
    if (code >= 65 && code <= 90) {
      return String.fromCharCode(((code - 65 + s) % 26) + 65);
    } else if (code >= 97 && code <= 122) {
      return String.fromCharCode(((code - 97 + s) % 26) + 97);
    }
    return char;
  }).join('');
}

export function caesarDecrypt(text: string, shift: number): string {
  return caesarEncrypt(text, -shift);
}

export function vigenereEncrypt(text: string, key: string): string {
  if (!key) return text;
  const cleanKey = key.toLowerCase().replace(/[^a-z]/g, '');
  if (cleanKey.length === 0) return text;

  let keyIndex = 0;
  return text.split('').map(char => {
    const code = char.charCodeAt(0);
    const keyShift = cleanKey.charCodeAt(keyIndex % cleanKey.length) - 97;

    if (code >= 65 && code <= 90) {
      keyIndex++;
      return String.fromCharCode(((code - 65 + keyShift) % 26) + 65);
    } else if (code >= 97 && code <= 122) {
      keyIndex++;
      return String.fromCharCode(((code - 97 + keyShift) % 26) + 97);
    }
    return char;
  }).join('');
}

export function vigenereDecrypt(text: string, key: string): string {
  if (!key) return text;
  const cleanKey = key.toLowerCase().replace(/[^a-z]/g, '');
  if (cleanKey.length === 0) return text;

  let keyIndex = 0;
  return text.split('').map(char => {
    const code = char.charCodeAt(0);
    const keyShift = cleanKey.charCodeAt(keyIndex % cleanKey.length) - 97;

    if (code >= 65 && code <= 90) {
      keyIndex++;
      return String.fromCharCode(((code - 65 + 26 - keyShift) % 26) + 65);
    } else if (code >= 97 && code <= 122) {
      keyIndex++;
      return String.fromCharCode(((code - 97 + 26 - keyShift) % 26) + 97);
    }
    return char;
  }).join('');
}

export function rot13(text: string): string {
  return caesarEncrypt(text, 13);
}

/**
 * Encodings & Alphabets
 */

export function base64Encrypt(text: string): string {
  try {
    const bytes = new TextEncoder().encode(text);
    return bufToBase64(bytes.buffer);
  } catch (e) {
    return 'Error creating Base64 encoding';
  }
}

export function base64Decrypt(text: string): string {
  try {
    const bytes = base64ToBuf(text);
    return new TextDecoder().decode(bytes);
  } catch (e) {
    return 'Invalid structure for Base64 payload';
  }
}

export function hexEncrypt(text: string): string {
  try {
    const bytes = new TextEncoder().encode(text);
    return bufToHex(bytes.buffer);
  } catch (e) {
    return 'Error generating hex layout';
  }
}

export function hexDecrypt(text: string): string {
  try {
    const bytes = hexToBuf(text);
    return new TextDecoder().decode(bytes);
  } catch (e) {
    return 'Invalid hexadecimal data input';
  }
}

export function binaryEncrypt(text: string): string {
  const bytes = new TextEncoder().encode(text);
  return Array.from(bytes)
    .map(b => b.toString(2).padStart(8, '0'))
    .join(' ');
}

export function binaryDecrypt(text: string): string {
  try {
    const parts = text.trim().split(/\s+/);
    if (parts.length === 1 && parts[0] === '') return '';
    const bytes = new Uint8Array(parts.length);
    for (let i = 0; i < parts.length; i++) {
      if (!/^[01]{8}$/.test(parts[i])) {
        throw new Error('Binary requires byte sequences');
      }
      bytes[i] = parseInt(parts[i], 2);
    }
    return new TextDecoder().decode(bytes);
  } catch (e) {
    return 'Error: Invalid binary format (must represent 8-bit sequences separated by spaces)';
  }
}

const MORSE_CODE_MAP: { [key: string]: string } = {
  'A': '.-', 'B': '-...', 'C': '-.-.', 'D': '-..', 'E': '.', 'F': '..-.',
  'G': '--.', 'H': '....', 'I': '..', 'J': '.---', 'K': '-.-', 'L': '.-..',
  'M': '--', 'N': '-.', 'O': '---', 'P': '.--.', 'Q': '--.-', 'R': '.-.',
  'S': '...', 'T': '-', 'U': '..-', 'V': '...-', 'W': '.--', 'X': '-..-',
  'Y': '-.--', 'Z': '--..',
  '1': '.----', '2': '..---', '3': '...--', '4': '....-', '5': '.....',
  '6': '-....', '7': '--...', '8': '---..', '9': '----.', '0': '-----',
  '.': '.-.-.-', ',': '--..--', '?': '..--..', "'": '.----.', '/': '-..-.',
  '(': '-.--.', ')': '-.--.-', '&': '.-...', ':': '---...', ';': '-.-.-.',
  '=': '-...-', '+': '.-.-.', '-': '-....-', '_': '..--.-', '"': '.-..-.',
  '@': '.--.-.', ' ': '/'
};

const REVERSE_MORSE_MAP = Object.fromEntries(
  Object.entries(MORSE_CODE_MAP).map(([k, v]) => [v, k])
);

export function morseEncrypt(text: string): string {
  return text.toUpperCase().split('').map(char => {
    return MORSE_CODE_MAP[char] || char;
  }).join(' ');
}

export function morseDecrypt(text: string): string {
  try {
    const words = text.trim().split(' / ');
    return words.map(word => {
      const letters = word.split(/\s+/);
      return letters.map(letter => {
        if (letter === '') return '';
        if (REVERSE_MORSE_MAP[letter]) return REVERSE_MORSE_MAP[letter];
        return letter;
      }).join('');
    }).join(' ');
  } catch (e) {
    return 'Invalid morse encoding';
  }
}

/**
 * Native Subtle Crypto Hash calculation
 */
export async function calculateHash(text: string, algorithm: 'SHA-256' | 'SHA-512' | 'SHA-1'): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(text);
  const hashBuffer = await window.crypto.subtle.digest(algorithm, data);
  return bufToHex(hashBuffer);
}

export async function calculateFileHash(buffer: ArrayBuffer, algorithm: 'SHA-256' | 'SHA-512' | 'SHA-1'): Promise<string> {
  const hashBuffer = await window.crypto.subtle.digest(algorithm, buffer);
  return bufToHex(hashBuffer);
}
