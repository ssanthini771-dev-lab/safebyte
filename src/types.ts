/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

export enum CipherMethod {
  AES_GCM = 'AES-GCM (Modern Secure)',
  CAESAR = 'Caesar Cipher (Classic Shift)',
  VIGENERE = 'Vigenère Cipher (Classic Key)',
  ROT13 = 'ROT13 (Simple Rotation)',
  BASE64 = 'Base64 (Standard Encoding)',
  HEX = 'Hexadecimal (Data Encoding)',
  BINARY = 'Binary (0s and 1s)',
  MORSE = 'Morse Code'
}

export enum ActiveTab {
  TEXT = 'Text Cipher',
  FILE = 'File Encryptor'
}

export interface CaesarConfig {
  shift: number;
}

export interface VigenereConfig {
  key: string;
}

export interface AesConfig {
  passphrase: string;
}

export interface CipherState {
  inputText: string;
  outputText: string;
  cipherMethod: CipherMethod;
  isEncryptMode: boolean; // Encryption vs Decryption
  aes: AesConfig;
  caesar: CaesarConfig;
  vigenere: VigenereConfig;
}

export interface HashResult {
  algorithm: string;
  hash: string;
  loading: boolean;
}
