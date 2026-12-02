import type { Readable } from 'node:stream';
import type { Buffer, File } from 'node:buffer';

/**
 * Retrieves filename and directory name from a URL or import.meta.url.
 * @param url - The URL or import.meta.url.
 * @returns An object containing filename and dirname properties.
 */
export function __(url?: string): { filename: string; dirname: string };

/**
 * Checks if a given variable is an instance of Buffer.
 * @param variable - The variable to check.
 * @returns True if the variable is a Buffer, false otherwise.
 */
export function isBuffer(variable: unknown): variable is Buffer;

/**
 * Computes the SHA-256 hash of a given string and returns it in hexadecimal format.
 * @param string - The input string to hash.
 * @returns The SHA-256 hash of the input string in hexadecimal format.
 */
export function sha256(string: string): string;

/**
 * Generates a 256-bit (32-byte) cryptographic key from a password using SHA-256 hash.
 * @param {string} password - The input password or passphrase.
 * @returns {Buffer} - A 32-byte cryptographic key derived from the password.
 */
export function getKey(password: string): Buffer;

/**
 * Encrypts a UTF-8 string using AES-256-CBC with a password-derived key.
 * @param {string} text - The plaintext to encrypt.
 * @param {string} password - The password used to derive the encryption key.
 * @returns {string} - A string containing the IV and encrypted data, separated by a colon (IV:encrypted).
 */
export function encrypt(text: string, password: string): string;

/**
 * Decrypts AES-256-CBC encrypted data using a password-derived key.
 * @param {string} encryptedData - The encrypted string in the format "iv:encrypted", both in hex.
 * @param {string} password - The password used to derive the decryption key.
 * @returns {string} - The decrypted UTF-8 string.
 */
export function decrypt(encryptedData: string, password: string): string;

/**
 * Encrypts a UTF-8 text string using XOR cipher with the given keyword.
 * @param {string} text - The plaintext to encrypt.
 * @param {string} keyword - The keyword used for XOR encryption.
 * @returns {string} - The Base64-encoded encrypted string.
 */
export function xorEncrypt(text: string, keyword: string): string;

/**
 * Decrypts a Base64-encoded string using XOR cipher with the given keyword.
 * @param {string} encoded - The Base64-encoded string to decrypt.
 * @param {string} keyword - The keyword used for XOR decryption (must match the encryption keyword).
 * @returns {string} - The decrypted UTF-8 string.
 */
export function xorDecrypt(encoded: string, keyword: string): string;

/**
 * Downloads a file from the specified URL and saves it to the given file path.
 * @param {string} url - The URL of the file to download.
 * @param {string} filePath - The local file path where the downloaded file will be saved.
 * @returns {Promise<void>} - A promise that resolves when the download is complete.
 */
export function downloadFile(url: string, filePath: string): Promise<void>;

/**
 * Downloads a file from the specified URL and returns its content as a buffer.
 * @param {string} url - The URL of the file to download.
 * @returns {Promise<Buffer>} - A promise that resolves to the file's buffer.
 */
export function downloadFileBuffer(url: string): Promise<Buffer | undefined>;

/**
 * Writes a buffer to a file at the specified path using a stream.
 * @param {Buffer} buffer - The buffer to write to the file.
 * @param {string} filePath - The destination file path.
 * @returns {Promise<void>} - A promise that resolves when the file has been written.
 */
export function bufferToFile(buffer: Buffer, filePath: string): Promise<void>;

/**
 * Converts a buffer into a stream based on the environment.
 * @param buffer - The buffer to be converted into a stream.
 * @returns A stream that emits the buffer's content.
 */
export function bufferToStream(buffer: Buffer | Uint8Array): Readable | ReadableStream;

/**
 * Writes data from a stream to a file asynchronously.
 * @param stream - The stream source to write from.
 * @param filePath - The file path where the stream data will be written.
 * @returns Resolves on successful write completion, rejects on error.
 */
export function streamToFile(stream: Readable | ReadableStream, filePath: string): Promise<void>;

/**
 * Converts a file object to a Base64-encoded string asynchronously, optionally including the data URL prefix.
 * @param file - The file object to convert.
 * @param url - Whether to include the full data URL prefix in the result.
 * @returns A promise that resolves with the Base64-encoded string or the full data URL if specified.
 */
export function fileToBase64(file: File, url?: boolean): Promise<string>;

/**
 * Converts a Base64-encoded string to a binary format.
 * @param base64 - The Base64 string to convert.
 * @returns The binary representation of the Base64 string, either as Buffer or Uint8Array.
 */
export function base64ToFile(base64: string): Buffer | Uint8Array | undefined;

/**
 * Asynchronously writes data to a file only if the environment is not a browser.
 * @param filePath - Path where the data will be written.
 * @param data - Content to write to the file.
 * @param options - Write options, defaults to appending if the file exists.
 * @returns False in browser environments.
 */
export function writeFile(
  filePath: string,
  data: any,
  options?: { flag?: string }
): Promise<false | undefined>;

/**
 * Creates a thumbnail from a given file, which can be a Buffer, a Base64 string, or a data URL.
 * @param file - The file or URL to be processed.
 * @param resize - The dimensions to resize the image to, or false to skip resizing.
 * @param quality - The quality of the output JPEG image.
 * @returns A promise that resolves with the thumbnail as a buffer.
 */
export function getThumbnail(
  file: Buffer | string,
  resize: number | boolean | { width?: number; height?: number },
  quality?: number
): Promise<Buffer | undefined>;
