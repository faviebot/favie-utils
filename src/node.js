import path from 'node:path'
import fs from 'node:fs'
import util from 'node:util'
import crypto from 'node:crypto'
import { pipeline } from 'node:stream'
import sharp from 'sharp'
import axios from 'axios'
import { bufferToStream, isBase64, isBuffer, isNull, logger, urlToBase64 } from './shared.js'

export * from './shared.js'
export * from './browser-api.js'

/**
 Retrieves filename and directory name from a URL or import.meta.url.
 @param {string} url - The URL or import.meta.url.
 @returns {Object} - An object containing filename and dirname properties.
 */
export const __ = (url) => {
  const filename = COMMONJS ? url : new URL(url ?? import.meta.url).pathname
  const dirname = path.dirname(filename)

  return {
    filename,
    dirname
  }
}

/**
 * Computes the SHA-256 hash of a given string and returns it in hexadecimal format.
 * @param {string} string - The input string to hash.
 * @returns {string} - The SHA-256 hash of the input string in hexadecimal format.
 */
export const sha256 = (string) => {
  return crypto.createHash('sha256').update(string).digest('hex')
}

/**
 * Generates a 256-bit (32-byte) cryptographic key from a password using SHA-256 hash.
 * @param {string} password - The input password or passphrase.
 * @returns {Buffer} - A 32-byte cryptographic key derived from the password.
 */
export const getKey = (password) => {
  return crypto.createHash('sha256').update(password).digest()
}

/**
 * Encrypts a UTF-8 string using AES-256-CBC with a password-derived key.
 * @param {string} text - The plaintext to encrypt.
 * @param {string} password - The password used to derive the encryption key.
 * @returns {string} - A string containing the IV and encrypted data, separated by a colon (IV:encrypted).
 */
export const encrypt = (text, password) => {
  const iv = crypto.randomBytes(16)
  const key = getKey(password)
  const cipher = crypto.createCipheriv('aes-256-cbc', key, iv)
  const encrypted = Buffer.concat([
    cipher.update(text, 'utf8'),
    cipher.final()
  ])

  return iv.toString('hex') + ':' + encrypted.toString('hex')
}

/**
 * Decrypts AES-256-CBC encrypted data using a password-derived key.
 * @param {string} encryptedData - The encrypted string in the format "iv:encrypted", both in hex.
 * @param {string} password - The password used to derive the decryption key.
 * @returns {string} - The decrypted UTF-8 string.
 */
export const decrypt = (encryptedData, password) => {
  const [ivHex, encryptedHex] = encryptedData.split(':')
  const iv = Buffer.from(ivHex, 'hex')
  const encrypted = Buffer.from(encryptedHex, 'hex')
  const key = getKey(password)
  const decipher = crypto.createDecipheriv('aes-256-cbc', key, iv)

  const decrypted = Buffer.concat([
    decipher.update(encrypted),
    decipher.final()
  ])

  return decrypted.toString('utf8')
}

/**
 * Encrypts a UTF-8 text string using XOR cipher with the given keyword.
 * @param {string} text - The plaintext to encrypt.
 * @param {string} keyword - The keyword used for XOR encryption.
 * @returns {string} - The Base64-encoded encrypted string.
 */
export const xorEncrypt = (text, keyword) => {
  const buffer = Buffer.from(text, 'utf-8')
  const key = Buffer.from(keyword, 'utf-8')
  const result = Buffer.alloc(buffer.length)

  for (let i = 0; i < buffer.length; i++) {
    result[i] = buffer[i] ^ key[i % key.length]
  }

  return result.toString('base64')
}

/**
 * Decrypts a Base64-encoded string using XOR cipher with the given keyword.
 * @param {string} encoded - The Base64-encoded string to decrypt.
 * @param {string} keyword - The keyword used for XOR decryption (must match the encryption keyword).
 * @returns {string} - The decrypted UTF-8 string.
 */
export const xorDecrypt = (encoded, keyword) => {
  const buffer = Buffer.from(encoded, 'base64')
  const key = Buffer.from(keyword, 'utf-8')
  const result = Buffer.alloc(buffer.length)

  for (let i = 0; i < buffer.length; i++) {
    result[i] = buffer[i] ^ key[i % key.length]
  }

  return result.toString('utf-8')
}

/**
 * Downloads a file from the specified URL and saves it to the given file path.
 * @param {string} url - The URL of the file to download.
 * @param {string} filePath - The local file path where the downloaded file will be saved.
 * @returns {Promise<void>} - A promise that resolves when the download is complete.
 */
export const downloadFile = async (url, filePath) => {
  try {
    const response = await axios.get(url, {
      responseType: 'stream'
    })

    const streamPipeline = util.promisify(pipeline)
    await streamPipeline(response.data, fs.createWriteStream(filePath))
  }
  catch (error) {
    logger(error, 'downloadFile()', { url, filePath })
  }
}

/**
 * Downloads a file from the specified URL and returns its content as a buffer.
 * @param {string} url - The URL of the file to download.
 * @returns {Promise<Buffer>} - A promise that resolves to the file's buffer.
 */
export const downloadFileBuffer = async (url) => {
  try {
    const response = await axios.get(url, {
      responseType: 'arraybuffer'
    })

    return Buffer.from(response.data)
  }
  catch (error) {
    if (COMMONJS) throw error
    logger(error, 'downloadFileBuffer()', { url })
  }
}

/**
 * Writes a buffer to a file at the specified path using a stream.
 * @param {Buffer} buffer - The buffer to write to the file.
 * @param {string} filePath - The destination file path.
 * @returns {Promise<void>} - A promise that resolves when the file has been written.
 */
export const bufferToFile = async (buffer, filePath) => {
  const stream = bufferToStream(buffer)
  await streamToFile(stream, filePath)
}

/**
 * Writes data from a stream to a file asynchronously.
 * @param {ReadableStream} stream - The stream source to write from.
 * @param {string} filePath - The file path where the stream data will be written.
 * @returns {Promise} - Resolves on successful write completion, rejects on error.
 */
export const streamToFile = async (stream, filePath) => {
  return new Promise((resolve, reject) => {
    const writer = fs.createWriteStream(filePath)

    stream.pipe(writer)

    writer.on('finish', resolve)
    writer.on('error', reject)
  })
}

/**
 * Creates a thumbnail from a given file, which can be a Buffer, a Base64 string, or a data URL.
 * It resizes the image if a resize dimension is provided and sets the image quality.
 * @param {Buffer|string} file - The file or URL to be processed.
 * @param {number|boolean} resize - The dimensions to resize the image to, or false to skip resizing.
 * @param {number} [quality=100] - The quality of the output JPEG image.
 * @returns {Promise<Buffer>} - A promise that resolves with the thumbnail as a buffer, or logs an error if unsuccessful.
 */
export const getThumbnail = async (file, resize, quality = 100) => {
  try {
    const fileBuffer = isBuffer(file)
      ? file
      : isBase64(file)
        ? Buffer.from(urlToBase64(file), 'base64')
        : null

    if (isNull(fileBuffer)) {
      throw new Error('Invalid file buffer')
    }

    let image = sharp(fileBuffer)

    if (resize) {
      image = image.resize(resize)
    }

    return await image.jpeg({ quality }).toBuffer()
  } catch (error) {
    logger(error, COMMONJS ? 'getThumbnail' : 'getThumbnail()', { file, resize, quality })
  }
}
