import { isBrowser, logger } from './shared.js'

/**
 * Converts a file object to a Base64-encoded string asynchronously, optionally including the data URL prefix.
 * @param {File} file - The file object to convert.
 * @param {boolean} [url=false] - Whether to include the full data URL prefix in the result.
 * @returns {Promise<string>} - A promise that resolves with the Base64-encoded string or the full data URL if specified, or rejects with an error.
 */
export const fileToBase64 = async (file, url = false) => {
  try {
    return new Promise((resolve, reject) => {
      const reader = new FileReader()

      reader.readAsDataURL(file)
      reader.onload = () => resolve(
        url
          ? reader.result
          : reader.result.split('base64,').at(1)
      )
      reader.onerror = error => reject(error)
    })
  } catch (error) {
    logger(error, COMMONJS ? 'fileToBase64' : 'fileToBase64()', { file, url })
  }
}

/**
 * Clears the current text selection in the browser window.
 * If not running in a browser environment, the function does nothing.
 */
export const clearSelection = () => {
  if (!isBrowser()) {
    return false
  }

  const selection = window.getSelection()

  if (selection) {
    selection.removeAllRanges()
  }
}
