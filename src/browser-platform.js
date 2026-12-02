/**
 * Formats an object with circular references and a depth limit.
 * Arrays and objects are processed recursively to a specified depth to avoid infinite loops.
 * @param {Object|Array} object - The object or array to stringify.
 * @param {number} depth - The maximum depth to traverse in the object, default is 5.
 * @returns {string} - A string representation of the object or array.
 */
export const objectToText = (object, depth = 5) => {
  const seen = new WeakSet()

  const stringify = (obj, currentDepth) => {
    if (currentDepth > depth) {
      return '...'
    }
    if (typeof obj !== 'object' || obj === null) {
      return JSON.stringify(obj)
    }
    if (seen.has(obj)) {
      return '[Circular]'
    }

    seen.add(obj)

    const isArray = Array.isArray(obj)
    const data = isArray ? obj : Object.keys(obj)

    const result = data.map(key => {
      const value = isArray ? key : obj[key]
      return (
        isArray ? '' : `"${key}": `
      ) + stringify(value, currentDepth + 1)
    })

    seen.delete(obj)

    return (isArray ? '[' : '{') + result.join(', ') + (isArray ? ']' : '}')
  }

  return stringify(object, 0)
}

export const bufferToStream = (buffer) => new Blob([buffer]).stream()

export const decodeBase64 = (base64) => {
  const binaryString = atob(base64)
  const bytes = new Uint8Array(binaryString.length)

  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = binaryString.charCodeAt(i)
  }

  return bytes
}

export const fileSystem = undefined
