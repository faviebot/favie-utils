import { promises as fs } from 'node:fs'
import { Readable } from 'node:stream'
import { inspect } from 'node:util'
import * as browser from './browser-platform.js'

export const objectToText = (object, depth = 5) => {
  return typeof window === 'undefined'
    ? inspect(object, { depth })
    : browser.objectToText(object, depth)
}

export const bufferToStream = (buffer) => {
  return typeof window === 'undefined'
    ? new Readable({
      read () {
        this.push(buffer)
        this.push(null)
      }
    })
    : browser.bufferToStream(buffer)
}

export const decodeBase64 = (base64) => {
  return typeof window === 'undefined'
    ? Buffer.from(base64, 'base64')
    : browser.decodeBase64(base64)
}

export const fileSystem = {
  async write(filePath, data, options) {
    const directoryPath = filePath.substring(0, filePath.lastIndexOf('/'))

    await fs.mkdir(directoryPath, { recursive: true })
    await fs.writeFile(filePath, data, options)
  },

  getLogPath(logType) {
    const logDate = new Date().toISOString().slice(0, 10).replace(/-/g, '')
    return `/${process.cwd()}/logs/${logDate}.${logType}`
  }
}
