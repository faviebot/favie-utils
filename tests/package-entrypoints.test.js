import { runInNewContext } from 'node:vm'
import { build } from 'esbuild'
import { expect, test } from 'vitest'

test.each([
  ['ESM', "import * as utils from 'favie-utils'"],
  ['CommonJS', "const utils = require('favie-utils')"]
])('bundles the root %s import for browsers without Node.js modules', async (_, importCode) => {
  const { metafile, outputFiles } = await build({
    stdin: {
      contents: `${importCode}; globalThis.utils = utils`,
      resolveDir: process.cwd()
    },
    bundle: true,
    platform: 'browser',
    metafile: true,
    write: false
  })

  expect(Object.values(metafile.outputs).flatMap(output => output.imports)).toEqual([])
  const context = { window: {}, atob, Blob }
  runInNewContext(outputFiles[0].text, context)

  const { utils } = context
  expect(utils.isBrowser()).toBe(true)
  expect(utils.isBuffer(new Uint8Array([1]))).toBe(false)
  expect([...utils.base64ToFile('aGk=')]).toEqual([104, 105])
  expect(utils.objectToText({ ready: true })).toBe('{"ready": true}')
  expect(utils.bufferToStream(new Uint8Array([1])).getReader).toBeTypeOf('function')
  await expect(utils.writeFile('/unused', 'data')).resolves.toBe(false)
  expect(utils).not.toHaveProperty('getThumbnail')
  expect(utils).not.toHaveProperty('downloadFile')
})
