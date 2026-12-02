import { runInNewContext } from 'node:vm'
import { createRequire } from 'node:module'
import { build } from 'esbuild'
import sharp from 'sharp'
import { expect, test } from 'vitest'
import * as nodeEsm from 'favie-utils'

const nodeCommonJS = createRequire(import.meta.url)('favie-utils')
const uuidCases = [
  ['550e8400-e29b-41d4-a716-446655440000', true],
  ['550E8400-E29B-41D4-A716-446655440000', true],
  ['00000000-0000-0000-0000-000000000000', true],
  ['550e8400-e29b-41d4-0716-446655440000', false],
  ['not-a-uuid', false],
  [null, false],
  [42, false]
]

test.each([['ESM', nodeEsm], ['CommonJS', nodeCommonJS]])(
  'validates UUIDs and creates JPEG thumbnails through the Node %s entry point',
  async (_, utils) => {
    for (const [value, valid] of uuidCases) {
      expect(utils.isUUID(value)).toBe(valid)
    }

    const input = await sharp({
      create: { width: 600, height: 500, channels: 3, background: 'white' }
    }).png().toBuffer()
    const base64 = input.toString('base64')

    for (const source of [input, base64, `data:image/png;base64,${base64}`]) {
      const output = await utils.getThumbnail(source, { height: 250 }, 75)
      expect(await sharp(output).metadata()).toMatchObject({
        format: 'jpeg', width: 300, height: 250
      })
    }
  }
)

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
  expect(Object.keys(metafile.inputs).some(path => /sharp|libvips|\.node$/.test(path))).toBe(false)
  const context = { window: {}, atob, Blob }
  runInNewContext(outputFiles[0].text, context)

  const { utils } = context
  expect(utils.isBrowser()).toBe(true)
  for (const [value, valid] of uuidCases) {
    expect(utils.isUUID(value)).toBe(valid)
  }
  expect(utils.isBuffer(new Uint8Array([1]))).toBe(false)
  expect([...utils.base64ToFile('aGk=')]).toEqual([104, 105])
  expect(utils.objectToText({ ready: true })).toBe('{"ready": true}')
  expect(utils.bufferToStream(new Uint8Array([1])).getReader).toBeTypeOf('function')
  await expect(utils.writeFile('/unused', 'data')).resolves.toBe(false)
  expect(utils).not.toHaveProperty('getThumbnail')
  expect(utils).not.toHaveProperty('downloadFile')
})
