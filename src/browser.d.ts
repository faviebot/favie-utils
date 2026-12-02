export function isBuffer(variable: unknown): boolean;
export function bufferToStream(buffer: Uint8Array): ReadableStream<Uint8Array>;
export function fileToBase64(file: File, url?: boolean): Promise<string>;
export function base64ToFile(base64: string): Uint8Array | undefined;
export function writeFile(
  filePath: string,
  data: any,
  options?: { flag?: string }
): Promise<false>;
