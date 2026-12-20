/** UTF-8 encoder so the core can own a wipeable buffer without DOM or Node APIs. */
export function utf8Encode(input: string): Uint8Array {
  const length = input.length;
  let ascii = true;
  for (let i = 0; i < length; i++) {
    if (input.charCodeAt(i) > 0x7f) {
      ascii = false;
      break;
    }
  }
  if (ascii) {
    const bytes = new Uint8Array(length);
    for (let i = 0; i < length; i++) bytes[i] = input.charCodeAt(i);
    return bytes;
  }

  const bytes = new Uint8Array(length * 3);
  let offset = 0;
  for (let i = 0; i < length; i++) {
    let code = input.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < length) {
      const next = input.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i++;
      }
    }
    if (code <= 0x7f) {
      bytes[offset++] = code;
    } else if (code <= 0x7ff) {
      bytes[offset++] = 0xc0 | (code >> 6);
      bytes[offset++] = 0x80 | (code & 0x3f);
    } else if (code <= 0xffff) {
      bytes[offset++] = 0xe0 | (code >> 12);
      bytes[offset++] = 0x80 | ((code >> 6) & 0x3f);
      bytes[offset++] = 0x80 | (code & 0x3f);
    } else {
      bytes[offset++] = 0xf0 | (code >> 18);
      bytes[offset++] = 0x80 | ((code >> 12) & 0x3f);
      bytes[offset++] = 0x80 | ((code >> 6) & 0x3f);
      bytes[offset++] = 0x80 | (code & 0x3f);
    }
  }
  return bytes.slice(0, offset);
}

/** Byte length of the same encoding `utf8Encode` writes, without allocating the buffer. */
export function utf8ByteLength(input: string): number {
  const length = input.length;
  let bytes = 0;
  for (let i = 0; i < length; i++) {
    let code = input.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < length) {
      const next = input.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        code = 0x10000 + ((code - 0xd800) << 10) + (next - 0xdc00);
        i++;
      }
    }
    if (code <= 0x7f) bytes += 1;
    else if (code <= 0x7ff) bytes += 2;
    else if (code <= 0xffff) bytes += 3;
    else bytes += 4;
  }
  return bytes;
}

export function wipe(buffer: Uint8Array): void {
  buffer.fill(0);
}
