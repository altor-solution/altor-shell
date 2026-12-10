// PNG codec for the visual gate, Node built-ins only. Decodes 8-bit non-interlaced RGB / RGBA (filter types 0-4) into
// RGBA, and encodes RGBA. Anything else throws, which the gate reports as a tool failure.
import zlib from 'node:zlib';

const SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

/** An RGBA image: `data` holds width * height * 4 bytes, row-major. */
export function makeImage(width, height, fill = [0, 0, 0, 255]) {
  const data = new Uint8Array(width * height * 4);
  for (let i = 0; i < data.length; i += 4) data.set(fill, i);
  return { width, height, data };
}

export function cloneImage(img) {
  return { width: img.width, height: img.height, data: new Uint8Array(img.data) };
}

function paeth(a, b, c) {
  const p = a + b - c;
  const pa = Math.abs(p - a), pb = Math.abs(p - b), pc = Math.abs(p - c);
  if (pa <= pb && pa <= pc) return a;
  return pb <= pc ? b : c;
}

/** Decodes a PNG buffer into an RGBA image. */
export function decodePng(buf) {
  if (!Buffer.isBuffer(buf)) buf = Buffer.from(buf);
  if (buf.length < 8 || !buf.subarray(0, 8).equals(SIGNATURE)) throw new Error('PNG: bad signature');
  let pos = 8, ihdr = null;
  const idat = [];
  while (pos + 12 <= buf.length) {
    const len = buf.readUInt32BE(pos);
    const type = buf.toString('latin1', pos + 4, pos + 8);
    if (pos + 12 + len > buf.length) throw new Error(`PNG: truncated ${type} chunk`);
    const body = buf.subarray(pos + 8, pos + 8 + len);
    const crc = buf.readUInt32BE(pos + 8 + len);
    if (zlib.crc32(body, zlib.crc32(type)) >>> 0 !== crc) throw new Error(`PNG: CRC mismatch in ${type}`);
    if (type === 'IHDR') {
      ihdr = {
        width: body.readUInt32BE(0), height: body.readUInt32BE(4), depth: body[8], colorType: body[9],
        compression: body[10], filter: body[11], interlace: body[12],
      };
    } else if (type === 'IDAT') {
      idat.push(body);
    } else if (type === 'IEND') {
      break;
    }
    pos += 12 + len;
  }
  if (!ihdr) throw new Error('PNG: no IHDR');
  const { width, height, depth, colorType, compression, filter, interlace } = ihdr;
  if (depth !== 8) throw new Error(`PNG: bit depth ${depth} not supported (8 only)`);
  if (colorType !== 2 && colorType !== 6) throw new Error(`PNG: colour type ${colorType} not supported (RGB/RGBA only)`);
  if (compression !== 0 || filter !== 0) throw new Error('PNG: unknown compression or filter method');
  if (interlace !== 0) throw new Error('PNG: interlaced images not supported');
  if (!idat.length) throw new Error('PNG: no IDAT');
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const bpp = colorType === 6 ? 4 : 3;
  const stride = width * bpp;
  if (raw.length < height * (stride + 1)) throw new Error('PNG: image data too short');
  const out = new Uint8Array(width * height * 4);
  let prev = new Uint8Array(stride);
  let cur = new Uint8Array(stride);
  for (let y = 0; y < height; y++) {
    const off = y * (stride + 1);
    const ft = raw[off];
    for (let x = 0; x < stride; x++) {
      const v = raw[off + 1 + x];
      const a = x >= bpp ? cur[x - bpp] : 0;
      const b = prev[x];
      const c = x >= bpp ? prev[x - bpp] : 0;
      switch (ft) {
        case 0: cur[x] = v; break;
        case 1: cur[x] = (v + a) & 255; break;
        case 2: cur[x] = (v + b) & 255; break;
        case 3: cur[x] = (v + ((a + b) >> 1)) & 255; break;
        case 4: cur[x] = (v + paeth(a, b, c)) & 255; break;
        default: throw new Error(`PNG: bad filter type ${ft} on row ${y}`);
      }
    }
    const o = y * width * 4;
    if (bpp === 4) {
      out.set(cur, o);
    } else {
      for (let x = 0, i = 0; x < width; x++, i += 3) {
        out[o + x * 4] = cur[i];
        out[o + x * 4 + 1] = cur[i + 1];
        out[o + x * 4 + 2] = cur[i + 2];
        out[o + x * 4 + 3] = 255;
      }
    }
    [prev, cur] = [cur, prev];
  }
  return { width, height, data: out };
}

function chunk(type, body) {
  const head = Buffer.alloc(8);
  head.writeUInt32BE(body.length, 0);
  head.write(type, 4, 'latin1');
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(zlib.crc32(body, zlib.crc32(type)) >>> 0, 0);
  return Buffer.concat([head, body, crc]);
}

/** Encodes an RGBA image as a PNG buffer (filter 0 on every row). */
export function encodePng(img) {
  const { width, height, data } = img;
  if (data.length !== width * height * 4) throw new Error('PNG: image data does not match its size');
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  const stride = width * 4;
  const raw = Buffer.alloc(height * (stride + 1));
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0;
    raw.set(data.subarray(y * stride, (y + 1) * stride), y * (stride + 1) + 1);
  }
  return Buffer.concat([
    SIGNATURE,
    chunk('IHDR', ihdr),
    chunk('IDAT', zlib.deflateSync(raw, { level: 6 })),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}
