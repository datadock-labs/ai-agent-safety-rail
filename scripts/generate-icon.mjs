#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.resolve(__dirname, '..', 'assets', 'icon-128.png');

const WIDTH = 128;
const HEIGHT = 128;

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j += 1) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  const typeBuf = Buffer.from(type, 'ascii');
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([len, typeBuf, data, crcBuf]);
}

function distToSegment(px, py, x1, y1, x2, y2) {
  const dx = x2 - x1;
  const dy = y2 - y1;
  const lenSq = dx * dx + dy * dy;
  if (lenSq === 0) return Math.hypot(px - x1, py - y1);
  let t = ((px - x1) * dx + (py - y1) * dy) / lenSq;
  t = Math.max(0, Math.min(1, t));
  return Math.hypot(px - (x1 + t * dx), py - (y1 + t * dy));
}

function insideRoundedRect(x, y, w, h, r) {
  const cx = Math.max(r, Math.min(w - r, x));
  const cy = Math.max(r, Math.min(h - r, y));
  return Math.hypot(x - cx, y - cy) <= r;
}

function insideShield(x, y) {
  const nx = (x - 64) / 38;
  const ny = (y - 24) / 80;
  if (ny < 0 || ny > 1) return false;
  if (ny <= 0.48) {
    const topWidth = ny < 0.08 ? 0.92 + ny : 1.0;
    return Math.abs(nx) <= topWidth;
  }
  const t = (ny - 0.48) / 0.52;
  const halfWidth = Math.max(0, Math.pow(1 - t, 0.78));
  return Math.abs(nx) <= halfWidth;
}

function insideInnerShield(x, y) {
  const nx = (x - 64) / 30;
  const ny = (y - 31) / 65;
  if (ny < 0 || ny > 1) return false;
  if (ny <= 0.46) {
    return Math.abs(nx) <= 1.0;
  }
  const t = (ny - 0.46) / 0.54;
  const halfWidth = Math.max(0, Math.pow(1 - t, 0.78));
  return Math.abs(nx) <= halfWidth;
}

function generateIcon() {
  const raw = Buffer.alloc((WIDTH * 4 + 1) * HEIGHT);

  for (let y = 0; y < HEIGHT; y += 1) {
    const rowStart = y * (WIDTH * 4 + 1);
    raw[rowStart] = 0; // filter byte: None

    for (let x = 0; x < WIDTH; x += 1) {
      const idx = rowStart + 1 + x * 4;

      if (!insideRoundedRect(x + 0.5, y + 0.5, WIDTH, HEIGHT, 24)) {
        raw[idx] = 0;
        raw[idx + 1] = 0;
        raw[idx + 2] = 0;
        raw[idx + 3] = 0;
        continue;
      }

      // Deep slate-navy gradient background
      const grad = (x + y) / (WIDTH + HEIGHT);
      let r = Math.round(13 + grad * 12);
      let g = Math.round(23 + grad * 22);
      let b = Math.round(42 + grad * 38);
      let a = 255;

      // Subtle grid highlight
      if ((x % 16 === 0 || y % 16 === 0) && x > 8 && x < 120 && y > 8 && y < 120) {
        r = Math.min(255, r + 6);
        g = Math.min(255, g + 10);
        b = Math.min(255, b + 16);
      }

      // Outer shield (bright cyan-emerald safety border)
      if (insideShield(x + 0.5, y + 0.5)) {
        const sGrad = (y - 24) / 80;
        r = Math.round(16 + sGrad * 20);
        g = Math.round(185 + (1 - sGrad) * 28);
        b = Math.round(170 + (1 - sGrad) * 55);
      }

      // Inner shield (deep navy core)
      if (insideInnerShield(x + 0.5, y + 0.5)) {
        const iGrad = (y - 31) / 65;
        r = Math.round(15 + iGrad * 10);
        g = Math.round(35 + iGrad * 18);
        b = Math.round(58 + iGrad * 26);
      }

      // Crisp safety checkmark inside shield
      const d1 = distToSegment(x + 0.5, y + 0.5, 49, 64, 60, 75);
      const d2 = distToSegment(x + 0.5, y + 0.5, 60, 75, 81, 52);
      if (Math.min(d1, d2) <= 4.5) {
        r = 52;
        g = 211;
        b = 153;
      }

      // Top rail bar accent
      if (y >= 11 && y <= 14 && x >= 34 && x <= 94) {
        r = 56;
        g = 189;
        b = 248;
      }

      raw[idx] = r;
      raw[idx + 1] = g;
      raw[idx + 2] = b;
      raw[idx + 3] = a;
    }
  }

  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(WIDTH, 0);
  ihdr.writeUInt32BE(HEIGHT, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const idat = zlib.deflateSync(raw, { level: 9 });
  const png = Buffer.concat([
    signature,
    pngChunk('IHDR', ihdr),
    pngChunk('IDAT', idat),
    pngChunk('IEND', Buffer.alloc(0)),
  ]);

  fs.mkdirSync(path.dirname(OUT_PATH), { recursive: true });
  fs.writeFileSync(OUT_PATH, png);
  return { outPath: OUT_PATH, bytes: png.length };
}

const info = generateIcon();
process.stdout.write(`Generated ${info.outPath} (${info.bytes} bytes)\n`);
