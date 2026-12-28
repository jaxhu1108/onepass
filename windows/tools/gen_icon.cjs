/*
 * 由应用图标母版 assets/icon-source.png（1024x1024 RGBA）派生各平台图标：
 *   assets/icon.png       256x256  窗口 / 托盘 / 应用内显示（src/theme.rs 内嵌）
 *   assets/icon.ico       16/24/32/48/64（BMP 条目）+ 128/256（PNG 条目），Windows exe 资源
 *   assets/icon-1024.png  1024x1024，图形缩小到 824 并居中（macOS Dock / App Store 留白规范）
 * 纯 Node 实现（只用内置 zlib），不依赖第三方包。
 *
 * 用法: node tools/gen_icon.cjs [图标母版路径，默认 assets/icon-source.png]
 */
const fs = require("fs");
const path = require("path");
const zlib = require("zlib");

const ROOT = path.dirname(__dirname);
const ASSETS = path.join(ROOT, "assets");
const SOURCE = process.argv[2] || path.join(ASSETS, "icon-source.png");

// ---------- PNG 解码（8-bit RGBA / RGB，非隔行） ----------
function decodePng(buf) {
  if (buf.readUInt32BE(0) !== 0x89504e47) throw new Error("not a PNG");
  let p = 8;
  let w = 0, h = 0, ct = 0, bd = 0, interlace = 0;
  const idat = [];
  while (p < buf.length) {
    const len = buf.readUInt32BE(p);
    const type = buf.toString("ascii", p + 4, p + 8);
    const data = buf.subarray(p + 8, p + 8 + len);
    if (type === "IHDR") {
      w = data.readUInt32BE(0);
      h = data.readUInt32BE(4);
      bd = data[8];
      ct = data[9];
      interlace = data[12];
    } else if (type === "IDAT") idat.push(data);
    else if (type === "IEND") break;
    p += 12 + len;
  }
  if (bd !== 8 || interlace !== 0 || (ct !== 6 && ct !== 2)) {
    throw new Error(`unsupported PNG: bitDepth=${bd} colorType=${ct} interlace=${interlace}`);
  }
  const ch = ct === 6 ? 4 : 3;
  const raw = zlib.inflateSync(Buffer.concat(idat));
  const stride = w * ch;
  const out = Buffer.alloc(w * h * 4);
  let prev = Buffer.alloc(stride);
  let cur = Buffer.alloc(stride);
  for (let y = 0; y < h; y++) {
    const f = raw[y * (stride + 1)];
    const line = raw.subarray(y * (stride + 1) + 1, (y + 1) * (stride + 1));
    for (let x = 0; x < stride; x++) {
      const a = x >= ch ? cur[x - ch] : 0;
      const b = prev[x];
      const c = x >= ch ? prev[x - ch] : 0;
      let v = line[x];
      if (f === 1) v += a;
      else if (f === 2) v += b;
      else if (f === 3) v += (a + b) >> 1;
      else if (f === 4) {
        const pa = Math.abs(b - c), pb = Math.abs(a - c), pc = Math.abs(a + b - 2 * c);
        v += pa <= pb && pa <= pc ? a : pb <= pc ? b : c;
      }
      cur[x] = v & 255;
    }
    for (let x = 0; x < w; x++) {
      const o = (y * w + x) * 4;
      if (ch === 4) {
        out[o] = cur[x * 4];
        out[o + 1] = cur[x * 4 + 1];
        out[o + 2] = cur[x * 4 + 2];
        out[o + 3] = cur[x * 4 + 3];
      } else {
        out[o] = cur[x * 3];
        out[o + 1] = cur[x * 3 + 1];
        out[o + 2] = cur[x * 3 + 2];
        out[o + 3] = 255;
      }
    }
    [prev, cur] = [cur, prev];
  }
  return { w, h, data: out };
}

// ---------- PNG 编码（RGBA8） ----------
function crc32(buf) {
  let c, crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = (crc ^ buf[i]) & 0xff;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    crc = (crc >>> 8) ^ c;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function encodePng(rgba, w, h) {
  const stride = w * 4;
  const raw = Buffer.alloc((stride + 1) * h);
  for (let y = 0; y < h; y++) {
    raw[y * (stride + 1)] = 0;
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const chunk = (tag, data) => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const body = Buffer.concat([Buffer.from(tag, "ascii"), data]);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(body), 0);
    return Buffer.concat([len, body, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk("IHDR", ihdr),
    chunk("IDAT", zlib.deflateSync(raw, { level: 9 })),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

// ---------- 缩放：面积平均（预乘 alpha，避免边缘发黑） ----------
function resizeAffine(src, sw, sh, dw, dh, sx, sy, dx, dy, dwCanvas, dhCanvas) {
  // 将 src 中 [sx, sx+sw) x [sy, sy+sh) 的区域重采样到 (dx, dy, dw, dh) 画布位置
  const out = Buffer.alloc(dwCanvas * dhCanvas * 4);
  const kx = sw / dw, ky = sh / dh;
  for (let y = 0; y < dh; y++) {
    const y0 = sy + y * ky, y1 = sy + (y + 1) * ky;
    const iy0 = Math.max(0, Math.floor(y0)), iy1 = Math.min(sh + sy, Math.ceil(y1));
    for (let x = 0; x < dw; x++) {
      const x0 = sx + x * kx, x1 = sx + (x + 1) * kx;
      const ix0 = Math.max(0, Math.floor(x0)), ix1 = Math.min(sw + sx, Math.ceil(x1));
      let r = 0, g = 0, b = 0, a = 0, wsum = 0;
      for (let yy = iy0; yy < iy1; yy++) {
        const wy = Math.min(yy + 1, y1) - Math.max(yy, y0);
        if (wy <= 0) continue;
        for (let xx = ix0; xx < ix1; xx++) {
          const wx = Math.min(xx + 1, x1) - Math.max(xx, x0);
          if (wx <= 0) continue;
          const wgt = wx * wy;
          const si = (yy * sw + xx) * 4;
          const al = src[si + 3];
          if (al === 0) { wsum += wgt; continue; }
          r += src[si] * al * wgt;
          g += src[si + 1] * al * wgt;
          b += src[si + 2] * al * wgt;
          a += al * wgt;
          wsum += wgt;
        }
      }
      const o = ((dy + y) * dwCanvas + dx + x) * 4;
      if (a > 0 && wsum > 0) {
        out[o] = Math.round(r / a);
        out[o + 1] = Math.round(g / a);
        out[o + 2] = Math.round(b / a);
        out[o + 3] = Math.round(a / wsum);
      }
    }
  }
  return out;
}

function resize(src, sw, sh, dw, dh) {
  return resizeAffine(src, sw, sh, dw, dh, 0, 0, 0, 0, dw, dh);
}

// ---------- ICO ----------
function bmpEntry(rgba, w, h) {
  const hdr = Buffer.alloc(40);
  hdr.writeUInt32LE(40, 0);
  hdr.writeInt32LE(w, 4);
  hdr.writeInt32LE(h * 2, 8);
  hdr.writeUInt16LE(1, 12);
  hdr.writeUInt16LE(32, 14);
  const xor = Buffer.alloc(w * h * 4);
  for (let y = 0; y < h; y++) {
    const sy = h - 1 - y;
    for (let x = 0; x < w; x++) {
      const s = (sy * w + x) * 4, o = (y * w + x) * 4;
      xor[o] = rgba[s + 2];
      xor[o + 1] = rgba[s + 1];
      xor[o + 2] = rgba[s];
      xor[o + 3] = rgba[s + 3];
    }
  }
  const maskRow = ((w + 31) >> 5) * 4;
  const mask = Buffer.alloc(maskRow * h);
  for (let y = 0; y < h; y++) {
    const sy = h - 1 - y;
    for (let x = 0; x < w; x++) {
      if (rgba[(sy * w + x) * 4 + 3] === 0) mask[y * maskRow + (x >> 3)] |= 0x80 >> (x & 7);
    }
  }
  return Buffer.concat([hdr, xor, mask]);
}

function buildIco(images) {
  const n = images.length;
  const head = Buffer.alloc(6 + n * 16);
  head.writeUInt16LE(0, 0);
  head.writeUInt16LE(1, 2);
  head.writeUInt16LE(n, 4);
  let offset = head.length;
  images.forEach(([size, data], i) => {
    const o = 6 + i * 16;
    head[o] = size >= 256 ? 0 : size;
    head[o + 1] = size >= 256 ? 0 : size;
    head[o + 2] = 0;
    head[o + 3] = 0;
    head.writeUInt16LE(1, o + 4);
    head.writeUInt16LE(32, o + 6);
    head.writeUInt32LE(data.length, o + 8);
    head.writeUInt32LE(offset, o + 12);
    offset += data.length;
  });
  return Buffer.concat([head, ...images.map(([, d]) => d)]);
}

// ---------- 主流程 ----------
const srcPng = decodePng(fs.readFileSync(SOURCE));
const sw = srcPng.w, sh = srcPng.h;
const src = srcPng.data;

// icon.png：256
const p256 = resize(src, sw, sh, 256, 256);
fs.writeFileSync(path.join(ASSETS, "icon.png"), encodePng(p256, 256, 256));

// icon.ico：小尺寸用 32 位 BMP 条目，128/256 用 PNG 条目
const icoImages = [];
for (const s of [16, 24, 32, 48, 64, 128, 256]) {
  const r = resize(src, sw, sh, s, s);
  icoImages.push([s, s >= 128 ? encodePng(r, s, s) : bmpEntry(r, s, s)]);
}
fs.writeFileSync(path.join(ASSETS, "icon.ico"), buildIco(icoImages));

// icon-1024.png：macOS 留白版（图形 824 居中放在 1024 透明画布）
const macCanvas = resizeAffine(src, sw, sh, 824, 824, 0, 0, 100, 100, 1024, 1024);
fs.writeFileSync(path.join(ASSETS, "icon-1024.png"), encodePng(macCanvas, 1024, 1024));

console.log(
  "icon.png:",
  fs.statSync(path.join(ASSETS, "icon.png")).size,
  "bytes; icon.ico:",
  fs.statSync(path.join(ASSETS, "icon.ico")).size,
  "bytes; icon-1024.png:",
  fs.statSync(path.join(ASSETS, "icon-1024.png")).size,
  "bytes"
);
