/**
 * bytes.js — バイト列ユーティリティ
 *
 * ここには暗号の判断を置かない。エンコード/デコードと定数時間比較だけ。
 * 暗号の仕様は format.js / envelope.js を見ること。
 */

import { randomBytes, concatBytes, utf8ToBytes, clean, bytesToHex, hexToBytes } from '@noble/hashes/utils.js';

export { randomBytes, concatBytes, utf8ToBytes, clean, bytesToHex, hexToBytes };

/** 文字列を UTF-8 に。空文字も許す。 */
export function u8(s) {
  return utf8ToBytes(s);
}

export function bytesToUtf8(b) {
  return new TextDecoder('utf-8', { fatal: true }).decode(b);
}

/**
 * 定数時間比較。長さが違う場合は即 false（長さ自体は秘密ではない）。
 * @param {Uint8Array} a
 * @param {Uint8Array} b
 */
export function timingSafeEqual(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array)) return false;
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** 32bit ビッグエンディアン */
export function u32be(n) {
  if (!Number.isInteger(n) || n < 0 || n > 0xffffffff) throw new Error('u32be: out of range');
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}

export function readU32be(b, off = 0) {
  return ((b[off] << 24) >>> 0) + (b[off + 1] << 16) + (b[off + 2] << 8) + b[off + 3];
}

/** 64bit ビッグエンディアン。JS の安全整数（2^53-1）までしか受けない。 */
export function u64be(n) {
  if (!Number.isSafeInteger(n) || n < 0) throw new Error('u64be: out of range');
  const out = new Uint8Array(8);
  let v = n;
  for (let i = 7; i >= 0; i--) {
    out[i] = v % 256;
    v = Math.floor(v / 256);
  }
  return out;
}

// ---------------------------------------------------------------------------
// base64url（パディング無し）
// ---------------------------------------------------------------------------

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

export function toB64url(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const b1 = bytes[i + 1];
    const b2 = bytes[i + 2];
    out += B64URL[b0 >> 2];
    out += B64URL[((b0 & 3) << 4) | ((b1 ?? 0) >> 4)];
    if (b1 === undefined) break;
    out += B64URL[((b1 & 15) << 2) | ((b2 ?? 0) >> 6)];
    if (b2 === undefined) break;
    out += B64URL[b2 & 63];
  }
  return out;
}

/**
 * base64url をデコードする。**非正規形は拒否する**。
 *
 * ★ なぜ厳格でなければならないか
 *   同じバイト列を表す文字列が複数あると、「値は同じだが文字列は違う」レコードを
 *   作れてしまう。この製品では accountId や seq のキーとして文字列比較する箇所が
 *   あるため、非正規形を許すと巻き戻し検出などの一致判定をすり抜けられる。
 *   具体的に拒否するもの:
 *     - 長さ % 4 === 1（そもそも有効な base64 ではない）
 *     - 最終文字の余りビットが 0 でないもの（例: 32バイト値の末尾を "A" 以外にする細工）
 */
export function fromB64url(s) {
  if (typeof s !== 'string') throw new Error('fromB64url: not a string');
  // 変数名を clean にしない（同名の zeroize 関数を import しているため紛らわしい）
  const src = s.replace(/=+$/, '');
  if (!/^[A-Za-z0-9\-_]*$/.test(src)) throw new Error('fromB64url: invalid character');
  if (src.length % 4 === 1) throw new Error('fromB64url: invalid length');
  const out = new Uint8Array(Math.floor((src.length * 6) / 8));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (const ch of src) {
    const v = B64URL.indexOf(ch);
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  // 余りビットは必ず 0 でなければならない（正規形）
  if (bits > 0 && (acc & ((1 << bits) - 1)) !== 0) {
    throw new Error('fromB64url: non-canonical encoding (trailing bits are not zero)');
  }
  return out.subarray(0, o);
}

/** 標準 base64（`+/=` 込み）。Bitwarden のエクスポートを読むのに必要。 */
export function fromB64(s) {
  if (typeof s !== 'string') throw new Error('fromB64: not a string');
  return fromB64url(s.replace(/\+/g, '-').replace(/\//g, '_'));
}

export function toB64(bytes) {
  const s = toB64url(bytes).replace(/-/g, '+').replace(/_/g, '/');
  const pad = (4 - (s.length % 4)) % 4;
  return s + '='.repeat(pad);
}

// ---------------------------------------------------------------------------
// Crockford Base32（復旧キーの人間可読表記用）
//   - I/L/O/U を除いた32文字。読み間違い（1/l/I, 0/O）を構造的に消す
//   - デコード時は大小文字を無視し、I/L→1, O→0 に正規化する
// ---------------------------------------------------------------------------

const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

export function toCrockford(bytes) {
  let out = '';
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CROCKFORD[(acc >> bits) & 31];
    }
  }
  if (bits > 0) out += CROCKFORD[(acc << (5 - bits)) & 31];
  return out;
}

export function fromCrockford(s) {
  if (typeof s !== 'string') throw new Error('fromCrockford: not a string');
  const norm = s
    .toUpperCase()
    .replace(/[\s-]/g, '')
    .replace(/[IL]/g, '1')
    .replace(/O/g, '0');
  const out = [];
  let acc = 0;
  let bits = 0;
  for (const ch of norm) {
    const v = CROCKFORD.indexOf(ch);
    if (v < 0) throw new Error(`fromCrockford: invalid character ${JSON.stringify(ch)}`);
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return new Uint8Array(out);
}

// ---------------------------------------------------------------------------
// CRC-32（IEEE 802.3）— 復旧キーの転記ミス検出用。暗号用途ではない。
// ---------------------------------------------------------------------------

let CRC_TABLE = null;

function crcTable() {
  if (CRC_TABLE) return CRC_TABLE;
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[i] = c >>> 0;
  }
  CRC_TABLE = t;
  return t;
}

export function crc32(bytes) {
  const t = crcTable();
  let c = 0xffffffff;
  for (const b of bytes) c = t[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
