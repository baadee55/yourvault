/**
 * aead.js — 唯一の暗号化プリミティブ
 *
 * XChaCha20-Poly1305 だけを使う。AAD は format.js の buildAad() が作る。
 * ここに「別のアルゴリズムに分岐する」コードを絶対に足さないこと（downgrade の入口になる）。
 *
 * 保存形式:  MAGIC(4) || suite(1) || nonce(24) || ciphertext+tag
 *   - suite と MAGIC は AAD に含まれるので書き換えれば認証が落ちる
 *   - 文脈（accountId / itemId / version / epoch）は保存しない。
 *     復号時は呼び出し側が渡した文脈から AAD を再構築する＝暗号文の移動を検出できる
 */

import { xchacha20poly1305 } from '@noble/ciphers/chacha.js';
import {
  MAGIC,
  SUITE_XCHACHA20POLY1305,
  NONCE_LEN,
  KEY_LEN,
  TAG_LEN,
  HEADER_LEN,
  buildAad,
  padTarget,
  padTargetBlob,
} from './format.js';
import { randomBytes, concatBytes, timingSafeEqual, u32be, readU32be } from './bytes.js';

/** 復号失敗はすべてこの型で投げる。理由を細かく分けない（オラクルを作らない）。 */
export class DecryptError extends Error {
  constructor(message = 'decryption failed') {
    super(message);
    this.name = 'DecryptError';
  }
}

function checkKey(key) {
  if (!(key instanceof Uint8Array) || key.length !== KEY_LEN) {
    throw new Error(`aead: key must be ${KEY_LEN} bytes`);
  }
}

/**
 * 封をする。
 * @param {Uint8Array} key      32B
 * @param {Uint8Array} plaintext
 * @param {import('./format.js').Context} ctx
 * @returns {Uint8Array} 保存形式
 */
export function seal(key, plaintext, ctx) {
  checkKey(key);
  if (!(plaintext instanceof Uint8Array)) throw new Error('aead: plaintext must be Uint8Array');
  const aad = buildAad(ctx, SUITE_XCHACHA20POLY1305);
  const nonce = randomBytes(NONCE_LEN);
  const ct = xchacha20poly1305(key, nonce, aad).encrypt(plaintext);
  return concatBytes(MAGIC, new Uint8Array([SUITE_XCHACHA20POLY1305]), nonce, ct);
}

/**
 * 封を開ける。文脈が一致しない暗号文は必ず失敗する。
 * @param {Uint8Array} key
 * @param {Uint8Array} sealed
 * @param {import('./format.js').Context} ctx
 * @returns {Uint8Array}
 */
export function open(key, sealed, ctx) {
  checkKey(key);
  if (!(sealed instanceof Uint8Array) || sealed.length < HEADER_LEN + TAG_LEN) {
    throw new DecryptError();
  }
  // MAGIC と suite は AAD に入っているので厳密一致を先に見る。
  // （AEAD でも落ちるが、ここで落とせば「未知の形式」を復号処理に流さずに済む）
  if (!timingSafeEqual(sealed.subarray(0, MAGIC.length), MAGIC)) throw new DecryptError();
  const suite = sealed[MAGIC.length];
  if (suite !== SUITE_XCHACHA20POLY1305) throw new DecryptError();

  const nonce = sealed.subarray(MAGIC.length + 1, HEADER_LEN);
  const ct = sealed.subarray(HEADER_LEN);
  const aad = buildAad(ctx, SUITE_XCHACHA20POLY1305);
  try {
    return xchacha20poly1305(key, nonce, aad).decrypt(ct);
  } catch {
    throw new DecryptError();
  }
}

/**
 * 開けられるかどうかだけ知りたい時（検算値の照合など）。例外を投げない。
 * @returns {Uint8Array|null}
 */
export function tryOpen(key, sealed, ctx) {
  try {
    return open(key, sealed, ctx);
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// 長さ秘匿つきの封（アイテム本体・保管庫 blob 用）
//   平文を u32be(実長) || 平文 || 0埋め にしてからバケット長まで詰める。
//   → 暗号文の長さから中身の長さが分からなくなる。
// ---------------------------------------------------------------------------

/**
 * @param {(len:number)=>number} [sizer] 既定はアイテム用バケット。
 *   サーバに対して件数を隠したい保管庫 blob には padTargetBlob を渡すこと。
 */
export function sealPadded(key, plaintext, ctx, sizer = padTarget) {
  if (!(plaintext instanceof Uint8Array)) throw new Error('aead: plaintext must be Uint8Array');
  const framed = concatBytes(u32be(plaintext.length), plaintext);
  const target = sizer(framed.length);
  if (target < framed.length) throw new Error('aead: pad target smaller than payload');
  const padded = new Uint8Array(target);
  padded.set(framed, 0);
  return seal(key, padded, ctx);
}

export function openPadded(key, sealed, ctx) {
  const padded = open(key, sealed, ctx);
  if (padded.length < 4) throw new DecryptError();
  const len = readU32be(padded, 0);
  if (len > padded.length - 4) throw new DecryptError();
  return padded.subarray(4, 4 + len);
}
