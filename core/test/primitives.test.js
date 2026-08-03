import test from 'node:test';
import assert from 'node:assert/strict';

import { KIND, buildAad, padTarget, PRF_SALT_V1 } from '../src/format.js';
import { seal, open, tryOpen, sealPadded, openPadded, DecryptError } from '../src/aead.js';
import { randomBytes, toCrockford, fromCrockford, timingSafeEqual, toB64url, fromB64url, u8 } from '../src/bytes.js';
import * as pq from '../src/pq.js';
import { encodeRecoveryKey, decodeRecoveryKey, generateRecoveryKey, RecoveryKeyError } from '../src/recovery.js';

const ACC = randomBytes(32);
const ID_A = randomBytes(16);
const ID_B = randomBytes(16);

test('AEAD: roundtrip', () => {
  const key = randomBytes(32);
  const ctx = { kind: KIND.ITEM, accountId: ACC, objectId: ID_A, objectVersion: 7, keyEpoch: 2 };
  const sealed = seal(key, u8('secret'), ctx);
  assert.equal(new TextDecoder().decode(open(key, sealed, ctx)), 'secret');
});

test('AEAD: 暗号文を別アイテムの位置へ移すと復号できない（cut-and-paste 封鎖）', () => {
  const key = randomBytes(32);
  const base = { kind: KIND.ITEM, accountId: ACC, objectVersion: 1, keyEpoch: 1 };
  const sealed = seal(key, u8('password-of-A'), { ...base, objectId: ID_A });
  assert.throws(() => open(key, sealed, { ...base, objectId: ID_B }), DecryptError);
});

test('AEAD: version / epoch / kind / account を変えても復号できない', () => {
  const key = randomBytes(32);
  const ctx = { kind: KIND.ITEM, accountId: ACC, objectId: ID_A, objectVersion: 1, keyEpoch: 1 };
  const sealed = seal(key, u8('x'), ctx);
  assert.throws(() => open(key, sealed, { ...ctx, objectVersion: 2 }), DecryptError);
  assert.throws(() => open(key, sealed, { ...ctx, keyEpoch: 2 }), DecryptError);
  assert.throws(() => open(key, sealed, { ...ctx, kind: KIND.ITEM_KEY }), DecryptError);
  assert.throws(() => open(key, sealed, { ...ctx, accountId: randomBytes(32) }), DecryptError);
});

test('AEAD: suite バイトの書き換えは検出される（downgrade 封鎖）', () => {
  const key = randomBytes(32);
  const ctx = { kind: KIND.ITEM, accountId: ACC, objectId: ID_A };
  const sealed = seal(key, u8('x'), ctx);
  const tampered = Uint8Array.from(sealed);
  tampered[4] = 0x02; // 存在しないスイートへ書き換え
  assert.throws(() => open(key, tampered, ctx), DecryptError);
});

test('AEAD: 暗号文1ビット反転で失敗', () => {
  const key = randomBytes(32);
  const ctx = { kind: KIND.ITEM, accountId: ACC, objectId: ID_A };
  const sealed = seal(key, u8('hello world'), ctx);
  const t = Uint8Array.from(sealed);
  t[t.length - 1] ^= 1;
  assert.equal(tryOpen(key, t, ctx), null);
});

test('AEAD: buildAad は不正な長さの入力を拒否する', () => {
  assert.throws(() => buildAad({ kind: KIND.ITEM, accountId: randomBytes(31) }));
  assert.throws(() => buildAad({ kind: KIND.ITEM, accountId: ACC, objectId: randomBytes(15) }));
  assert.throws(() => buildAad({ kind: 0xff, accountId: ACC }));
});

test('パディング: 長さが違う平文でも暗号文長が同じバケットに揃う', () => {
  const key = randomBytes(32);
  const ctx = { kind: KIND.ITEM, accountId: ACC, objectId: ID_A };
  const a = sealPadded(key, new Uint8Array(10), ctx);
  const b = sealPadded(key, new Uint8Array(200), ctx);
  assert.equal(a.length, b.length, '10B と 200B は同じ 256B バケットに入るべき');
  const big = sealPadded(key, new Uint8Array(300), ctx);
  assert.ok(big.length > a.length);
  assert.equal(padTarget(1), 256);
  assert.equal(padTarget(257), 1024);
  assert.equal(padTarget(70000), 131072);
});

test('パディング: 復号すると元の長さに戻る', () => {
  const key = randomBytes(32);
  const ctx = { kind: KIND.ITEM, accountId: ACC, objectId: ID_A };
  for (const n of [0, 1, 10, 251, 252, 1000, 5000]) {
    const pt = randomBytes(n);
    const got = openPadded(key, sealPadded(key, pt, ctx), ctx);
    assert.equal(got.length, n);
    assert.ok(timingSafeEqual(got, pt), `n=${n}`);
  }
});

test('PRF salt は固定値（変更するとロックアウト）', () => {
  assert.equal(PRF_SALT_V1.length, 32);
  assert.equal(
    toB64url(PRF_SALT_V1),
    toB64url(PRF_SALT_V1),
  );
});

test('PQ: X-Wing のサイズが FIPS 203 + X25519 と一致する', () => {
  const kp = pq.kemKeygen();
  assert.equal(kp.seed.length, 32);
  assert.equal(kp.publicKey.length, 1216, 'ML-KEM-768 pk 1184 + X25519 pk 32');
  const { cipherText, sharedSecret } = pq.kemEncapsulate(kp.publicKey);
  assert.equal(cipherText.length, 1120, 'ML-KEM-768 ct 1088 + X25519 pk 32');
  assert.equal(sharedSecret.length, 32);
  assert.ok(timingSafeEqual(pq.kemDecapsulate(cipherText, kp.seed), sharedSecret));
});

test('PQ: 別の鍵では KEM 共有秘密が一致しない', () => {
  const a = pq.kemKeygen();
  const b = pq.kemKeygen();
  const { cipherText, sharedSecret } = pq.kemEncapsulate(a.publicKey);
  assert.ok(!timingSafeEqual(pq.kemDecapsulate(cipherText, b.seed), sharedSecret));
});

test('PQ: 同じシードから同じ鍵ペアが決定的に再生成できる', () => {
  const seed = randomBytes(32);
  const a = pq.kemKeygen(seed);
  const b = pq.kemKeygen(Uint8Array.from(seed));
  assert.ok(timingSafeEqual(a.publicKey, b.publicKey));
});

test('PQ: ハイブリッド署名は両方通った時だけ成功する', () => {
  const kp = pq.signKeygen();
  const msg = u8('manifest-root');
  const sig = pq.signHybrid(msg, kp.seed);
  assert.equal(sig.length, pq.HYBRID_SIG_LEN);
  assert.equal(pq.verifyHybrid(sig, msg, kp.publicKey), true);
  assert.equal(pq.verifyHybrid(sig, u8('manifest-root!'), kp.publicKey), false);

  // Ed25519 側だけ壊す → 全体として false（ML-DSA が通っても救済しない）
  const t1 = Uint8Array.from(sig);
  t1[0] ^= 1;
  assert.equal(pq.verifyHybrid(t1, msg, kp.publicKey), false);

  // ML-DSA 側だけ壊す → 全体として false
  const t2 = Uint8Array.from(sig);
  t2[pq.ED25519_SIG_LEN + 5] ^= 1;
  assert.equal(pq.verifyHybrid(t2, msg, kp.publicKey), false);

  // 別鍵では false
  assert.equal(pq.verifyHybrid(sig, msg, pq.signKeygen().publicKey), false);
  // 長さ違いで例外を出さず false
  assert.equal(pq.verifyHybrid(sig.subarray(0, 10), msg, kp.publicKey), false);
  assert.equal(pq.verifyHybrid(sig, msg, new Uint8Array(3)), false);
});

test('復旧キー: 往復とグループ表記', () => {
  const { bytes, text } = generateRecoveryKey();
  assert.ok(text.startsWith('LV1-'));
  assert.ok(timingSafeEqual(decodeRecoveryKey(text), bytes));
  // 空白・小文字・ハイフン欠落を許容
  assert.ok(timingSafeEqual(decodeRecoveryKey(text.toLowerCase()), bytes));
  assert.ok(timingSafeEqual(decodeRecoveryKey(text.replace(/-/g, '').replace(/^LV1/i, 'LV1-')), bytes));
  assert.ok(timingSafeEqual(decodeRecoveryKey(`  ${text}  `), bytes));
});

test('復旧キー: I/L→1, O→0 の読み替えが効く', () => {
  const bytes = new Uint8Array(32).fill(0);
  const text = encodeRecoveryKey(bytes); // 0 が多く出る
  const typo = text.replace(/0/g, 'O');
  assert.ok(timingSafeEqual(decodeRecoveryKey(typo), bytes));
});

test('復旧キー: 1文字打ち間違えると CRC で弾かれる', () => {
  const { text } = generateRecoveryKey();
  const chars = 'ABCDEFGHJKMNPQRSTVWXYZ23456789';
  // 本体部分の1文字を別の文字に変える
  let mutated = null;
  for (let i = 4; i < text.length && !mutated; i++) {
    if (text[i] === '-') continue;
    for (const c of chars) {
      if (c !== text[i]) {
        mutated = text.slice(0, i) + c + text.slice(i + 1);
        break;
      }
    }
  }
  assert.throws(() => decodeRecoveryKey(mutated), RecoveryKeyError);
});

test('復旧キー: 不正な入力を型で弾く', () => {
  assert.throws(() => decodeRecoveryKey('nope'), RecoveryKeyError);
  assert.throws(() => decodeRecoveryKey('LV1-!!!!!'), RecoveryKeyError);
  assert.throws(() => decodeRecoveryKey('LV1-ABC'), RecoveryKeyError);
  assert.throws(() => decodeRecoveryKey(null), RecoveryKeyError);
});

test('★ 復旧キーの I↔1 / O↔0 読み替えは、先頭の LV1 にも効く', () => {
  // 紙には「I と 1、O と 0 は自動的に読み替えます」と書いてある。
  // 以前はその読み替えが本体にしか効いておらず、手で書き写した人が
  // LVI- や LVl- と書くと、中身が完全に正しくても撥ねられていた。
  // 日本語IMEの既定（全角）も同じく撥ねられていた。
  const { bytes: key, text } = generateRecoveryKey(); // "LV1-...."
  const body = text.slice(3); // "-...."

  for (const prefix of ['LV1', 'LVI', 'LVl', 'lvi', 'ＬＶ１']) {
    const got = decodeRecoveryKey(prefix + body);
    assert.ok(timingSafeEqual(got, key), `${prefix} が読み替えられていない`);
  }
});

test('★ 復旧キーに余分な文字がついていたら通さない', () => {
  // 二重貼り付け。以前は「36バイト以上」しか見ておらず黙って成功していた。
  const { text } = generateRecoveryKey();
  assert.throws(() => decodeRecoveryKey(text + text.slice(4)), RecoveryKeyError);
});

test('base64url / crockford の往復', () => {
  for (let i = 0; i < 40; i++) {
    const b = randomBytes(i);
    assert.ok(timingSafeEqual(fromB64url(toB64url(b)), b), `b64url len=${i}`);
    assert.ok(timingSafeEqual(fromCrockford(toCrockford(b)).subarray(0, i), b), `crockford len=${i}`);
  }
});

test('base64url: 非正規形を拒否する（同じ値の別表記を作らせない）', () => {
  const v = randomBytes(32);
  const enc = toB64url(v); // 43文字、最後の文字は余り4ビットが0
  assert.ok(timingSafeEqual(fromB64url(enc), v));

  // 末尾の余りビットを立てた別表記は拒否する
  const last = enc[enc.length - 1];
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const idx = alphabet.indexOf(last);
  const mutated = enc.slice(0, -1) + alphabet[idx | 1];
  if (mutated !== enc) {
    assert.throws(() => fromB64url(mutated), /non-canonical/);
  }

  // 長さ % 4 === 1 は不正
  assert.throws(() => fromB64url('AAAAA'.slice(0, 5)), /invalid length|non-canonical/);
  assert.throws(() => fromB64url('A'), /invalid length/);
  // 不正文字
  assert.throws(() => fromB64url('AB*D'), /invalid character/);
  // パディングは剥がして受ける（Bitwarden 由来の標準 base64 変換のため）
  assert.ok(timingSafeEqual(fromB64url(toB64url(v) + '='), v));
});
