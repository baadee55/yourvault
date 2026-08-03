/**
 * pq.js — ポスト量子（ハイブリッド）暗号
 *
 * ここに実装があるのは「非対称暗号がどうしても必要な場所」だけ。
 * 保管庫の中身そのものは対称暗号（XChaCha20-Poly1305）で、それ自体が既に量子耐性
 * （Grover 適用後も実効 128bit）。PQ 化が要るのは以下の2つ。
 *
 *  (1) 鍵カプセル化 KEM — 何に使うか
 *      VRK を各パスキーへ届ける層。KEK が直接 VRK を包む素朴な設計だと、
 *      「パスキーを1本失効させたい」時に他の全パスキーで認証器を触って
 *      包み直す必要がある＝実際には誰もやらないので失効が形骸化する。
 *      間に KEM を挟むと、解錠済みクライアントが VRK と各 credential の公開鍵だけで
 *      全部を包み直せる（認証器のタッチ 0 回）。Bitwarden の RotateableKeySet と
 *      同じ発想だが、Bitwarden はここが RSA-2048-OAEP-SHA1 ＝ Shor で破れる。
 *      → X-Wing (X25519 + ML-KEM-768) に置き換える。
 *
 *  (2) 署名 — 何に使うか
 *      マニフェスト（巻き戻し検出）と、将来の共有相手への鍵配送の真正性。
 *      Ed25519 と ML-DSA-65 の両方を付け、検証は **両方が通った時だけ成功**とする。
 *      片方の方式が破れても安全側に倒れる。
 *
 * ライブラリ:
 *   @noble/post-quantum の ml_kem768_x25519 は draft-connolly-cfrg-xwing-kem の実装。
 *   ハイブリッドの結合子（combiner）は自作しないこと。FIPS 203 は
 *   「ML-KEM を部品にした自作結合 KEM は IND-CCA2 を満たさないことがある」と明記している。
 *
 * 実測サイズ（@noble/post-quantum 0.6.1）:
 *   X-Wing   : secretKey 32B(シード) / publicKey 1216B / cipherText 1120B / sharedSecret 32B
 *   ML-DSA-65: seed 32B / publicKey 1952B / signature 3309B
 *   Ed25519  : secretKey 32B / publicKey 32B / signature 64B
 */

import { ml_kem768_x25519 } from '@noble/post-quantum/hybrid.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { randomBytes, concatBytes, u32be, readU32be, clean } from './bytes.js';

export const KEM = ml_kem768_x25519;

export const KEM_SEED_LEN = 32;
export const KEM_PUBKEY_LEN = 1216;
export const KEM_CIPHERTEXT_LEN = 1120;
export const KEM_SHARED_LEN = 32;

export const SIGN_SEED_LEN = 64; // ed25519 seed 32B || ml-dsa-65 seed 32B
export const ED25519_SIG_LEN = 64;
export const MLDSA65_SIG_LEN = 3309;
export const HYBRID_SIG_LEN = ED25519_SIG_LEN + MLDSA65_SIG_LEN;

// ---------------------------------------------------------------------------
// KEM
// ---------------------------------------------------------------------------

/**
 * X-Wing 鍵ペアを作る。secretKey は 32B のシードなので、封筒に入れるのはこれだけでよい。
 * @param {Uint8Array} [seed] 32B。省略時は CSPRNG。
 */
export function kemKeygen(seed) {
  const s = seed ?? randomBytes(KEM_SEED_LEN);
  if (s.length !== KEM_SEED_LEN) throw new Error(`pq: kem seed must be ${KEM_SEED_LEN} bytes`);
  const kp = KEM.keygen(s);
  if (kp.publicKey.length !== KEM_PUBKEY_LEN) throw new Error('pq: unexpected kem publicKey length');
  return { seed: s, publicKey: kp.publicKey, secretKey: kp.secretKey };
}

/**
 * 受け手の公開鍵に対してカプセル化する。
 * @param {Uint8Array} publicKey 1216B
 * @returns {{cipherText: Uint8Array, sharedSecret: Uint8Array}}
 */
export function kemEncapsulate(publicKey) {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== KEM_PUBKEY_LEN) {
    throw new Error(`pq: kem publicKey must be ${KEM_PUBKEY_LEN} bytes`);
  }
  const { cipherText, sharedSecret } = KEM.encapsulate(publicKey);
  return { cipherText, sharedSecret };
}

/**
 * @param {Uint8Array} cipherText 1120B
 * @param {Uint8Array} seed 32B（= secretKey）
 * @returns {Uint8Array} 32B
 */
export function kemDecapsulate(cipherText, seed) {
  if (!(cipherText instanceof Uint8Array) || cipherText.length !== KEM_CIPHERTEXT_LEN) {
    throw new Error(`pq: kem cipherText must be ${KEM_CIPHERTEXT_LEN} bytes`);
  }
  if (!(seed instanceof Uint8Array) || seed.length !== KEM_SEED_LEN) {
    throw new Error(`pq: kem seed must be ${KEM_SEED_LEN} bytes`);
  }
  // ML-KEM は仕様上ごく稀に復号失敗しうる（ML-KEM-768 で 2^-164.8）。
  // implicit rejection によって「別の共有秘密」が返るだけで例外にはならないので、
  // 呼び出し側は必ずこの後の AEAD 復号成否で判定すること。ここでは検知できない。
  return KEM.decapsulate(cipherText, seed);
}

// ---------------------------------------------------------------------------
// ハイブリッド署名（Ed25519 + ML-DSA-65）
// ---------------------------------------------------------------------------

/**
 * @param {Uint8Array} [seed] 64B
 */
export function signKeygen(seed) {
  const s = seed ?? randomBytes(SIGN_SEED_LEN);
  if (s.length !== SIGN_SEED_LEN) throw new Error(`pq: sign seed must be ${SIGN_SEED_LEN} bytes`);
  const edSeed = s.subarray(0, 32);
  const dsaSeed = s.subarray(32, 64);
  const ed = ed25519.keygen(edSeed);
  const dsa = ml_dsa65.keygen(dsaSeed);
  return {
    seed: s,
    publicKey: concatBytes(u32be(ed.publicKey.length), ed.publicKey, u32be(dsa.publicKey.length), dsa.publicKey),
    _ed: ed,
    _dsa: dsa,
  };
}

/**
 * signKeygen が返した秘密鍵を消す。
 *
 * ★ 地雷: `ed25519.keygen(seed.subarray(0,32))` が返す secretKey は
 *   **呼び出し側の seed と同じバッファを指している**（実測: `secretKey.buffer === seed.buffer`）。
 *   つまり `clean(kp._ed.secretKey)` は署名シードの先頭32バイトを破壊し、
 *   次の sealVault が壊れる。**Ed25519 側は触ってはいけない。**
 *   ML-DSA-65 の secretKey は 4032B の独立バッファなので、こちらだけ消す。
 */
export function cleanSignKeys(kp) {
  if (kp?._dsa?.secretKey) clean(kp._dsa.secretKey);
}

/** 公開鍵バンドルを分解する。 */
export function splitSignPublicKey(bundle) {
  if (!(bundle instanceof Uint8Array) || bundle.length < 8) throw new Error('pq: bad sign public key');
  const edLen = readU32be(bundle, 0);
  if (edLen !== 32 || bundle.length < 4 + edLen + 4) throw new Error('pq: bad sign public key');
  const ed = bundle.subarray(4, 4 + edLen);
  const dsaLen = readU32be(bundle, 4 + edLen);
  if (dsaLen !== 1952 || bundle.length !== 4 + edLen + 4 + dsaLen) throw new Error('pq: bad sign public key');
  const dsa = bundle.subarray(8 + edLen, 8 + edLen + dsaLen);
  return { ed, dsa };
}

/**
 * 署名。出力は ed25519(64B) || ml-dsa-65(3309B) の固定長連結。
 * @param {Uint8Array} message
 * @param {Uint8Array} seed 64B
 */
export function signHybrid(message, seed) {
  if (!(seed instanceof Uint8Array) || seed.length !== SIGN_SEED_LEN) {
    throw new Error(`pq: sign seed must be ${SIGN_SEED_LEN} bytes`);
  }
  const ed = ed25519.keygen(seed.subarray(0, 32));
  const dsa = ml_dsa65.keygen(seed.subarray(32, 64));
  try {
    const edSig = ed25519.sign(message, ed.secretKey);
    // hedged 署名（既定）。FIPS 204 は決定的署名をサイドチャネル懸念のある環境で
    // 使わないよう述べているので、乱数を混ぜる既定のままにする。
    const dsaSig = ml_dsa65.sign(message, dsa.secretKey);
    if (edSig.length !== ED25519_SIG_LEN || dsaSig.length !== MLDSA65_SIG_LEN) {
      throw new Error('pq: unexpected signature length');
    }
    return concatBytes(edSig, dsaSig);
  } finally {
    // ML-DSA 側だけ消す（Ed25519 の secretKey は seed と同じバッファ＝消すと壊れる）
    clean(dsa.secretKey);
  }
}

/**
 * 検証。**両方が通った時だけ true**。片方でも落ちたら false。
 * @param {Uint8Array} signature
 * @param {Uint8Array} message
 * @param {Uint8Array} publicKeyBundle
 */
export function verifyHybrid(signature, message, publicKeyBundle) {
  if (!(signature instanceof Uint8Array) || signature.length !== HYBRID_SIG_LEN) return false;
  let pk;
  try {
    pk = splitSignPublicKey(publicKeyBundle);
  } catch {
    return false;
  }
  let okEd = false;
  let okDsa = false;
  try {
    okEd = ed25519.verify(signature.subarray(0, ED25519_SIG_LEN), message, pk.ed);
  } catch {
    okEd = false;
  }
  try {
    okDsa = ml_dsa65.verify(signature.subarray(ED25519_SIG_LEN), message, pk.dsa);
  } catch {
    okDsa = false;
  }
  return okEd && okDsa;
}
