/**
 * kdf.js — 鍵導出
 *
 * 方針:
 *  - HKDF は RFC 5869 の Extract+Expand を必ず両方使う。
 *    Bitwarden は Expand のみ・salt 無し・info は "enc"/"mac" の3バイトで、
 *    アカウント毎の domain separation が無い。同じパスキーを別 RP に使い回された
 *    場合に同じ鍵が出る構造になっている。ここでは真似しない。
 *  - ハッシュは SHA-512（PQ 時代の NIST 推奨に合わせる。Grover 後も余裕がある）
 *  - info は必ず「用途 + アカウント + 対象」まで含めた完全修飾文字列にする
 */

import { hkdf } from '@noble/hashes/hkdf.js';
import { sha512 } from '@noble/hashes/sha2.js';
import { argon2id } from '@noble/hashes/argon2.js';
import { KEY_LEN, INFO } from './format.js';
import { u8, concatBytes, bytesToHex } from './bytes.js';

/**
 * HKDF-SHA-512。salt 省略は許さない（省略できると呼び出し側が手を抜くため）。
 * @param {Uint8Array} ikm
 * @param {Uint8Array} salt   32B 以上
 * @param {string} info       完全修飾の用途文字列
 * @param {number} length
 */
export function derive(ikm, salt, info, length = KEY_LEN) {
  if (!(ikm instanceof Uint8Array) || ikm.length === 0) throw new Error('kdf: ikm required');
  if (!(salt instanceof Uint8Array) || salt.length < 32) throw new Error('kdf: salt must be >= 32 bytes');
  if (typeof info !== 'string' || info.length === 0) throw new Error('kdf: info required');
  return hkdf(sha512, ikm, salt, u8(info), length);
}

/**
 * VRK（保管庫ルート鍵）から用途別の副鍵を作る。salt は VRK 自体が高エントロピーなので
 * accountId を使う（公開値でよい。役割は domain separation）。
 * @param {Uint8Array} vrk 32B
 * @param {Uint8Array} accountId 32B
 * @param {string} info INFO.* のいずれか
 */
export function deriveSub(vrk, accountId, info, length = KEY_LEN) {
  return derive(vrk, accountId, info, length);
}

/**
 * パスキー封筒の KEK。
 *   IKM  = PRF出力(32B) || 端末秘密(32B)
 *   salt = サーバ保管のランダム 32B（credential ごとに別）
 *   info = "laxdvault/v1/kek-passkey|<accountIdHex>|<credentialIdB64url>|uv1"
 *
 * info 末尾の "uv1" は、userVerification=required で得た PRF（CredRandomWithUV）
 * であることを鍵導出に刻む印。非UV の CredRandomWithoutUV が混ざった場合に
 * 「別の鍵になる」ことを明示的に意図しているというマーカーでもある。
 *
 * @param {Uint8Array} prfOutput 32B
 * @param {Uint8Array} deviceSecret 32B
 * @param {Uint8Array} kdfSalt 32B
 * @param {Uint8Array} accountId 32B
 * @param {string} credentialIdB64url
 */
export function deriveKekPasskey(prfOutput, deviceSecret, kdfSalt, accountId, credentialIdB64url) {
  if (!(prfOutput instanceof Uint8Array) || prfOutput.length !== 32) {
    throw new Error('kdf: prfOutput must be exactly 32 bytes');
  }
  if (!(deviceSecret instanceof Uint8Array) || deviceSecret.length !== 32) {
    throw new Error('kdf: deviceSecret must be exactly 32 bytes');
  }
  if (typeof credentialIdB64url !== 'string' || !credentialIdB64url) {
    throw new Error('kdf: credentialId required');
  }
  const info = `${INFO.KEK_PASSKEY}|${bytesToHex(accountId)}|${credentialIdB64url}|uv1`;
  return derive(concatBytes(prfOutput, deviceSecret), kdfSalt, info);
}

/**
 * 復旧キットの KEK。
 *
 * 復旧キー(RK) は 256bit の CSPRNG なので、原理的には伸長不要。
 * それでも Argon2id を通すのは「多層防御」であって強度の主役ではない:
 *   - 将来 RK を短縮表記や部分パスフレーズと併用した場合の保険
 *   - サーバに封筒だけが渡った状態での総当たりコストを上げる
 * パラメータは復旧が数秒で終わる範囲に抑える（復旧は年に0回か1回の操作）。
 *
 * @param {Uint8Array} recoveryKey 32B
 * @param {Uint8Array} kdfSalt 32B
 * @param {Uint8Array} accountId 32B
 */
export function deriveKekRecovery(recoveryKey, kdfSalt, accountId) {
  if (!(recoveryKey instanceof Uint8Array) || recoveryKey.length !== 32) {
    throw new Error('kdf: recoveryKey must be exactly 32 bytes');
  }
  const stretched = argon2id(recoveryKey, kdfSalt, ARGON2_PARAMS);
  const info = `${INFO.KEK_RECOVERY}|${bytesToHex(accountId)}`;
  return derive(stretched, kdfSalt, info);
}

/** 変更禁止。変えると既存の復旧キットが使えなくなる。 */
export const ARGON2_PARAMS = Object.freeze({ t: 3, m: 65536, p: 1, dkLen: 32 }); // m は KiB 単位 = 64 MiB

/**
 * 復旧時に「サーバへ keyset を要求する権利」を示す合言葉。
 *
 * 復旧はパスキーを全部失った状況なので WebAuthn で認証できない。
 * かといって accountId だけで封筒一式を配ると、accountId を知った相手に
 * オフライン攻撃の材料を渡すことになる（実際には 256bit 鍵なので破れないが、
 * 配る理由が無い）。
 *
 * これは **暗号鍵ではなくアクセストークン**。Argon2id を通さず HKDF だけで作る。
 * サーバは SHA-256 したものしか保持しないので、サーバDBが流出しても
 * これ自体は復元できず、仮に漏れても得られるのは不透明な封筒だけ。
 *
 * @param {Uint8Array} recoveryKey 32B
 * @param {Uint8Array} accountId 32B
 */
export function deriveRecoveryAuth(recoveryKey, accountId) {
  if (!(recoveryKey instanceof Uint8Array) || recoveryKey.length !== 32) {
    throw new Error('kdf: recoveryKey must be exactly 32 bytes');
  }
  return derive(recoveryKey, accountId, `${INFO.RECOVERY_AUTH}|${bytesToHex(accountId)}`, 32);
}
