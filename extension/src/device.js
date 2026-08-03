/**
 * device.js — 端末秘密（Device Secret）
 *
 * 役割は「パスキー提供者の侵害だけでは保管庫を開けなくする」こと。
 *
 * FIDO Credential Exchange Format (CXF) は hmac-secret のシードを平文32Bで
 * 書き出す仕様で、Apple は iOS 26 / macOS 26 で実装済み。しかも「取り込む側は
 * 追加の導出をしてはならない」と明記されている。つまり PRF 値はハードウェアに
 * 束縛されていない。iCloud / Google アカウントを取られたら PRF は再現される。
 *
 * そこで KEK の材料を PRF だけにせず、この端末秘密との連結にする。
 *   KEK = HKDF(ikm = PRF || DeviceSecret, ...)
 *
 * ── どこまで守れるか（正直に）─────────────────────────────────────────
 *  ✅ パスキー提供者（iCloud/Google）の侵害・CXF によるシード持ち出し
 *  ✅ chrome.storage.local の LevelDB を直接読む形の窃取
 *      （生の32Bは保存せず、非抽出 CryptoKey で暗号化して保存するため）
 *  ❌ 同じプロファイルで動く任意コード実行
 *      （非抽出 CryptoKey は「JS が生バイトを読めない」だけで、
 *        同じオリジンから使うことは当然できる。ハードウェア封印ではない）
 *
 *  ブラウザ拡張という実行環境では ❌ は原理的に塞げない。
 *  塞げないものを塞げると書かないこと。
 */

const DB_NAME = 'laxdvault-device';
const STORE = 'keys';
const KEY_ID = 'wrap-v1';
const SECRET_STORAGE_KEY = 'deviceSecretWrapped';
const DEVICE_ID_KEY = 'deviceId';

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function tx(db, mode, fn) {
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const req = fn(t.objectStore(STORE));
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

/**
 * 非抽出 AES-GCM 鍵。IndexedDB に CryptoKey として置く。
 * extractable:false なので、拡張自身の JS からも生バイトは取り出せない。
 */
async function getWrapKey() {
  const db = await idb();
  let key = await tx(db, 'readonly', (s) => s.get(KEY_ID));
  if (!key) {
    key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    await tx(db, 'readwrite', (s) => s.put(key, KEY_ID));
  }
  db.close();
  return key;
}

function b64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function unb64(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * 端末秘密が「あったのに開けなくなった」時に投げる。
 *
 * ★ なぜ専用の型が要るか
 *   端末秘密は2か所に分かれて置かれている:
 *     - 包む鍵      … IndexedDB（非抽出 CryptoKey）
 *     - 包まれた本体 … chrome.storage.local
 *   ブラウザの「閲覧データの削除」は片方だけ消すことがあり、その時
 *   decrypt が生の OperationError を投げる。
 *   そのまま出すと「操作は失敗しました」としか出ず、利用者は
 *   壊れたのか使い方を間違えたのか判断できない。
 *   ここで型と日本語/英語の説明を付け、UI が
 *   「この端末を登録し直してください（復旧キーが要ります）」へ誘導できるようにする。
 */
export class DeviceSecretLostError extends Error {
  constructor() {
    super(
      'この端末の鍵素材が失われました（ブラウザのデータ削除などが原因）。' +
        'この端末を登録し直してください（復旧キーが必要です）。 / ' +
        "This device's key material is gone (browser data was likely cleared). " +
        'Re-enroll this device using your recovery key.',
    );
    this.name = 'DeviceSecretLostError';
    this.code = 'device_secret_lost';
  }
}

/**
 * この端末の秘密（32B）を取り出す。無ければ作る。
 * @returns {Promise<Uint8Array>}
 */
export async function getDeviceSecret() {
  const wrapKey = await getWrapKey();
  const stored = (await chrome.storage.local.get(SECRET_STORAGE_KEY))[SECRET_STORAGE_KEY];

  if (stored) {
    let pt;
    try {
      pt = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: unb64(stored.iv) },
        wrapKey,
        unb64(stored.ct),
      );
    } catch {
      // 包む鍵（IndexedDB）だけが消えた状態。新しく作り直すと
      // 「別の端末秘密」になり、既存のスロットが黙って開かなくなるので、
      // ここで明示的に失敗させる。
      throw new DeviceSecretLostError();
    }
    const out = new Uint8Array(pt);
    if (out.length !== 32) throw new DeviceSecretLostError();
    return out;
  }

  // 記録が丸ごと無い＝この端末では初めて。新規に作る。
  // （storage.local だけ消えた場合もここに来る。その時は新しい秘密になるので
  //   既存スロットの検算に失敗し、UI は「この端末の登録が必要」に分岐する）
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, wrapKey, secret);
  await chrome.storage.local.set({
    [SECRET_STORAGE_KEY]: { iv: b64(iv), ct: b64(new Uint8Array(ct)) },
  });
  return secret;
}

/** この端末を識別する 16B。秘密ではない（スロットの分離に使うだけ）。 */
export async function getDeviceId() {
  const cur = (await chrome.storage.local.get(DEVICE_ID_KEY))[DEVICE_ID_KEY];
  if (typeof cur === 'string' && cur.length > 0) return cur;
  const raw = crypto.getRandomValues(new Uint8Array(16));
  const id = btoa(String.fromCharCode(...raw)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  await chrome.storage.local.set({ [DEVICE_ID_KEY]: id });
  return id;
}

/**
 * 壊れた端末秘密を捨てて、次回に作り直させる。
 *
 * ★ これが無いと DeviceSecretLostError が **行き止まり**になる。
 *   包む鍵（IndexedDB）だけが消えると decrypt が永久に失敗し、
 *   getDeviceSecret() を呼ぶ全経路——解錠だけでなく
 *   **復旧・端末追加・新規作成まで**——が同じ例外で死ぬ。
 *   エラー文が「復旧キーで登録し直してください」と案内しているのに、
 *   その復旧経路自体が同じ例外を投げていた（監査で検出）。
 *
 *   新しいスロットを作る流れ（新規作成／端末追加／復旧）では、
 *   端末秘密が新品でも困らない。だからそこでだけ捨てて作り直す。
 *   既存スロットを開く unlock() では捨ててはいけない（本当に必要な鍵なので）。
 */
export async function resetDeviceSecret() {
  await chrome.storage.local.remove([SECRET_STORAGE_KEY]);
  const db = await idb();
  await tx(db, 'readwrite', (s) => s.delete(KEY_ID));
  db.close();
}

/**
 * この端末をこの保管庫から切り離す。
 * 端末秘密を消すと、この端末のスロットは二度と開けなくなる（意図した動作）。
 */
export async function forgetDevice() {
  await chrome.storage.local.remove([SECRET_STORAGE_KEY, DEVICE_ID_KEY]);
  const db = await idb();
  await tx(db, 'readwrite', (s) => s.delete(KEY_ID));
  db.close();
}
