/**
 * session.js — 解錠中の状態
 *
 * ── どこに置くか ─────────────────────────────────────────────────────────
 *  chrome.storage.session に置く。ディスクに書かれず、ブラウザを閉じると消える。
 *  MV3 の Service Worker は 30 秒アイドルで終了してメモリを失うので、
 *  SW のグローバル変数に置くと数十秒ごとにロックされてしまう。
 *
 *  ★ setAccessLevel は既定の TRUSTED_CONTEXTS のままにする。
 *    これを 'TRUSTED_AND_UNTRUSTED_CONTEXTS' にすると **コンテンツスクリプトから
 *    読めるようになる** ＝ ページと同居するコードに保管庫の鍵を晒すことになる。
 *    絶対に変えない。
 *
 * ── 何を置くか ───────────────────────────────────────────────────────────
 *  VRK（32B）と、サーバから取った暗号化 blob。**平文アイテムは置かない**。
 *  必要になった時にその場で復号して、使い終わったら捨てる。
 *  「ロック中」を暗号学的に意味のある状態にするため、ロック時は VRK を消す。
 *
 * ── 自動ロック ───────────────────────────────────────────────────────────
 *  chrome.alarms で 1 分ごとに最終操作時刻を見る。
 *  既定 5 分。ブラウザ起動時は必ずロック状態から始まる（session は消えている）。
 */

const KEY = 'unlocked';
export const DEFAULT_LOCK_MINUTES = 5;

function b64(bytes) {
  let s = '';
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function unb64(str) {
  const bin = atob(str.replace(/-/g, '+').replace(/_/g, '/'));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * @param {Object} s
 * @param {Uint8Array} s.vrk
 * @param {Uint8Array} s.accountId
 * @param {Uint8Array} s.signSeed
 * @param {Object} s.keyset
 * @param {Object|null} s.vaultRecord サーバから取った {seq,keyEpoch,blob,sig}
 * @param {string} s.token
 */
export async function setUnlocked(s) {
  await chrome.storage.session.set({
    [KEY]: {
      vrk: b64(s.vrk),
      accountId: b64(s.accountId),
      signSeed: b64(s.signSeed),
      keyset: s.keyset,
      vaultRecord: s.vaultRecord ?? null,
      at: Date.now(),
    },
  });
}

/**
 * ★ 期限は **読み出すたびに**判定する。
 *   以前はアラーム（1分ごと）でしか判定しておらず、
 *   MV3 の Service Worker が眠っていてアラームが飛ばなかった場合、
 *   「自動ロック 5 分」を過ぎても保管庫が復号可能なままだった。
 *   ロックを暗号学的に意味のある状態にするには、消費側で必ず見る。
 */
export async function getUnlocked() {
  const v = (await chrome.storage.session.get(KEY))[KEY];
  if (!v) return null;
  const minutes = await lockMinutes();
  if (Date.now() - v.at > minutes * 60_000) {
    await chrome.storage.session.remove(KEY);
    return null;
  }
  return {
    vrk: unb64(v.vrk),
    accountId: unb64(v.accountId),
    signSeed: unb64(v.signSeed),
    keyset: v.keyset,
    vaultRecord: v.vaultRecord,
    at: v.at,
  };
}

export async function touch() {
  const v = (await chrome.storage.session.get(KEY))[KEY];
  if (!v) return;
  const minutes = await lockMinutes();
  if (Date.now() - v.at > minutes * 60_000) {
    await chrome.storage.session.remove(KEY);
    return;
  }
  v.at = Date.now();
  await chrome.storage.session.set({ [KEY]: v });
}

export async function lock() {
  await chrome.storage.session.remove(KEY);
}

export async function isUnlocked() {
  return (await getUnlocked()) !== null;
}

export async function lockMinutes() {
  const v = (await chrome.storage.local.get('lockMinutes')).lockMinutes;
  return Number.isInteger(v) && v >= 1 && v <= 240 ? v : DEFAULT_LOCK_MINUTES;
}

// 「最後に見た seq / keyEpoch」は localstore.js（IndexedDB）が持つ。
// サーバレスなので保管庫の実体と同じ場所で管理するのが自然で、
// 二重管理して食い違うのを避ける。
