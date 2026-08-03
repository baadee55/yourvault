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
/** 最終操作時刻だけを置くキー。鍵素材と分けてある（touch() のコメント参照）。 */
const AT_KEY = 'unlockedAt';
export const DEFAULT_LOCK_MINUTES = 5;

function b64(bytes) {
  // ★ 1バイトずつ文字列連結すると、鍵の前半部分のコピーが不変文字列として
  //   バイト数ぶん散らばる（ロックしても消せない）。1回で作る。
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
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
  const now = Date.now();
  await chrome.storage.session.set({
    [KEY]: {
      vrk: b64(s.vrk),
      accountId: b64(s.accountId),
      signSeed: b64(s.signSeed),
      keyset: s.keyset,
      vaultRecord: s.vaultRecord ?? null,
      at: now,
    },
    [AT_KEY]: now,
  });
}

/**
 * ★ 期限は **読み出すたびに**判定する。
 *   以前はアラーム（1分ごと）でしか判定しておらず、
 *   MV3 の Service Worker が眠っていてアラームが飛ばなかった場合、
 *   「自動ロック 5 分」を過ぎても保管庫が復号可能なままだった。
 *   ロックを暗号学的に意味のある状態にするには、消費側で必ず見る。
 */
/** 最終操作時刻。**鍵素材とは別のキー**に置く（理由は touch() を参照）。 */
async function lastAt() {
  const t = (await chrome.storage.session.get(AT_KEY))[AT_KEY];
  return typeof t === 'number' ? t : null;
}

export async function getUnlocked() {
  const v = (await chrome.storage.session.get(KEY))[KEY];
  if (!v) return null;
  const at = (await lastAt()) ?? v.at;
  const minutes = await lockMinutes();
  if (Date.now() - at > minutes * 60_000) {
    await chrome.storage.session.remove([KEY, AT_KEY]);
    return null;
  }
  return {
    vrk: unb64(v.vrk),
    accountId: unb64(v.accountId),
    signSeed: unb64(v.signSeed),
    keyset: v.keyset,
    vaultRecord: v.vaultRecord,
    at,
  };
}

/**
 * 自動ロックの時計を進める。
 *
 * ★ **時刻だけを書く**。鍵素材には触らない。
 *   以前はレコード全体を読んで `at` を書き換えて戻していたので、
 *   read → (await) → write の間に別コンテキストが setUnlocked() すると、
 *   **古い vrk / keyset / vaultRecord がそのまま書き戻されていた**（監査で検出）。
 *   拡張のページと Service Worker は別プロセスで、どちらも毎操作これを呼ぶ。
 *   最悪の筋: 失効（rotateVrk）の直後にポップアップ側の touch が着地して
 *   **失効前の keyset に戻る**＝失効させたパスキーがまた開くようになり、
 *   しかも画面は「失効しました」と出したまま。
 *   時刻を別キーにすれば、この経路自体が消える。
 */
export async function touch() {
  const at = await lastAt();
  if (at === null) return; // ロック済み or 未解錠
  const minutes = await lockMinutes();
  if (Date.now() - at > minutes * 60_000) {
    await chrome.storage.session.remove([KEY, AT_KEY]);
    return;
  }
  await chrome.storage.session.set({ [AT_KEY]: Date.now() });
}

export async function lock() {
  await chrome.storage.session.remove([KEY, AT_KEY]);
}

export async function isUnlocked() {
  return (await getUnlocked()) !== null;
}

export async function lockMinutes() {
  const v = (await chrome.storage.local.get('lockMinutes')).lockMinutes;
  return Number.isInteger(v) && v >= 1 && v <= 240 ? v : DEFAULT_LOCK_MINUTES;
}

/**
 * 自動ロックまでの分数を保存する。
 * ★ 以前は読み出す口だけがあって**書き込む口が無かった**ので、ポップアップは
 *   利用者が変えられない数字を「あと N 分でロック」と表示していた（監査で検出）。
 */
export async function setLockMinutes(v) {
  const n = Number(v);
  if (!Number.isInteger(n) || n < 1 || n > 240) throw new Error('lockMinutes must be 1..240');
  await chrome.storage.local.set({ lockMinutes: n });
}

// 「最後に見た seq / keyEpoch」は localstore.js（IndexedDB）が持つ。
// サーバレスなので保管庫の実体と同じ場所で管理するのが自然で、
// 二重管理して食い違うのを避ける。
