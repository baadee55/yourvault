/**
 * ============================================================================
 * localstore.js — サーバの代わり（ローカル保管）の【正典】
 * ============================================================================
 * @canon ローカル保管・巻き戻し検出の基準線
 * サーバを持たないので、これまでサーバが持っていたもの
 *   （keyset ＝ 封筒の束 / vault ＝ 暗号化 blob と署名）
 * を端末のストレージに置く。
 *
 * ── どこに置くか ─────────────────────────────────────────────────────────
 *  IndexedDB（拡張オリジン）に置く。chrome.storage.local ではなく IndexedDB なのは、
 *  64KiB 単位の blob を扱うのに向いていること、および 1 レコードずつ原子的に
 *  差し替えられること（書きかけで壊れた状態を残さない）。
 *
 * ── ★ ここが消えると保管庫は消える ───────────────────────────────────
 *  拡張のストレージは以下で消える:
 *    - 拡張の削除／再インストール
 *    - Chrome の「閲覧履歴データの削除」でCookieとサイトデータを選んだ場合
 *    - プロファイルの初期化・別PCへの移行
 *  つまり **バックアップファイルが本体**であり、これは高速な作業用コピーにすぎない。
 *  保存のたびに dirty フラグを立て、UI が常時「未バックアップ」を出すこと。
 *
 * ── 巻き戻し ─────────────────────────────────────────────────────────────
 *  サーバが居ないので「悪意あるサーバによる巻き戻し」は消える。
 *  代わりに「古いバックアップを取り込む」というユーザー操作がありうるので、
 *  lastSeen（見た中で最大の seq / keyEpoch）を別レコードで持ち、
 *  取り込み時に古ければ **黙って上書きせず警告する**。
 * ============================================================================
 */

import { vaultTag } from '../../core/src/vault.js';

const DB_NAME = 'laxdvault';
const DB_VERSION = 1;
const STORE = 'state';

const K_KEYSET = 'keyset';
const K_VAULT = 'vault';
const K_LASTSEEN = 'lastSeen';
const K_BACKUP = 'backup';

function open() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION);
    req.onupgradeneeded = () => {
      if (!req.result.objectStoreNames.contains(STORE)) req.result.createObjectStore(STORE);
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function get(key) {
  const db = await open();
  try {
    return await new Promise((resolve, reject) => {
      const r = db.transaction(STORE, 'readonly').objectStore(STORE).get(key);
      r.onsuccess = () => resolve(r.result ?? null);
      r.onerror = () => reject(r.error);
    });
  } finally {
    db.close();
  }
}

/** 複数キーを1トランザクションで書く（keyset と vault が食い違う状態を作らない）。 */
async function putAll(entries) {
  const db = await open();
  try {
    await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, 'readwrite');
      const os = tx.objectStore(STORE);
      for (const [k, v] of entries) {
        if (v === null) os.delete(k);
        else os.put(v, k);
      }
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
  } finally {
    db.close();
  }
}

// ---------------------------------------------------------------------------

export async function loadState() {
  const [keyset, vault, lastSeen, backup] = await Promise.all([
    get(K_KEYSET),
    get(K_VAULT),
    get(K_LASTSEEN),
    get(K_BACKUP),
  ]);
  return { keyset, vault, lastSeen, backup: backup ?? { dirty: false, at: null, seq: null } };
}

export async function hasAccount() {
  return (await get(K_KEYSET)) !== null;
}

/**
 * keyset と vault を **同時に**書く。
 * 鍵のローテーションでは両方が同じ世代でなければ保管庫が開かなくなるので、
 * 別々に書ける API を用意しない。
 *
 * ── 破ってはいけない約束 ───────────────────────────────────────────────
 * @invariant lastSeen（巻き戻し検出の基準線）を resetSeen 無しで後退させない
 * @test ★ saveState は lastSeen を後退させない
 *
 * @invariant 基準線より下のレコードは、resetSeen が無ければ**保存自体を断る**
 *   （保存すると openVault が毎回 RollbackError になり、二度と開けなくなるため。
 *    実際に recoverFrom で resetSeen を渡し忘れてこの状態を作り込んだ）
 * @test ★ 復旧は巻き戻し検出の基準線を張り直す
 */
export async function saveState({ keyset, vault, markDirty = true, resetSeen = false }) {
  const entries = [[K_KEYSET, keyset]];
  if (vault !== undefined) entries.push([K_VAULT, vault]);

  // ★ lastSeen（巻き戻し検出の基準線）は **勝手に下げない**。
  //   以前はここで無条件に上書きしていたため、noteSeen() の「前進のみ」が
  //   本番では一度も効いていなかった（saveState の後に呼ばれるので手遅れ）。
  //   その結果、承知のうえで古いファイルを1回復元すると基準線が下がり、
  //   以後は**旧ブランチの版が警告ゼロで適用される**（監査で実測）。
  //   下げてよいのは「これを新しい基準にする」と明示した復元だけ。
  if (vault) {
    const cur = await get(K_LASTSEEN);
    const goesBack =
      !!cur && (vault.keyEpoch < cur.keyEpoch || (vault.keyEpoch === cur.keyEpoch && vault.seq < cur.seq));
    if (!goesBack || resetSeen) {
      // tag は「同じ seq の別系統」を見分けるための指紋。手元にだけ置く（ファイルには入れない）。
      entries.push([K_LASTSEEN, { seq: vault.seq, keyEpoch: vault.keyEpoch, tag: vaultTag(vault) }]);
    } else {
      // ★ 仕掛け（tripwire）: ここに来たら、これから保存するレコードが基準線より下なのに
      //   基準線を張り直す指示が無い＝**保存した直後から二度と開けない状態**になる。
      //   openVault は毎回 lastSeen と突き合わせるので、以後ずっと RollbackError。
      //   実際に recoverFrom で resetSeen を付け忘れてこれを作り込んだ（監査で検出）。
      //   黙って壊すくらいなら書き込みを断る。手元の状態はそのまま残る。
      throw new Error(
        `localstore: refusing to store a vault (seq ${vault.seq}, epoch ${vault.keyEpoch}) ` +
          `below the rollback baseline (seq ${cur.seq}, epoch ${cur.keyEpoch}) without resetSeen — ` +
          'it would be unopenable. Pass resetSeen:true if this is a deliberate restore.',
      );
    }
  }

  if (markDirty) {
    entries.push([K_BACKUP, { dirty: true, at: null, seq: vault ? vault.seq : null }]);
  }
  await putAll(entries);
}

/** バックアップを書き出したことを記録する（UI の警告を消すため）。 */
export async function markBackedUp(seq, atMs) {
  await putAll([[K_BACKUP, { dirty: false, at: atMs, seq }]]);
}

export async function getBackupState() {
  return (await get(K_BACKUP)) ?? { dirty: false, at: null, seq: null };
}

export async function getLastSeen() {
  return await get(K_LASTSEEN);
}

/**
 * 見た中で最大の seq / keyEpoch を記録する。**前進のみ**。
 * 後退させると「古いバックアップの取り込み」を検出できなくなる。
 */
export async function noteSeen(seq, keyEpoch) {
  const cur = await get(K_LASTSEEN);
  if (cur && (keyEpoch < cur.keyEpoch || (keyEpoch === cur.keyEpoch && seq < cur.seq))) return;
  await putAll([[K_LASTSEEN, { seq, keyEpoch }]]);
}

/**
 * この端末からアカウントを消す。
 * ★ バックアップファイルと復旧キーが無ければ二度と戻せない。
 *   呼び出し側は必ず明示的な確認を取ること。
 */
export async function wipe() {
  await putAll([
    [K_KEYSET, null],
    [K_VAULT, null],
    [K_LASTSEEN, null],
    [K_BACKUP, null],
  ]);
}
