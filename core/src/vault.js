/**
 * ============================================================================
 * vault.js — 保管庫の中身と同期形式の【正典】
 * @canon 保管庫の中身・署名・巻き戻し検出
 * ============================================================================
 *
 * ── 二重の封 ─────────────────────────────────────────────────────────────
 *
 *  層1: アイテム個別の封  AEAD(CEK_j, item_j, AAD{ITEM, itemId, itemVersion, epoch})
 *       - CEK は書き込みのたびに新規生成する（nonce 再利用を原理的に排除）
 *       - CEK 自体は itemWrap 鍵で包む
 *       - 目的: 位置の束縛（cut-and-paste 封鎖）と、将来のアイテム単位共有
 *       - ここではパディングしない（この層は VRK 保持者にしか見えないため）
 *
 *  層2: 保管庫全体を1つの不透明 blob に  sealPadded(blobKey, 層1の集合)
 *       - 目的: サーバに対する秘匿。件数・どれが更新されたか・各アイテムの長さ、
 *         すべて分からなくする
 *       - 同期はアイテム単位の差分ではなく **blob 丸ごと置き換え**
 *
 *  Bitwarden はアイテム単位で同期するため、サーバはアイテム数・暗号文長・
 *  更新時刻・フォルダ構造のグラフを常時観測できる。ここを塞ぐのが層2。
 *
 * ── 巻き戻し検出 ─────────────────────────────────────────────────────────
 *
 *  サーバが「古い blob を返す」だけで、削除したはずの漏洩済みパスワードを
 *  復活させられる。Bitwarden にはこれを検出する機構が無い。
 *
 *  対策:
 *   - seq（単調増加）と keyEpoch を blob の AAD に入れる ＝ 改竄すると復号が落ちる
 *   - さらにアカウント署名鍵（Ed25519 + ML-DSA-65 ハイブリッド）で
 *     (accountId, seq, keyEpoch, blob) に署名する
 *   - クライアントは **最後に見た seq / keyEpoch をローカルに保持** し、
 *     それより小さい値が返ってきたら **復号せずに停止して警告**する
 *
 *  署名を別に持つ理由（AEAD だけでは足りない理由）:
 *   - 復号前に真正性を判定できる（VRK を触る前に巻き戻しを弾ける）
 *   - VRK を持たないバックアップ検証者が「本物か」を確認できる
 *   - 将来の共有で相手に真正性を示す土台になる
 *  HMAC は AEAD と役割が重複するので置かない（層を増やすほどバグる）。
 * ============================================================================
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { KIND, padTargetBlob } from './format.js';
import { seal, open, sealPadded, openPadded, DecryptError } from './aead.js';
import { subKeys } from './envelope.js';
import * as pq from './pq.js';
import {
  randomBytes,
  concatBytes,
  toB64url,
  fromB64url,
  u8,
  u32be,
  u64be,
  bytesToUtf8,
  clean,
} from './bytes.js';
import { frame, MAGIC } from './format.js';

export const ITEM_TYPES = Object.freeze(['login', 'note', 'card', 'identity', 'sshKey', 'other']);

/** 新しいアイテムの雛形。すべての内容は暗号文の中に入る（URL・タイトル含む）。 */
export function newItem(partial = {}) {
  return {
    id: toB64url(randomBytes(16)),
    ver: 1,
    type: partial.type ?? 'login',
    name: partial.name ?? '',
    /** ログイン情報 */
    username: partial.username ?? '',
    password: partial.password ?? '',
    totp: partial.totp ?? '',
    /**
     * 完全一致するオリジンの配列。 例: ["https://example.com"]
     * ワイルドカードもサブドメイン一致も持たせない（DESIGN.md §7）。
     */
    origins: partial.origins ?? [],
    notes: partial.notes ?? '',
    /** 任意の追加フィールド [{name, value, hidden}] */
    fields: partial.fields ?? [],
    /** カード・ID・SSH鍵などの型別ペイロード */
    extra: partial.extra ?? {},
    favorite: partial.favorite ?? false,
    folder: partial.folder ?? '',
    createdAt: partial.createdAt ?? null,
    updatedAt: partial.updatedAt ?? null,
    /** 過去のパスワード（インポート時に引き継ぐ） */
    history: partial.history ?? [],
  };
}

// ---------------------------------------------------------------------------
// 層1: アイテム個別の封
// ---------------------------------------------------------------------------

function itemObjectId(itemId) {
  return sha256(u8(`item:${itemId}`)).subarray(0, 16);
}

function itemCtx(accountId, item, keyEpoch, kind) {
  return {
    kind,
    accountId,
    objectId: itemObjectId(item.id),
    objectVersion: item.ver,
    keyEpoch,
  };
}

/**
 * アイテムを封じる。CEK は毎回作り直す。
 * @returns {{id:string, ver:number, encKey:string, body:string}}
 */
export function sealItem(accountId, vrk, item, keyEpoch) {
  const sub = subKeys(vrk, accountId);
  const cek = randomBytes(32);
  const body = seal(cek, u8(JSON.stringify(item)), itemCtx(accountId, item, keyEpoch, KIND.ITEM));
  const encKey = seal(sub.itemWrap, cek, itemCtx(accountId, item, keyEpoch, KIND.ITEM_KEY));
  clean(cek, sub.itemWrap, sub.blob, sub.kemPubWrap, sub.signSeedWrap, sub.manifestMac);
  return { id: item.id, ver: item.ver, encKey: toB64url(encKey), body: toB64url(body) };
}

export function openItem(accountId, vrk, sealedItem, keyEpoch) {
  const sub = subKeys(vrk, accountId);
  const stub = { id: sealedItem.id, ver: sealedItem.ver };
  const cek = open(sub.itemWrap, fromB64url(sealedItem.encKey), itemCtx(accountId, stub, keyEpoch, KIND.ITEM_KEY));
  try {
    const raw = open(cek, fromB64url(sealedItem.body), itemCtx(accountId, stub, keyEpoch, KIND.ITEM));
    const item = JSON.parse(bytesToUtf8(raw));
    // 封の外側で主張されている id/ver と、中身の id/ver が食い違ったら拒否する。
    // （AAD で縛っているので理論上ありえないが、ここが崩れると全部崩れるので二重に見る）
    if (item.id !== sealedItem.id || item.ver !== sealedItem.ver) {
      throw new DecryptError('item id/version mismatch');
    }
    return item;
  } finally {
    clean(cek, sub.itemWrap);
  }
}

// ---------------------------------------------------------------------------
// 層2: 保管庫全体の blob
// ---------------------------------------------------------------------------

/** 署名対象の正規形。ここを変えると過去の署名が検証できなくなる。 */
function signedMessage(accountId, seq, keyEpoch, blob) {
  return frame([MAGIC, u8('vault-blob/v1'), accountId, u64be(seq), u32be(keyEpoch), blob]);
}

/**
 * 保管庫を1つの blob に封じて、署名を付ける。
 * @param {Object} p
 * @param {Uint8Array} p.accountId
 * @param {Uint8Array} p.vrk
 * @param {Uint8Array} p.signSeed 64B
 * @param {number} p.keyEpoch
 * @param {number} p.seq         単調増加。必ず前回 +1 以上にする
 * @param {Array} p.items        平文アイテムの配列
 * @param {Object} [p.meta]      フォルダ名など、アイテム以外の中身
 */
export function sealVault({ accountId, vrk, signSeed, keyEpoch, seq, items, meta }) {
  if (!Number.isSafeInteger(seq) || seq < 1) throw new Error('vault: seq must be a positive integer');
  const sub = subKeys(vrk, accountId);
  const sealedItems = items.map((it) => sealItem(accountId, vrk, it, keyEpoch));
  const payload = u8(JSON.stringify({ v: 1, meta: meta ?? {}, items: sealedItems }));
  // ★ padTargetBlob（64KiB 刻み）を使う。既定の細かいバケットだと blob 長から
  //   アイテム件数が読めてしまう（format.js のコメント参照）。
  const blob = sealPadded(
    sub.blob,
    payload,
    { kind: KIND.BLOB, accountId, objectVersion: seq, keyEpoch },
    padTargetBlob,
  );
  const sig = pq.signHybrid(signedMessage(accountId, seq, keyEpoch, blob), signSeed);
  clean(sub.blob, sub.itemWrap, sub.manifestMac, sub.kemPubWrap, sub.signSeedWrap, payload);
  return { v: 1, seq, keyEpoch, blob: toB64url(blob), sig: toB64url(sig) };
}

export class RollbackError extends Error {
  constructor(message) {
    super(message);
    this.name = 'RollbackError';
  }
}

export class SignatureError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SignatureError';
  }
}

/**
 * サーバから受け取った blob を開く。
 *
 * ★ lastSeen を必ず渡すこと。渡さないと巻き戻し検出が効かない。
 *   lastSeen はクライアントのローカルストレージに置く（サーバに聞かない）。
 *
 * @param {Object} p
 * @param {Uint8Array} p.accountId
 * @param {Uint8Array} p.vrk
 * @param {Uint8Array} p.signPublicKey  keyset.signPublicKey（VRK なしでも検証できる）
 * @param {Object} p.record             {seq, keyEpoch, blob, sig}
 * @param {{seq:number, keyEpoch:number}|null} p.lastSeen
 */
export function openVault({ accountId, vrk, signPublicKey, record, lastSeen }) {
  const blob = fromB64url(record.blob);
  const sig = fromB64url(record.sig);

  // 1) 復号する前に署名を見る。VRK を触る前に偽物・巻き戻しを弾く。
  if (!pq.verifyHybrid(sig, signedMessage(accountId, record.seq, record.keyEpoch, blob), signPublicKey)) {
    throw new SignatureError('vault signature verification failed');
  }

  // 2) 巻き戻し検出。サーバが古い（正しく署名された）版を返す攻撃はここでしか止まらない。
  //
  // ★ seq と keyEpoch は **どちらも独立に単調増加**でなければならない。
  //   以前は「同じ epoch のときだけ seq を見る」実装で、
  //   「epoch は新しいが seq は古い」レコードが素通りしていた。
  //   ローテーションは必ず seq を +1 して再暗号化する（reencryptVault）ので、
  //   epoch が上がって seq が下がることは正常系では起こりえない。
  //   起きたらサーバが2つの履歴を継ぎ合わせている。
  if (lastSeen) {
    if (record.keyEpoch < lastSeen.keyEpoch) {
      throw new RollbackError(
        `server returned an older key epoch (${record.keyEpoch} < ${lastSeen.keyEpoch})`,
      );
    }
    if (record.seq < lastSeen.seq) {
      throw new RollbackError(
        `server returned an older vault (seq ${record.seq} < ${lastSeen.seq}, epoch ${record.keyEpoch})`,
      );
    }
    // ★ 同じ番号の**別系統**を弾く。
    //   seq と keyEpoch だけでは「2台が同じ版から分岐した」を見分けられず、
    //   相手側のファイルを取り込むとこちらの変更が警告なしに消える（監査で実測）。
    //   tag は手元にしか無い値なので、ファイル形式は一切変わらない。
    //   古いローカル状態には tag が無いので、その時は従来どおり通す。
    if (lastSeen.tag && record.seq === lastSeen.seq && record.keyEpoch === lastSeen.keyEpoch) {
      if (vaultTag(record) !== lastSeen.tag) {
        throw new RollbackError(
          `different vault at the same seq (${record.seq}, epoch ${record.keyEpoch}) — ` +
            'this is a fork: two devices continued from the same version. ' +
            'Applying it would discard whichever side is not in this file.',
        );
      }
    }
  }

  const sub = subKeys(vrk, accountId);
  const payload = openPadded(sub.blob, blob, {
    kind: KIND.BLOB,
    accountId,
    objectVersion: record.seq,
    keyEpoch: record.keyEpoch,
  });
  const parsed = JSON.parse(bytesToUtf8(payload));
  const items = (parsed.items ?? []).map((si) => openItem(accountId, vrk, si, record.keyEpoch));
  // 5本まとめて消す（以前は blob と itemWrap の2本しか消しておらず、
  // manifestMac / kemPubWrap / signSeedWrap が生きたまま残っていた）
  clean(sub.blob, sub.itemWrap, sub.manifestMac, sub.kemPubWrap, sub.signSeedWrap, payload);
  return { meta: parsed.meta ?? {}, items, seq: record.seq, keyEpoch: record.keyEpoch };
}

/**
 * VRK 無しで「このレコードがこのアカウントの署名鍵で署名されているか」だけを見る。
 *
 * ★ 取り込み（importBackup）が鍵を持たない状態で偽ファイルを弾くために要る。
 *   以前は取り込みが accountId 文字列と自前のダイジェストしか見ずに
 *   IndexedDB へコミットしていたため、封筒を全部でたらめにしたファイルでも
 *   「取り込み成功」になり、手元の保管庫が壊れた（監査で実測）。
 *   署名鍵はローテーションを越えて不変なので、この検証は鍵無しで成立する。
 *
 * @returns {boolean} 検証できたときだけ true（例外は投げない）
 */
/**
 * このレコードを一意に指す短い指紋。**ローカルにしか置かない**（ファイルには入れない）。
 *
 * ★ なぜ要るか
 *   巻き戻し検出は seq と keyEpoch しか見ていないので、**同じ seq の別系統**は
 *   素通りする。サーバが無くバックアップファイルが唯一の同期手段なので、
 *   「2台が同じ版から分岐して、どちらも seq を +1 した」は異常系ではなく**日常**。
 *   その状態で相手側のファイルを取り込むと、こちらの変更が**警告ゼロで消える**
 *   （署名も世代も KEK 層も全部正しいので、他のどの検査にも掛からない。監査で実測）。
 *   署名は (accountId, seq, keyEpoch, blob) 全体に掛かっているので、その指紋を
 *   持っておけば「同じ番号だが中身が違う」を見分けられる。
 */
export function vaultTag(record) {
  if (!record || typeof record.sig !== 'string') return null;
  return toB64url(sha256(u8(record.sig)));
}

export function verifyVaultRecord({ accountId, signPublicKey, record }) {
  try {
    if (!record || typeof record.blob !== 'string' || typeof record.sig !== 'string') return false;
    const blob = fromB64url(record.blob);
    const sig = fromB64url(record.sig);
    return pq.verifyHybrid(sig, signedMessage(accountId, record.seq, record.keyEpoch, blob), signPublicKey);
  } catch {
    return false;
  }
}

/**
 * 署名鍵シードから公開鍵を導出する。
 * ★ 署名の検証には **必ずこれで導出した鍵**を使うこと。
 *   サーバから来た keyset.signPublicKey をそのまま使ってはいけない
 *   （差し替えられると巻き戻し・改竄の検出が丸ごと無効化される）。
 */
export function signPublicKeyFromSeed(signSeed) {
  // ★ 公開鍵しか要らないのに、内部では 4032B の ML-DSA 秘密鍵も作られる。
  //   これは sw.js の decryptItems() から**ページ操作のたびに**呼ばれるので、
  //   消さないと Service Worker のヒープに署名鍵の複製が積み上がる（監査で検出）。
  const kp = pq.signKeygen(signSeed);
  try {
    return kp.publicKey;
  } finally {
    pq.cleanSignKeys(kp);
  }
}

/**
 * VRK ローテーション後に保管庫を新しい VRK で作り直す。
 * アイテムの ver を上げないと AAD が変わらないため、epoch が変わることで区別される。
 */
export function reencryptVault({ accountId, oldVrk, newVrk, signSeed, oldKeyEpoch, newKeyEpoch, record, signPublicKey, lastSeen }) {
  const opened = openVault({ accountId, vrk: oldVrk, signPublicKey, record, lastSeen });
  if (opened.keyEpoch !== oldKeyEpoch) {
    throw new Error(`vault: expected key epoch ${oldKeyEpoch}, got ${opened.keyEpoch}`);
  }
  return sealVault({
    accountId,
    vrk: newVrk,
    signSeed,
    keyEpoch: newKeyEpoch,
    seq: record.seq + 1,
    items: opened.items,
    meta: opened.meta,
  });
}

/**
 * keyset から署名鍵シードを取り出し、**同時に公開鍵の真正性を確認する**（VRK が必要）。
 *
 * ★ ここが無いと、サーバが keyset.signPublicKey を自分の鍵に差し替えられる。
 *   保管庫の署名検証は「サーバが渡してきた公開鍵」で行われるので、
 *   差し替えが通ると巻き戻し・改竄の検出が丸ごと無効化される。
 *   秘密鍵シードは VRK でしか開けないので、そこから公開鍵を導出して
 *   サーバの主張と突き合わせれば、この経路は閉じる。
 *
 * @returns {{seed: Uint8Array, publicKey: Uint8Array}}
 *   publicKey は **導出したもの**。以降の検証には必ずこちらを使うこと。
 */
export function unwrapSignSeed(accountId, vrk, keyset) {
  const sub = subKeys(vrk, accountId);
  const seed = open(sub.signSeedWrap, fromB64url(keyset.encSignSeed), {
    kind: KIND.SIGN_SEED,
    accountId,
    keyEpoch: keyset.keyEpoch,
  });
  clean(sub.signSeedWrap);

  // 公開鍵しか要らないので、副産物の ML-DSA 秘密鍵は消す（Ed25519 側は seed と
  // 同じバッファなので触らない。詳細は pq.cleanSignKeys）
  const kp = pq.signKeygen(seed);
  const derived = kp.publicKey;
  pq.cleanSignKeys(kp);
  const claimed = fromB64url(keyset.signPublicKey ?? '');
  if (claimed.length !== derived.length || !claimed.every((b, i) => b === derived[i])) {
    clean(seed);
    throw new SignatureError(
      'keyset.signPublicKey does not match the wrapped signing seed — the server may have substituted the account signing key',
    );
  }
  return { seed, publicKey: derived };
}
