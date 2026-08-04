/**
 * ============================================================================
 * archive.js — バックアップ／同期ファイルの【正典】
 * @canon バックアップファイル形式
 * ============================================================================
 * サーバを持たない設計なので、**このファイルが保管庫の本体**になる。
 *
 * ── 中身 ─────────────────────────────────────────────────────────────────
 *   { accountId, keyset(封筒の束), vault(64KiB blob + ハイブリッド署名) }
 *
 *   平文の秘密は1バイトも入っていない:
 *     - keyset の各スロットは AEAD 封筒（AAD で accountId / スロット / 世代に束縛）
 *     - vault.blob は VRK 由来鍵で AEAD 済み・64KiB 単位にパディング済み
 *     - signPublicKey は公開鍵
 *
 *   ★ ただし **封筒の外側は読める JSON** で、秘密ではないが個人に紐づく情報が出る。
 *     ここを「accountId と seq くらい」と書いていたのは誤りだった（監査で検出）:
 *       - パスキーが何本あるか（スロット数）と、それぞれ **いつ登録したか**(createdAt)
 *       - 各スロットの **deviceLabel（利用者が打った端末名がそのまま）**
 *       - credId / deviceId（WebAuthn の credential ID と端末識別子）
 *       - accountId(乱数) / seq / keyEpoch / blob のバケット長
 *     つまりクラウドに置いたバックアップは「中身」は守るが「構成」は隠さない。
 *     端末名に個人情報を入れないよう UI 側で案内すること。
 *
 * ── ★ 追加のパスワードを付けない理由 ────────────────────────────────────
 *   このファイルにパスワードを掛けると、**総当たり可能な低エントロピー秘密**が
 *   系に戻ってくる。それはこの製品が構造的に消したはずのものであり、
 *   足した瞬間そこが最弱点になる（パスキーの32バイト乱数より弱いものを
 *   AND ではなく OR で並べることになるため）。
 *   よって「暗号化されたものを、そのまま持ち歩く」のが正しい。
 *
 * ── ★ サーバレスにしたことで背負うもの（正直に）──────────────────────
 *   サーバ版では keyset をサーバが保持していた。サーバが無い以上、
 *   **このファイルを失うと、復旧キーがあっても保管庫は開かない**。
 *   復旧キーは「封筒を開ける道具」であって「中身」ではないため。
 *   → UI 側で「未バックアップ」を常時警告し、2箇所以上への保管を促すこと。
 *
 * ── 完全性 ───────────────────────────────────────────────────────────────
 *   改竄検出は中身の暗号（AEAD の AAD 束縛＋ハイブリッド署名）が担う。
 *   ここに置く digest は **転送事故（切れたファイル・文字化け）の検出用**であって
 *   暗号強度には寄与しない。混同しないこと。
 * ============================================================================
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { u8, toB64url, bytesToUtf8 } from './bytes.js';

/** seq の上限。毒された値で保管庫が読み取り専用になるのを防ぐ。 */
const MAX_SEQ = 2 ** 40;
/**
 * keyEpoch の上限。
 * ★ AAD と署名対象は keyEpoch を **u32be** で書くので、2^32-1 を超えると
 *   そもそも符号化できずに RangeError になる。ここで正しい理由で弾いておかないと、
 *   ずっと後ろで「署名が検証できません」という誤った説明になる（監査で検出）。
 */
const MAX_EPOCH = 0xffffffff;

/**
 * ★ 変更禁止。既に書き出したバックアップファイルの識別子。
 *   製品名を変えてもここは変えない（変えると既存のファイルを読めなくなる）。
 */
export const ARCHIVE_MAGIC = 'laxdvault-archive';
export const ARCHIVE_VERSION = 1;
export const ARCHIVE_EXT = '.lvault';

/** ファイル名の頭。表示用なので変えてよい（読み込みは中身で判定する）。 */
export const FILENAME_PREFIX = 'yourvault';

export class ArchiveError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'ArchiveError';
    this.code = code ?? 'invalid';
  }
}

/** 転送事故検出用のダイジェスト（暗号強度ではない） */
function digestOf(accountId, keyset, vault) {
  const canon = JSON.stringify([accountId, keyset, vault ?? null]);
  return toB64url(sha256(u8(canon)));
}

/**
 * キー順に依存しないダイジェスト（照合の予備）。
 *
 * ★ なぜ要るか
 *   `digestOf` は `JSON.stringify` のキー順に依存する。ところがこのファイルは
 *   「クラウドにも USB にも置いてよい」と案内している一方、JSON を扱う道具
 *   （`jq -S`、`json.dumps(sort_keys=True)`、整形して保存するエディタ等）は
 *   キー順を平気で変える。すると中身が1バイトも壊れていないのに
 *   **「ファイルが壊れています。別のコピーを試してください」で復元不能**になる
 *   （監査で実測。署名は通ることも確認済み）。
 *   既に書き出したファイルは元の順序のダイジェストを持っているので、
 *   `digestOf` は変えずに、不一致のときだけこちらでもう一度照合する。
 */
function digestSorted(accountId, keyset, vault) {
  const sortKeys = (v) => {
    if (Array.isArray(v)) return v.map(sortKeys);
    if (v && typeof v === 'object') {
      const out = {};
      for (const k of Object.keys(v).sort()) out[k] = sortKeys(v[k]);
      return out;
    }
    return v;
  };
  return toB64url(sha256(u8(JSON.stringify(sortKeys([accountId, keyset, vault ?? null])))));
}

/**
 * バックアップファイルの中身を作る。
 * @param {Object} p
 * @param {string} p.accountId base64url
 * @param {Object} p.keyset
 * @param {Object|null} p.vault {seq, keyEpoch, blob, sig}
 * @param {number} [p.createdAt] エポック秒
 * @returns {string} ファイルに書く JSON テキスト
 */
export function buildArchive({ accountId, keyset, vault, createdAt }) {
  if (typeof accountId !== 'string' || accountId === '') throw new ArchiveError('accountId required');
  if (!keyset || typeof keyset !== 'object') throw new ArchiveError('keyset required');
  if (keyset.accountId !== accountId) throw new ArchiveError('keyset accountId mismatch');

  const doc = {
    magic: ARCHIVE_MAGIC,
    v: ARCHIVE_VERSION,
    createdAt: createdAt ?? null,
    accountId,
    keyset,
    vault: vault ?? null,
    digest: digestOf(accountId, keyset, vault ?? null),
  };
  return JSON.stringify(doc, null, 2);
}

/**
 * バックアップファイルを読む。
 * ★ ここでは「形が正しいか」しか見ない。中身が本物かは、
 *   実際に開く時（openSlot / openVault）に暗号が判定する。
 *   ここで「検証済み」の顔をしないこと。
 */
export function parseArchive(text) {
  if (typeof text !== 'string') throw new ArchiveError('not a string');
  let doc;
  try {
    doc = JSON.parse(text.replace(/^﻿/, ''));
  } catch {
    throw new ArchiveError('ファイルが JSON として読めません（壊れているか、別の形式です）', 'bad_json');
  }
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) throw new ArchiveError('中身がオブジェクトではありません');
  if (doc.magic !== ARCHIVE_MAGIC) {
    throw new ArchiveError('この保管庫のバックアップファイルではありません', 'not_archive');
  }
  if (doc.v !== ARCHIVE_VERSION) {
    throw new ArchiveError(`対応していないバックアップ形式です (v${doc.v})`, 'bad_version');
  }
  if (typeof doc.accountId !== 'string' || !doc.keyset || typeof doc.keyset !== 'object') {
    throw new ArchiveError('バックアップの必須項目が欠けています');
  }
  // ★ accountId は「32バイトの base64url」以外を通さない。
  //   以前は typeof === 'string' しか見ていなかったため、"../../evil" のような値が
  //   そのまま archiveFilename() に流れ、書き出しが壊れた（監査で検出）。
  if (!/^[A-Za-z0-9_-]{43}$/.test(doc.accountId)) {
    throw new ArchiveError('accountId の形式が不正です');
  }
  if (doc.keyset.accountId !== doc.accountId) throw new ArchiveError('accountId が一致しません');
  if (typeof doc.keyset.signPublicKey !== 'string' || !doc.keyset.signPublicKey) {
    throw new ArchiveError('署名鍵が入っていません。壊れたバックアップの可能性があります');
  }
  // ★ encSignSeed が無いと、取り込みは通るのに解錠のたび unwrapSignSeed が
  //   意味の分からない型エラーで死ぬ（監査で検出）。ここで弾く。
  if (typeof doc.keyset.encSignSeed !== 'string' || !doc.keyset.encSignSeed) {
    throw new ArchiveError('署名鍵の封筒が入っていません。壊れたバックアップの可能性があります');
  }
  if (!Number.isSafeInteger(doc.keyset.keyEpoch) || doc.keyset.keyEpoch < 1 || doc.keyset.keyEpoch > MAX_EPOCH) {
    throw new ArchiveError('keyset.keyEpoch が不正です');
  }

  const slots = doc.keyset.slots;
  if (!Array.isArray(slots) || slots.length < 2) {
    throw new ArchiveError('封筒が2つ未満です。壊れたバックアップの可能性があります');
  }
  // 要素の形も見る（null が混ざっていると、ずっと後ろで素の TypeError になる）
  for (const s of slots) {
    if (!s || typeof s !== 'object') throw new ArchiveError('封筒の形式が不正です');
    if (s.type !== 'recovery' && s.type !== 'passkey') throw new ArchiveError('封筒の種別が不正です');
    for (const k of ['kdfSalt', 'encKemSeed', 'check', 'encKemPub', 'kemCt', 'encVrk']) {
      if (typeof s[k] !== 'string' || !s[k]) throw new ArchiveError(`封筒の ${k} が欠けています`);
    }
    if (!Number.isSafeInteger(s.keyEpoch) || s.keyEpoch < 1 || s.keyEpoch > MAX_EPOCH) {
      throw new ArchiveError('封筒の keyEpoch が不正です');
    }
  }
  if (!slots.some((s) => s.type === 'recovery')) {
    throw new ArchiveError('復旧用の封筒がありません。壊れたバックアップの可能性があります');
  }

  if (doc.vault !== null && doc.vault !== undefined) {
    const v = doc.vault;
    // ★ 上限も見る。MAX_SAFE_INTEGER 近傍の seq を書き込まれると、
    //   その後 save() が seq+1 を作れず保管庫が永久に読み取り専用になる（監査で検出）。
    if (!Number.isSafeInteger(v.seq) || v.seq < 1 || v.seq > MAX_SEQ) throw new ArchiveError('vault.seq が不正です');
    if (!Number.isSafeInteger(v.keyEpoch) || v.keyEpoch < 1 || v.keyEpoch > MAX_EPOCH) {
      throw new ArchiveError('vault.keyEpoch が不正です');
    }
    if (typeof v.blob !== 'string' || typeof v.sig !== 'string') throw new ArchiveError('vault の形式が不正です');
  }

  // 転送事故の検出（古いファイルには digest が無いこともあるので、あれば見る）
  if (typeof doc.digest === 'string') {
    const want = digestOf(doc.accountId, doc.keyset, doc.vault ?? null);
    // キー順を変える道具を通っただけの場合も救う（中身は1バイトも変わっていない）
    if (doc.digest !== want && doc.digest !== digestSorted(doc.accountId, doc.keyset, doc.vault ?? null)) {
      throw new ArchiveError(
        'バックアップファイルが途中で壊れています（ダイジェスト不一致）。別のコピーを試してください。',
        'corrupt',
      );
    }
  }

  return {
    accountId: doc.accountId,
    keyset: doc.keyset,
    vault: doc.vault ?? null,
    createdAt: doc.createdAt ?? null,
  };
}

/** ファイル名。日付と seq を入れて、どれが新しいか人間が見て分かるようにする。 */
export function archiveFilename(accountId, vault, nowMs) {
  const d = new Date(nowMs ?? 0);
  const ymd = Number.isFinite(d.getTime())
    ? `${d.getFullYear()}${String(d.getMonth() + 1).padStart(2, '0')}${String(d.getDate()).padStart(2, '0')}`
    : 'unknown';
  const seq = vault ? `-seq${vault.seq}` : '-empty';
  return `${FILENAME_PREFIX}-${ymd}${seq}-${accountId.slice(0, 8)}${ARCHIVE_EXT}`;
}

/**
 * 平文エクスポート（他製品への移行用）。
 *
 * ★ これは **生の秘密がそのまま入ったファイル**。
 *   囲い込みをしないために用意するが、UI 側で必ず大きく警告し、
 *   直近のパスキー提示を要求してから出すこと。
 *   ここでは「警告文をファイル自体にも埋め込む」ところまでやる
 *   （後で見つけた人が、それが何か分かるように）。
 */
export function buildPlaintextExport(items, meta, nowSec) {
  return JSON.stringify(
    {
      _WARNING: 'このファイルにはパスワードが平文で入っています。使い終わったら確実に削除してください。',
      _WARNING_EN: 'THIS FILE CONTAINS YOUR PASSWORDS IN CLEARTEXT. DELETE IT AS SOON AS YOU ARE DONE.',
      format: 'yourvault-plaintext',
      v: 1,
      exportedAt: nowSec ?? null,
      meta: meta ?? {},
      items,
    },
    null,
    2,
  );
}

/** 平文エクスポートを CSV にする（他製品が CSV しか読めない場合向け）。 */
export function buildPlaintextCsv(items) {
  const cols = ['name', 'username', 'password', 'totp', 'origins', 'notes', 'folder', 'favorite'];
  const esc = (v) => {
    const s = v === null || v === undefined ? '' : String(v);
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const rows = [cols.join(',')];
  for (const it of items) {
    rows.push(
      [
        esc(it.name),
        esc(it.username),
        esc(it.password),
        esc(it.totp),
        esc((it.origins ?? []).join(' ')),
        esc(it.notes),
        esc(it.folder),
        esc(it.favorite ? 1 : ''),
      ].join(','),
    );
  }
  return rows.join('\r\n') + '\r\n';
}
