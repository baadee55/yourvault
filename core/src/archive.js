/**
 * ============================================================================
 * archive.js — バックアップ／同期ファイルの【正典】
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
 *   平文で見えるのは「これがこの保管庫のバックアップであること」「accountId(乱数)」
 *   「seq / keyEpoch という数値」「blob のバケット長」だけ。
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
  if (doc.keyset.accountId !== doc.accountId) throw new ArchiveError('accountId が一致しません');

  const slots = doc.keyset.slots;
  if (!Array.isArray(slots) || slots.length < 2) {
    throw new ArchiveError('封筒が2つ未満です。壊れたバックアップの可能性があります');
  }
  if (!slots.some((s) => s && s.type === 'recovery')) {
    throw new ArchiveError('復旧用の封筒がありません。壊れたバックアップの可能性があります');
  }

  if (doc.vault !== null && doc.vault !== undefined) {
    const v = doc.vault;
    if (!Number.isSafeInteger(v.seq) || v.seq < 1) throw new ArchiveError('vault.seq が不正です');
    if (!Number.isSafeInteger(v.keyEpoch) || v.keyEpoch < 1) throw new ArchiveError('vault.keyEpoch が不正です');
    if (typeof v.blob !== 'string' || typeof v.sig !== 'string') throw new ArchiveError('vault の形式が不正です');
  }

  // 転送事故の検出（古いファイルには digest が無いこともあるので、あれば見る）
  if (typeof doc.digest === 'string') {
    const want = digestOf(doc.accountId, doc.keyset, doc.vault ?? null);
    if (doc.digest !== want) {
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
