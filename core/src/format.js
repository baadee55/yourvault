/**
 * ============================================================================
 * format.js — 暗号ワイヤ形式の【正典】
 * @canon 暗号ワイヤ形式・AAD
 * ============================================================================
 * 暗号化されたバイト列の形・AAD の作り方・アルゴリズム識別子は、
 * すべてこのファイルが唯一の定義。他のファイルはここを import すること。
 * ここに書いていない形式は「存在しない」＝復号を試みずに拒否する。
 *
 * ── 設計の要点（なぜこの形か）────────────────────────────────────────────
 *
 * 1) 暗号スイートは1世代に1つだけ。
 *    Bitwarden の EncString は type 0..7 の8種類あり、type 0 は MAC 無しの
 *    AES-CBC、type 4/6 は RSA-OAEP-SHA1。しかも type prefix は MAC の外側に
 *    あるため、サーバが "2." を "0." に書き換えるだけで認証なしモードに
 *    downgrade できる。ETH Zurich の Bitwarden 12件のうち3件がこの
 *    "backwards compatibility" 由来。
 *    → v1 は SUITE_XCHACHA20POLY1305 のみ。他の値は即エラー。互換モードを作らない。
 *
 * 2) 保存するヘッダを最小にし、文脈は「呼び出し側が渡すもの」を正とする。
 *    保存するのは magic(4) + suite(1) + nonce(24) だけ。
 *    accountId / vaultId / objectId / version / epoch は保存せず、
 *    復号時に呼び出し側が渡した値から AAD を組み立てる。
 *    → サーバが暗号文を別の場所へ移動しても AAD が一致せず復号が失敗する
 *      （cut-and-paste / field swap / アイテム入れ替えの封鎖）。
 *    → 保存された値をパースして信じる経路が存在しない＝パーサ攻撃面がゼロ。
 *
 * 3) suite バイトは AAD に含める。
 *    保存された suite を書き換えると AAD が変わり認証が落ちる。
 *    「型を書き換えて弱い実装に飛ばす」という Bitwarden の構造欠陥を潰す。
 *
 * 4) nonce は毎回 24B 乱数。
 *    XChaCha20-Poly1305 は 192bit nonce なのでカウンタ管理なしで乱数衝突が
 *    無視できる（誕生日境界 2^96）。オフライン編集で nonce が重複する事故を
 *    構造的に起こさない。
 *
 * ── AAD の正規形 ────────────────────────────────────────────────────────
 *   AAD = frame([
 *      MAGIC,                 // "LXV1"
 *      [FORMAT_VERSION],      // 1
 *      [suite],               // 1
 *      [kind],                // KIND_* のいずれか
 *      accountId,             // 32B
 *      vaultId,               // 16B（vault を持たない種別は VAULT_NONE）
 *      objectId,              // 16B（持たない種別は OBJECT_NONE）
 *      u64be(objectVersion),  // 単調増加
 *      u32be(keyEpoch),       // VRK ローテーション世代
 *   ])
 *   frame(parts) = 各 part につき u32be(len) || part を連結（長さ前置＝曖昧性ゼロ）
 *
 * ── 変更禁止の定数 ──────────────────────────────────────────────────────
 *   MAGIC / FORMAT_VERSION / SUITE_* / KIND_* / INFO_* / PRF_SALT_* を変えると
 *   既存の保管庫が開かなくなる。変更＝新バージョンの新規作成であって上書きではない。
 *
 *   ★★ 製品名を変えても、ここの "laxdvault/..." は **絶対に変えない** ★★
 *     これらは翻訳対象でもブランド名でもなく、鍵導出の入力そのもの。
 *     1バイト変えれば別の鍵が出て、既存の保管庫は永久に開かない。
 *     （2026-08-01 に製品名を LAXDVAULT → YOURVAULT に変えたが、ここは据え置き）
 *     同じ理由で以下も変えてはいけない:
 *       - extension/src/localstore.js の DB_NAME   … 保管庫の実体の置き場所
 *       - extension/src/device.js     の DB_NAME   … 端末秘密の置き場所
 *       - core/src/archive.js         の ARCHIVE_MAGIC … 既存バックアップの識別子
 *       - core/src/recovery.js        の RECOVERY_PREFIX … 印刷済みの紙との互換
 * ============================================================================
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { u8, u32be, u64be, concatBytes } from './bytes.js';

// --- 変更禁止 ---------------------------------------------------------------

export const MAGIC = u8('LXV1');
export const FORMAT_VERSION = 1;

/** 唯一の暗号スイート: XChaCha20-Poly1305 (256bit key / 192bit nonce / 128bit tag) */
export const SUITE_XCHACHA20POLY1305 = 0x01;

export const NONCE_LEN = 24;
export const KEY_LEN = 32;
export const TAG_LEN = 16;
export const HEADER_LEN = MAGIC.length + 1 + NONCE_LEN; // 4 + 1 + 24 = 29

/**
 * AAD の kind。同じ鍵で暗号化された別用途の暗号文を、位置を入れ替えて
 * 使い回されないようにするための用途タグ。用途ごとに必ず違う値を使う。
 */
export const KIND = Object.freeze({
  ENVELOPE: 0x01, // VRK を KEM 共有秘密で包んだもの
  CHECK: 0x02, // 解錠スロットの検算値
  ITEM: 0x03, // 保管庫アイテム本体
  ITEM_KEY: 0x04, // アイテム鍵(CEK)を VRK 系鍵で包んだもの
  MANIFEST: 0x05, // 巻き戻し検出用マニフェスト
  BLOB: 0x06, // 保管庫全体の同期 blob
  KEM_SEED: 0x07, // X-Wing 秘密鍵シードを KEK で包んだもの
  DEVICE: 0x08, // 端末ローカルの保存物
  KEM_PUB: 0x09, // X-Wing 公開鍵を VRK 系鍵で包んだもの（回転を認証器なしで行うため）
  SIGN_SEED: 0x0a, // アカウント署名鍵シードを VRK 系鍵で包んだもの
});

const KIND_VALUES = new Set(Object.values(KIND));

/** OBJECT / VAULT を持たない種別のための固定プレースホルダ */
export const VAULT_NONE = new Uint8Array(16);
export const OBJECT_NONE = new Uint8Array(16);

// --- HKDF の info 文字列（変更禁止）------------------------------------------

export const INFO = Object.freeze({
  /** 解錠スロット鍵（パスキー）: この後に "|" + accountIdHex + "|" + credentialIdB64url + "|uv1" */
  KEK_PASSKEY: 'laxdvault/v1/kek-passkey',
  /** 解錠スロット鍵（復旧キット）: この後に "|" + accountIdHex */
  KEK_RECOVERY: 'laxdvault/v1/kek-recovery',
  /** マニフェスト MAC 鍵（VRK 由来） */
  MANIFEST_MAC: 'laxdvault/v1/manifest-mac',
  /** アイテム鍵(CEK)を包む鍵（VRK 由来） */
  ITEM_WRAP: 'laxdvault/v1/item-wrap',
  /** 同期 blob 暗号化鍵（VRK 由来） */
  BLOB: 'laxdvault/v1/blob',
  /** KEM 公開鍵を包む鍵（VRK 由来）— 認証器なしのローテーションに必要 */
  KEM_PUB_WRAP: 'laxdvault/v1/kem-pub-wrap',
  /** アカウント署名鍵シードを包む鍵（VRK 由来） */
  SIGN_SEED_WRAP: 'laxdvault/v1/sign-seed-wrap',
  /** KEM 共有秘密から VRK 包み鍵への導出 */
  KEM_TO_WRAP: 'laxdvault/v1/kem-to-wrap',
  /**
   * 復旧キーから作る「サーバに keyset を出させるための合言葉」。
   * 暗号鍵ではない。サーバは SHA-256 したものだけを保持する。
   * これが無いと、accountId を知っただけの相手に封筒一式を配ることになる。
   * 逆に、これが漏れても得られるのは不透明な封筒だけで、保管庫は開かない。
   */
  RECOVERY_AUTH: 'laxdvault/v1/recovery-auth',
});

// --- WebAuthn PRF の salt（変更禁止：変えると全ユーザーがロックアウトされる）--

/** eval.first に渡す 32B。ブラウザ側で更に SHA-256("WebAuthn PRF"||0x00||これ) される。 */
export const PRF_SALT_V1 = sha256(u8('laxdvault/prf/v1'));
/** eval.second。将来の PRF 層ローテーション用に予約。今は使わない。 */
export const PRF_SALT_V2 = sha256(u8('laxdvault/prf/v2'));

/** 封筒の検算値の平文（固定）。これが復号できれば KEK が正しい。 */
export const CHECK_PLAINTEXT = u8('LAXDVAULT-CHECKVALUE-v1');

// --- パディングのバケット ----------------------------------------------------

/**
 * 長さの秘匿には2種類ある。混ぜないこと。
 *
 * (1) アイテム単位のバケット（PURB 風）
 *     用途: 保管庫を復号できる者（＝VRK 保持者）に対して、個々のアイテムの
 *           長さを揃える。将来アイテム単位で共有する時に効いてくる。
 *     細かい階段でよい。
 */
export const PAD_BUCKETS = Object.freeze([256, 1024, 4096, 16384, 65536]);
export const PAD_GRANULARITY = 65536;

export function padTarget(len) {
  for (const b of PAD_BUCKETS) if (len <= b) return b;
  return Math.ceil(len / PAD_GRANULARITY) * PAD_GRANULARITY;
}

/**
 * (2) 保管庫 blob の粒度
 *     用途: バックアップファイルを持った者に対して件数・追加削除の有無を隠す。
 *
 *     ★ ここで細かい階段（256/1024/4096…）を使うと台無しになる。
 *       実測で「1件=1024B バケット / 2件=4096B バケット」となり、
 *       blob 長からアイテム件数がほぼ読めてしまった。
 *       そこで 64KiB を下限かつ刻みにする。
 *
 *     ★ 隠せる範囲は「数百件」ではない（監査で実測）。
 *       普通のログイン項目で **1段目(65,581B)に収まるのは約100件まで**。
 *       150〜200件で2段目、300件で3段目に上がる。つまり大まかな規模は漏れる。
 *       パディングである以上これは避けられないので、
 *       README には「約100件まで同一サイズ」と書くこと（「数百件」は誇張）。
 */
export const BLOB_GRANULARITY = 65536;

export function padTargetBlob(len) {
  return Math.max(BLOB_GRANULARITY, Math.ceil(len / BLOB_GRANULARITY) * BLOB_GRANULARITY);
}

// --- AAD 組み立て -----------------------------------------------------------

/**
 * 長さ前置フレーミング。曖昧性ゼロの正規形を作る。
 * @param {Uint8Array[]} parts
 * @returns {Uint8Array}
 */
export function frame(parts) {
  const out = [];
  for (const p of parts) {
    if (!(p instanceof Uint8Array)) throw new Error('frame: part is not Uint8Array');
    out.push(u32be(p.length), p);
  }
  return concatBytes(...out);
}

/**
 * @typedef {Object} Context
 * @property {number} kind          KIND.* のいずれか
 * @property {Uint8Array} accountId 32B
 * @property {Uint8Array} [vaultId] 16B（省略時 VAULT_NONE）
 * @property {Uint8Array} [objectId] 16B（省略時 OBJECT_NONE）
 * @property {number} [objectVersion] 既定 0
 * @property {number} [keyEpoch]    既定 0
 */

/**
 * AAD を組み立てる。ここが cut-and-paste 攻撃の防波堤なので、
 * 引数の長さは必ず検証してから使う（長さが違うと別文脈と衝突しうる）。
 * @param {Context} ctx
 * @param {number} suite
 * @returns {Uint8Array}
 */
export function buildAad(ctx, suite = SUITE_XCHACHA20POLY1305) {
  if (!ctx || typeof ctx !== 'object') throw new Error('buildAad: ctx required');
  if (!KIND_VALUES.has(ctx.kind)) throw new Error(`buildAad: unknown kind ${ctx.kind}`);
  if (suite !== SUITE_XCHACHA20POLY1305) throw new Error(`buildAad: unsupported suite ${suite}`);

  const accountId = ctx.accountId;
  if (!(accountId instanceof Uint8Array) || accountId.length !== 32) {
    throw new Error('buildAad: accountId must be 32 bytes');
  }
  const vaultId = ctx.vaultId ?? VAULT_NONE;
  if (!(vaultId instanceof Uint8Array) || vaultId.length !== 16) {
    throw new Error('buildAad: vaultId must be 16 bytes');
  }
  const objectId = ctx.objectId ?? OBJECT_NONE;
  if (!(objectId instanceof Uint8Array) || objectId.length !== 16) {
    throw new Error('buildAad: objectId must be 16 bytes');
  }
  const objectVersion = ctx.objectVersion ?? 0;
  const keyEpoch = ctx.keyEpoch ?? 0;

  return frame([
    MAGIC,
    new Uint8Array([FORMAT_VERSION]),
    new Uint8Array([suite]),
    new Uint8Array([ctx.kind]),
    accountId,
    vaultId,
    objectId,
    u64be(objectVersion),
    u32be(keyEpoch),
  ]);
}
