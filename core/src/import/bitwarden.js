/**
 * ============================================================================
 * import/bitwarden.js — Bitwarden エクスポートの取り込み【正典】
 * ============================================================================
 * 対応する3形式（すべてクライアント内で処理。サーバへは一切送らない）:
 *
 *  (1) パスワード保護つき JSON  ★推奨
 *      encrypted:true / passwordProtected:true
 *      平文ファイルをディスクに一度も作らずに移行できる唯一の経路。
 *
 *  (2) 平文 JSON  encrypted:false
 *      全項目が揃うが、ディスク上に平文が残る。取り込み後の削除を促すこと。
 *
 *  (3) CSV
 *      **不可逆に情報が落ちる**ので最後の手段:
 *        - login と note だけ。card / identity / sshKey 等は Bitwarden 側で捨てられる
 *        - 複数 URI は Array.toString() でカンマ連結される＝URIにカンマがあると復元不能
 *        - カスタムフィールドは "name: value" を改行連結＝型（hidden 等）が失われる
 *        - URI の match 戦略が失われる
 *
 *  ★ アカウント制限つきエクスポート（encrypted:true だが passwordProtected が無い）は
 *    そのアカウントの UserKey でしか開けない。パスワードでは開けないので明示的に拒否する。
 *
 * ── パスワード保護 JSON の復号（bitwarden/clients + sdk-internal のソースで確認）──
 *
 *   salt      = ファイル中の "salt" 文字列の **UTF-8 バイト**（base64 デコードしない）
 *   kdfType 0 = PBKDF2-HMAC-SHA256(password, salt, kdfIterations) → 32B
 *   kdfType 1 = Argon2id(password, SHA-256(salt), t=kdfIterations,
 *                        m=kdfMemory*1024 KiB, p=kdfParallelism, v=0x13) → 32B
 *               ※ Argon2id の時だけ salt を SHA-256 する
 *   stretch   = HKDF-**Expand のみ**(SHA-256, prk=上の32B):
 *               info="enc" → 32B, info="mac" → 32B  を連結して 64B
 *   EncString type2 = "2." + b64(iv16) + "|" + b64(ct) + "|" + b64(mac32)
 *               AES-256-CBC/PKCS7、HMAC-SHA256 は (iv || ct) に対して、
 *               enc=key[0:32] / mac=key[32:64]。MAC は "2." を含まない。
 *
 *   encKeyValidation_DO_NOT_EDIT は **ランダムな UUID** に復号される。
 *   中身に意味は無い。パスワードの正否は **MAC 検証が通るかどうか**で判定する。
 *   （中身を何かと比較する実装は間違い）
 * ============================================================================
 */

import { cbc } from '@noble/ciphers/aes.js';
import { pbkdf2 } from '@noble/hashes/pbkdf2.js';
import { argon2id } from '@noble/hashes/argon2.js';
import { expand } from '@noble/hashes/hkdf.js';
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { u8, fromB64, concatBytes, timingSafeEqual, bytesToUtf8, clean } from '../bytes.js';
import { newItem } from '../vault.js';

export class BitwardenImportError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'BitwardenImportError';
    this.code = code ?? 'invalid';
  }
}

export const KDF_PBKDF2 = 0;
export const KDF_ARGON2ID = 1;

/**
 * KDF パラメータの許容範囲。
 *
 * ★ 上限が要る理由
 *   エクスポートファイルは **信用できない入力**（メールで届いたものかもしれない）。
 *   下限しか無いと、kdfIterations に 10 億、kdfMemory に 100 万 MiB を書いた
 *   ファイルを開かせるだけでタブが固まる／落ちる。
 *   Bitwarden 自身の上限（PBKDF2 は 2,000,000、Argon2 は t≤10 / m≤1024MiB / p≤16）
 *   に少し余裕を足した値にする。
 */
const MIN_PBKDF2_ITERATIONS = 5000;
/**
 * ★ 上限は「Bitwarden が出しうる最大」ではなく
 *   「**このブラウザで現実的に終わる**最大」で決める。
 *   純JSの Argon2id は 64MiB/t=3 で約4秒かかる。
 *   仕様上の最大（1024MiB / t=10）をそのまま許すと、悪意あるファイル1つで
 *   解錠中のタブが1時間以上固まり 1GiB を確保する＝実質的な破壊行為になる。
 *   Bitwarden の既定は 64MiB / t=3 / p=4 なので、通常の書き出しは余裕で通る。
 */
const MAX_PBKDF2_ITERATIONS = 2_000_000; // Bitwarden の上限と同じ
const MAX_ARGON2_TIME = 10; // Bitwarden の上限と同じ
const MAX_ARGON2_MEMORY_MIB = 256; // 純JS で現実的に終わる範囲
const MAX_ARGON2_PARALLELISM = 16;

// ---------------------------------------------------------------------------
// 鍵導出と EncString 復号
// ---------------------------------------------------------------------------

/** stretchKey(): HKDF-Expand のみ・SHA-256・info "enc"/"mac" → 64B */
function stretchKey(prk) {
  return concatBytes(expand(sha256, prk, u8('enc'), 32), expand(sha256, prk, u8('mac'), 32));
}

/**
 * @param {string} password
 * @param {Object} doc パスワード保護 JSON のトップレベル
 * @returns {Uint8Array} 64B
 */
export function deriveExportKey(password, doc) {
  // ★ salt が文字列でないと u8() が生の TypeError を投げ、
  //   UI には内部エラーがそのまま出る。悪意あるファイルでも
  //   「壊れたファイル」として扱えるよう、型で先に弾く。
  if (typeof doc.salt !== 'string' || doc.salt.length === 0 || doc.salt.length > 4096) {
    throw new BitwardenImportError('salt が不正です', 'invalid');
  }
  const pw = u8(password);
  const salt = u8(doc.salt); // ★ base64 デコードしない
  const kdfType = doc.kdfType ?? KDF_PBKDF2;
  const iters = doc.kdfIterations;

  let prk;
  if (kdfType === KDF_PBKDF2) {
    if (!Number.isInteger(iters) || iters < MIN_PBKDF2_ITERATIONS || iters > MAX_PBKDF2_ITERATIONS) {
      throw new BitwardenImportError(
        `kdfIterations が範囲外です (${iters}。${MIN_PBKDF2_ITERATIONS}〜${MAX_PBKDF2_ITERATIONS})`,
        'bad_kdf',
      );
    }
    prk = pbkdf2(sha256, pw, salt, { c: iters, dkLen: 32 });
  } else if (kdfType === KDF_ARGON2ID) {
    if (!Number.isInteger(iters) || iters < 1 || iters > MAX_ARGON2_TIME) {
      throw new BitwardenImportError(`kdfIterations が範囲外です (1〜${MAX_ARGON2_TIME})`, 'bad_kdf');
    }
    if (!Number.isInteger(doc.kdfMemory) || doc.kdfMemory < 1 || doc.kdfMemory > MAX_ARGON2_MEMORY_MIB) {
      throw new BitwardenImportError(`kdfMemory が範囲外です (1〜${MAX_ARGON2_MEMORY_MIB} MiB)`, 'bad_kdf');
    }
    if (
      !Number.isInteger(doc.kdfParallelism) ||
      doc.kdfParallelism < 1 ||
      doc.kdfParallelism > MAX_ARGON2_PARALLELISM
    ) {
      throw new BitwardenImportError(`kdfParallelism が範囲外です (1〜${MAX_ARGON2_PARALLELISM})`, 'bad_kdf');
    }
    prk = argon2id(pw, sha256(salt), {
      t: iters,
      m: doc.kdfMemory * 1024, // MiB → KiB
      p: doc.kdfParallelism,
      dkLen: 32,
      version: 0x13,
    });
  } else {
    throw new BitwardenImportError(`未対応の kdfType: ${kdfType}`, 'bad_kdf');
  }

  const key = stretchKey(prk);
  clean(prk, pw);
  return key;
}

/**
 * Bitwarden EncString type 2 を復号する。
 * @param {string} s
 * @param {Uint8Array} key64
 * @returns {string}
 */
export function decryptEncString(s, key64) {
  if (typeof s !== 'string') throw new BitwardenImportError('EncString ではありません', 'bad_encstring');
  const dot = s.indexOf('.');
  if (dot < 0) throw new BitwardenImportError('EncString に型が付いていません', 'bad_encstring');
  const type = s.slice(0, dot);
  if (type !== '2') {
    // type 0 (MAC 無し AES-CBC) や RSA 系は取り込まない。
    // MAC の無い暗号文を受け入れると padding oracle の口を自分で作ることになる。
    throw new BitwardenImportError(`未対応の EncString 型 ${type}（エクスポートは型2のみ）`, 'bad_encstring');
  }
  const parts = s.slice(dot + 1).split('|');
  if (parts.length !== 3) throw new BitwardenImportError('EncString の構造が不正です', 'bad_encstring');

  let iv, ct, mac;
  try {
    [iv, ct, mac] = parts.map(fromB64);
  } catch {
    throw new BitwardenImportError('EncString の base64 が不正です', 'bad_encstring');
  }
  if (iv.length !== 16 || mac.length !== 32 || ct.length === 0 || ct.length % 16 !== 0) {
    throw new BitwardenImportError('EncString の長さが不正です', 'bad_encstring');
  }

  const encKey = key64.subarray(0, 32);
  const macKey = key64.subarray(32, 64);
  // Encrypt-then-MAC: 必ず MAC を先に検証してから復号する（padding oracle を作らない）
  const want = hmac(sha256, macKey, concatBytes(iv, ct));
  if (!timingSafeEqual(want, mac)) {
    throw new BitwardenImportError('パスワードが違うか、ファイルが壊れています', 'bad_password');
  }
  const pt = cbc(encKey, iv).decrypt(ct); // PKCS7 は noble 側で外れる
  return bytesToUtf8(pt);
}

// ---------------------------------------------------------------------------
// ファイル判別と読み込み
// ---------------------------------------------------------------------------

/**
 * @param {string} raw ファイル全体
 * @returns {'password-protected'|'plain-json'|'account-restricted'|'csv'|'unknown'}
 */
export function detectFormat(raw) {
  const text = raw.replace(/^﻿/, '').trim();
  if (text.startsWith('{')) {
    let doc;
    try {
      doc = JSON.parse(text);
    } catch {
      return 'unknown';
    }
    if (doc.encrypted === true && doc.passwordProtected === true) return 'password-protected';
    if (doc.encrypted === true) return 'account-restricted';
    if (Array.isArray(doc.items)) return 'plain-json';
    return 'unknown';
  }
  const firstLine = text.split(/\r?\n/, 1)[0] ?? '';
  if (/(^|,)(login_uri|login_username|login_password)(,|$)/.test(firstLine)) return 'csv';
  return 'unknown';
}

/**
 * 生ファイル → Bitwarden の平文エクスポート相当オブジェクト。
 * @param {string} raw
 * @param {string} [password] パスワード保護 JSON のときだけ必要
 */
export function parseExport(raw, password) {
  const format = detectFormat(raw);
  const text = raw.replace(/^﻿/, '');

  if (format === 'csv') return { format, doc: null, rows: parseCsv(text) };

  if (format === 'account-restricted') {
    throw new BitwardenImportError(
      'これは「アカウント制限つき」エクスポートです。そのBitwardenアカウントの鍵でしか開けないため、' +
        'パスワードでは復号できません。Bitwarden で「ファイル形式: .json」＋「ファイルパスワード」を指定して' +
        'エクスポートし直してください。',
      'account_restricted',
    );
  }

  if (format === 'password-protected') {
    const doc = JSON.parse(text.trim());
    for (const k of ['salt', 'kdfIterations', 'encKeyValidation_DO_NOT_EDIT', 'data']) {
      if (!doc[k]) throw new BitwardenImportError(`ファイルが壊れています（${k} がありません）`, 'invalid');
    }
    if (typeof doc.kdfIterations !== 'number') {
      throw new BitwardenImportError('kdfIterations が数値ではありません', 'invalid');
    }
    if (typeof password !== 'string' || password.length === 0) {
      throw new BitwardenImportError('ファイルパスワードが必要です', 'password_required');
    }
    const key = deriveExportKey(password, doc);
    try {
      // 中身は意味のないランダム UUID。MAC が通るかどうかだけを見る。
      decryptEncString(doc.encKeyValidation_DO_NOT_EDIT, key);
      const inner = decryptEncString(doc.data, key);
      // ★ 復号した平文をそのまま JSON.parse しない。
      //   V8 の SyntaxError はメッセージに入力の一部（約30文字）を埋め込むので、
      //   それが画面のエラー欄と e.stack に出る＝**復号済みの保管庫の中身が漏れる**。
      //   利用者自身のデータではあるが、ここは出す場所ではない（監査で検出）。
      return { format, doc: parseJsonQuietly(inner, 'decrypted'), rows: null };
    } finally {
      clean(key);
    }
  }

  if (format === 'plain-json') return { format, doc: parseJsonQuietly(text.trim(), 'plain'), rows: null };

  throw new BitwardenImportError('Bitwarden のエクスポートとして認識できませんでした', 'unknown_format');
}

// ---------------------------------------------------------------------------
// 変換
// ---------------------------------------------------------------------------

const CIPHER_TYPE = {
  1: 'login',
  2: 'note',
  3: 'card',
  4: 'identity',
  5: 'sshKey',
  6: 'bankAccount',
  7: 'driversLicense',
  8: 'passport',
};

const ITEM_TYPE_MAP = {
  login: 'login',
  note: 'note',
  card: 'card',
  identity: 'identity',
  sshKey: 'sshKey',
  bankAccount: 'other',
  driversLicense: 'other',
  passport: 'other',
};

/**
 * URI を「完全一致オリジン」に正規化する。
 * Bitwarden の match 戦略（domain / host / startsWith / regex）は取り込まない。
 * サブドメインのワイルドカードを引き継ぐと、忘れられた1サブドメインの XSS で
 * 全部漏れるという既存製品の欠陥をそのまま輸入することになるため（DESIGN.md §7）。
 * @returns {{origins: string[], dropped: string[]}}
 */
/**
 * ★ ホスト名は自前で検証する。WHATWG の URL は `*`、`_`、末尾のドットを
 *   「有効なホスト」として通してしまうため、`new URL()` だけに任せると
 *   `https://*.example.com` や `https://example.com.` が「オリジン」として
 *   保管庫に入り、**どのページにも一致しない項目**が静かにできあがる。
 *   （ユーザーには「なぜか入力候補に出ない項目」として現れる）
 */
const HOSTNAME_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?:\.(?!-)[a-z0-9-]{1,63})*$/;

function validHostname(h) {
  if (!h) return false;
  // IPv6 リテラル（[::1] 等）は URL 側が正規化するのでそのまま許可
  if (h.startsWith('[') && h.endsWith(']')) return true;
  if (h.endsWith('.')) return false; // 末尾ドットは別ホスト扱いになりうる
  return HOSTNAME_RE.test(h);
}

/**
 * JSON.parse の失敗メッセージに入力の中身を混ぜない。
 * V8 は SyntaxError に入力の一部を埋め込むので、そのまま投げると
 * 復号済みの保管庫の中身が画面とスタックトレースに出てしまう。
 */
function parseJsonQuietly(text, what) {
  try {
    return JSON.parse(text);
  } catch {
    throw new BitwardenImportError(
      what === 'decrypted'
        ? 'ファイルは復号できましたが、中身が壊れています（JSON として読めません）'
        : 'JSON として読めないファイルです',
      'bad_json',
    );
  }
}

/** 1項目あたりのオリジン数の上限。これを超えるのは実データでなく細工されたファイル。 */
const MAX_ORIGINS_PER_ITEM = 200;

export function normalizeUris(uris) {
  const origins = [];
  // ★ 重複判定は Set で行う。以前は origins.includes() だったので O(n^2) になり、
  //   URL 欄に空白区切りで数十万個のホストを詰めた **CSV 1行**だけで
  //   UI スレッドが数十億回の比較に入り、タブが固まった（監査で検出）。
  const seen = new Set();
  const dropped = [];
  for (const u of uris ?? []) {
    if (origins.length >= MAX_ORIGINS_PER_ITEM) {
      dropped.push(typeof u === 'string' ? u : (u?.uri ?? '(too many)'));
      continue;
    }
    const raw = typeof u === 'string' ? u : u?.uri;
    if (!raw || typeof raw !== 'string') continue;
    const candidate = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(raw) ? raw : `https://${raw}`;
    try {
      const url = new URL(candidate);
      if (url.protocol !== 'https:' && url.protocol !== 'http:') {
        dropped.push(raw);
        continue;
      }
      if (!validHostname(url.hostname)) {
        // ワイルドカードや不正なホスト。取り込まずに「落とした」と報告する。
        dropped.push(raw);
        continue;
      }
      const origin = url.origin;
      if (!seen.has(origin)) {
        seen.add(origin);
        origins.push(origin);
      }
    } catch {
      dropped.push(raw);
    }
  }
  return { origins, dropped };
}

function fieldsFrom(list) {
  return (list ?? [])
    .filter((f) => f && typeof f === 'object' && (f.name || f.value))
    .map((f) => ({
      name: str(f.name),
      value: str(f.value),
      hidden: f.type === 1,
    }));
}

/**
 * 平文エクスポート（またはCSV行）を この保管庫のアイテム配列にする。
 * @returns {{items: Array, warnings: string[], stats: Object}}
 */
/**
 * エクスポート文書の形を検証する。
 * ★ 中身は信用できない入力。型が違うだけで生の TypeError が飛ぶと、
 *   UI には「取り込み失敗」ではなく意味不明な内部エラーが出るし、
 *   文字列に .map が無い等の理由でどこまで取り込めたか分からなくなる。
 *   ここで BitwardenImportError に正規化する。
 */
function assertExportShape(doc) {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    throw new BitwardenImportError('エクスポートの中身がオブジェクトではありません', 'bad_shape');
  }
  for (const k of ['items', 'folders', 'collections']) {
    if (doc[k] !== undefined && doc[k] !== null && !Array.isArray(doc[k])) {
      throw new BitwardenImportError(`エクスポートの "${k}" が配列ではありません`, 'bad_shape');
    }
  }
  for (const it of doc.items ?? []) {
    if (!it || typeof it !== 'object' || Array.isArray(it)) {
      throw new BitwardenImportError('アイテムがオブジェクトではありません', 'bad_shape');
    }
    if (it.login !== undefined && it.login !== null && (typeof it.login !== 'object' || Array.isArray(it.login))) {
      throw new BitwardenImportError('アイテムの "login" が不正です', 'bad_shape');
    }
    if (it.login?.uris !== undefined && it.login.uris !== null && !Array.isArray(it.login.uris)) {
      throw new BitwardenImportError('アイテムの "login.uris" が配列ではありません', 'bad_shape');
    }
    if (it.fields !== undefined && it.fields !== null && !Array.isArray(it.fields)) {
      throw new BitwardenImportError('アイテムの "fields" が配列ではありません', 'bad_shape');
    }
    if (it.passwordHistory !== undefined && it.passwordHistory !== null && !Array.isArray(it.passwordHistory)) {
      throw new BitwardenImportError('アイテムの "passwordHistory" が配列ではありません', 'bad_shape');
    }
    if (it.collectionIds !== undefined && it.collectionIds !== null && !Array.isArray(it.collectionIds)) {
      throw new BitwardenImportError('アイテムの "collectionIds" が配列ではありません', 'bad_shape');
    }
  }
}

/** 文字列でないものを安全に文字列にする（オブジェクトが混ざっていても "[object Object]" にしない） */
function str(v) {
  if (v === null || v === undefined) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return '';
}

export function toVaultItems(parsed, now) {
  const warnings = [];
  const stats = { total: 0, byType: {}, droppedUris: 0, csvLossy: false };
  const items = [];

  if (parsed.format === 'csv') {
    stats.csvLossy = true;
    warnings.push(
      'CSV は Bitwarden 側でログインとセキュアノート以外が削除されます（カード・ID・SSH鍵など）。' +
        '完全な移行にはパスワード保護つき JSON を使ってください。',
    );
    for (const r of parsed.rows) {
      const type = r.type === 'note' ? 'note' : 'login';
      const uriCell = r.login_uri ?? '';
      // Array.prototype.toString() によるカンマ連結なので、URIにカンマがあると分離不能。
      const { origins, dropped } = normalizeUris(uriCell.split(',').filter(Boolean));
      stats.droppedUris += dropped.length;
      const fields = (r.fields ?? '')
        .split('\n')
        .filter(Boolean)
        .map((line) => {
          const i = line.indexOf(': ');
          return i < 0 ? { name: line, value: '', hidden: false } : { name: line.slice(0, i), value: line.slice(i + 2), hidden: false };
        });
      items.push(
        newItem({
          type,
          name: r.name ?? '',
          username: r.login_username ?? '',
          password: r.login_password ?? '',
          totp: r.login_totp ?? '',
          notes: r.notes ?? '',
          origins,
          fields,
          favorite: r.favorite === '1',
          folder: r.folder ?? '',
          createdAt: now ?? null,
          updatedAt: now ?? null,
        }),
      );
      stats.byType[type] = (stats.byType[type] ?? 0) + 1;
    }
    stats.total = items.length;
    return { items, warnings, stats };
  }

  const doc = parsed.doc;
  assertExportShape(doc);
  const folders = new Map((doc.folders ?? []).filter((f) => f && typeof f === 'object').map((f) => [f.id, str(f.name)]));
  const collections = new Map(
    (doc.collections ?? []).filter((c) => c && typeof c === 'object').map((c) => [c.id, str(c.name)]),
  );

  for (const c of doc.items ?? []) {
    const typeName = CIPHER_TYPE[c.type];
    if (!typeName) {
      warnings.push(`未知のアイテム種別 ${c.type}（"${str(c.name)}"）はその他として取り込みました`);
    }
    const kind = ITEM_TYPE_MAP[typeName] ?? 'other';
    const login = c.login ?? {};
    const { origins, dropped } = normalizeUris(login.uris);
    stats.droppedUris += dropped.length;
    if (dropped.length) {
      warnings.push(
        `"${str(c.name)}" の URI ${dropped.length} 件は完全一致オリジンとして解釈できず取り込みませんでした` +
          `（ワイルドカード等）: ${dropped.slice(0, 3).join(', ')}`,
      );
    }

    // 型別のペイロードは丸ごと extra に入れて欠落を防ぐ（未知の型でも失わない）
    const payload = typeName ? c[typeName] : null;
    const extra = {};
    if (kind !== 'login' && payload && typeof payload === 'object') Object.assign(extra, payload);
    if (typeName && kind === 'other') extra._bitwardenType = typeName;
    if (Array.isArray(login.fido2Credentials) && login.fido2Credentials.length) {
      // パスキーそのものは移せない（authenticator の中の秘密は書き出せない）
      warnings.push(`"${str(c.name)}" に保存されたパスキーは移行できません（Bitwarden 側に残ります）`);
    }

    const collectionsOf = (c.collectionIds ?? []).map((id) => collections.get(id) ?? str(id)).filter(Boolean);
    if (collectionsOf.length) extra._collections = collectionsOf;

    items.push(
      newItem({
        type: kind,
        name: str(c.name),
        username: str(login.username),
        password: str(login.password),
        totp: str(login.totp),
        notes: str(c.notes),
        origins,
        fields: fieldsFrom(c.fields),
        extra,
        favorite: !!c.favorite,
        folder: folders.get(c.folderId) ?? '',
        createdAt: parseDate(c.creationDate) ?? now ?? null,
        updatedAt: parseDate(c.revisionDate) ?? now ?? null,
        history: (c.passwordHistory ?? [])
          .filter((h) => h && typeof h === 'object')
          .map((h) => ({ password: str(h.password), at: parseDate(h.lastUsedDate) })),
      }),
    );
    stats.byType[kind] = (stats.byType[kind] ?? 0) + 1;
  }

  stats.total = items.length;
  return { items, warnings, stats };
}

function parseDate(s) {
  if (!s || typeof s !== 'string') return null;
  const t = Date.parse(s);
  return Number.isFinite(t) ? Math.floor(t / 1000) : null;
}

// ---------------------------------------------------------------------------
// CSV（RFC4180）。split(',') では引用符と改行を含むセルを壊すので自前で読む。
// ---------------------------------------------------------------------------

export function parseCsv(text) {
  const rows = [];
  let row = [];
  let cur = '';
  let inQuotes = false;
  let i = 0;
  const s = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');

  while (i < s.length) {
    const ch = s[i];
    if (inQuotes) {
      if (ch === '"') {
        if (s[i + 1] === '"') {
          cur += '"';
          i += 2;
          continue;
        }
        inQuotes = false;
        i++;
        continue;
      }
      cur += ch;
      i++;
      continue;
    }
    if (ch === '"' && cur === '') {
      inQuotes = true;
      i++;
      continue;
    }
    if (ch === ',') {
      row.push(cur);
      cur = '';
      i++;
      continue;
    }
    if (ch === '\n') {
      row.push(cur);
      rows.push(row);
      row = [];
      cur = '';
      i++;
      continue;
    }
    cur += ch;
    i++;
  }
  // ★ 引用符が閉じられていない場合は **黙って切り捨てない**。
  //   閉じ忘れがあると、そこから後ろの全レコードが1つのセルに吸い込まれる。
  //   それを「取り込み成功」と報告すると、ユーザーは移行できたと思って
  //   元ファイルを消してしまう。これは静かなデータ消失なので必ずエラーにする。
  if (inQuotes) {
    throw new BitwardenImportError(
      'CSV の引用符が閉じられていません。ファイルが壊れているか、途中で切れています。',
      'bad_csv',
    );
  }
  if (cur !== '' || row.length) {
    row.push(cur);
    rows.push(row);
  }
  if (!rows.length) return [];

  const header = rows[0].map((h) => h.trim());

  // ★ 同名の列があると、後ろの列が前の列を上書きして中身が消える。
  //   実際に危険なのは「末尾に空の重複列がある」場合で、
  //   password が空文字で上書きされたまま「取り込み成功」と表示される。
  //   利用者はエクスポートを消してしまう。黙って壊さず、名前を分けて全部残す。
  const seen = new Map();
  const keys = header.map((h) => {
    const n = (seen.get(h) ?? 0) + 1;
    seen.set(h, n);
    return n === 1 ? h : `${h}#${n}`;
  });

  return rows
    .slice(1)
    .filter((r) => r.some((v) => v !== ''))
    .map((r) => {
      const o = {};
      keys.forEach((k, idx) => {
        o[k] = r[idx] ?? '';
      });
      return o;
    });
}
