/**
 * ============================================================================
 * import/generic.js — 他のパスワードマネージャの CSV 取り込み【正典】
 * ============================================================================
 * 1Password / LastPass / KeePass / Chrome / Edge / Firefox / Safari /
 * Dashlane / NordPass / Proton Pass / RoboForm / Enpass など、
 * だいたいの製品は「ヘッダ付き CSV」を吐く。中身の列名だけが違う。
 *
 * ── 方針: 製品ごとの分岐を書かない ──────────────────────────────────────
 *   製品ごとに if を書くと、新しい製品やバージョン変更のたびに壊れる。
 *   代わりに **列名の同義語辞書**で意味を推定する。
 *   知らない製品でも、列名が常識的なら取り込める。
 *
 * ── 取り込まないもの ─────────────────────────────────────────────────────
 *   - URI のマッチ戦略（domain / host / regex 等）
 *     → 完全一致オリジンに正規化する。ワイルドカードは落として警告する。
 *       サブドメインのワイルドカードを引き継ぐと、忘れられた1サブドメインの
 *       XSS で全部漏れるという既存製品の欠陥をそのまま輸入することになる。
 *   - パスキー（authenticator の中の秘密は書き出せないので原理的に移せない）
 *
 * ── 気をつけていること ───────────────────────────────────────────────────
 *   - 未知の列は捨てずに extra に残す（移行で情報を失わない）
 *   - 「パスワードらしき列が1つも無い」CSV は **黙って0件成功にしない**。
 *     取り込めたつもりで元ファイルを消される事故を防ぐため、明示的に失敗させる。
 * ============================================================================
 */

import { parseCsv, normalizeUris, BitwardenImportError } from './bitwarden.js';
import { newItem } from '../vault.js';

/** 列名 → 意味。左が意味、右が同義語（小文字・記号除去して比較する）。 */
const SYNONYMS = {
  name: ['name', 'title', 'account', 'accountname', 'displayname', 'entryname', 'item', 'itemname', '名前', 'タイトル'],
  username: ['username', 'user', 'login', 'loginname', 'email', 'emailaddress', 'userid', 'account', 'loginusername', 'ユーザー名', 'メールアドレス'],
  password: ['password', 'pass', 'pwd', 'loginpassword', 'secret', 'パスワード'],
  url: ['url', 'uri', 'website', 'site', 'weburl', 'loginuri', 'urls', 'link', 'hostname', 'サイト', 'アドレス'],
  notes: ['notes', 'note', 'comment', 'comments', 'extra', 'memo', 'description', 'メモ', '備考'],
  totp: ['totp', 'otp', 'otpauth', 'otpsecret', 'twofactor', '2fa', 'totpauth', 'authkey', 'onetimepassword'],
  folder: ['folder', 'group', 'grouping', 'category', 'collection', 'vault', 'type_folder', 'フォルダ'],
  favorite: ['favorite', 'fav', 'favourite', 'starred'],
  type: ['type', 'kind', 'recordtype'],
};

/** 比較用に列名を正規化する（大小・空白・記号・BOM を無視） */
function norm(s) {
  return String(s ?? '')
    .replace(/^﻿/, '')
    .toLowerCase()
    .replace(/[\s_\-.()/\\]+/g, '');
}

/**
 * 部分一致で拾ってはいけない列。
 *
 * ★ これが無いと "password_hint" や "password_strength" を **パスワードとして**
 *   取り込んでしまう（完全一致の password 列が無いエクスポートで起きる）。
 *   ヒントをパスワードとして保存すると、本人は移行できたと思ったまま
 *   どのサイトにもログインできなくなる。静かに壊れるので必ず弾く。
 */
const DISQUALIFY = {
  password: ['hint', 'question', 'answer', 'strength', 'reuse', 'weak', 'changed', 'history', 'expiry', 'expire', 'age', 'protected'],
  username: ['hint'],
  totp: ['backup', 'recovery'],
};

function disqualified(meaning, columnNorm) {
  const bad = DISQUALIFY[meaning];
  return !!bad && bad.some((w) => columnNorm.includes(w));
}

/**
 * ヘッダ行から「意味 → 実際の列名」の対応を作る。
 * 同義語の並び順が優先度。先に一致したものを採る。
 */
export function mapColumns(headers) {
  const normalized = headers.map((h) => ({ raw: h, n: norm(h) }));
  const used = new Set();
  const map = {};
  for (const [meaning, aliases] of Object.entries(SYNONYMS)) {
    for (const alias of aliases) {
      const hit = normalized.find((h) => h.n === alias && !used.has(h.raw));
      if (hit) {
        map[meaning] = hit.raw;
        used.add(hit.raw);
        break;
      }
    }
  }
  // 完全一致で拾えなかったものは部分一致で救う（"login_uri" → url など）
  for (const [meaning, aliases] of Object.entries(SYNONYMS)) {
    if (map[meaning]) continue;
    for (const alias of aliases) {
      const hit = normalized.find((h) => !used.has(h.raw) && h.n.includes(alias) && !disqualified(meaning, h.n));
      if (hit) {
        map[meaning] = hit.raw;
        used.add(hit.raw);
        break;
      }
    }
  }
  const unmapped = normalized.filter((h) => !used.has(h.raw)).map((h) => h.raw);
  return { map, unmapped };
}

/** どの製品の書き出しかを推定する（表示用。処理の分岐には使わない）。 */
export function guessSource(headers) {
  const set = new Set(headers.map(norm));
  const has = (...ks) => ks.every((k) => set.has(k));
  const hasAny = (...ks) => ks.some((k) => set.has(k));
  if (has('loginuri', 'loginusername', 'loginpassword')) return 'Bitwarden CSV';
  // LastPass は版によって totp / totpauth のどちらもある
  if (has('url', 'username', 'password', 'extra', 'grouping') && hasAny('totp', 'totpauth')) return 'LastPass CSV';
  if (has('title', 'url', 'username', 'password', 'otpauth')) return '1Password / Apple Passwords CSV';
  if (has('group', 'title', 'username', 'password', 'url', 'notes')) return 'KeePass CSV';
  if (has('name', 'url', 'username', 'password', 'note')) return 'Chrome / Edge / NordPass CSV';
  if (has('url', 'username', 'password', 'httprealm', 'formactionorigin')) return 'Firefox CSV';
  if (has('username', 'title', 'password', 'note', 'url', 'category', 'otpsecret')) return 'Dashlane CSV';
  if (has('type', 'name', 'url', 'username', 'password', 'note', 'totp', 'vault')) return 'Proton Pass CSV';
  return 'CSV（列名から自動判別）';
}

/**
 * 汎用 CSV を取り込む。
 * @param {string} text
 * @param {number} [now] エポック秒
 * @returns {{items: Array, warnings: string[], stats: Object, source: string}}
 */
export function importGenericCsv(text, now) {
  const rows = parseCsv(text); // RFC4180・引用符の閉じ忘れは例外になる
  if (!rows.length) throw new BitwardenImportError('CSV に行がありません', 'empty');

  const headers = Object.keys(rows[0]);
  const { map, unmapped } = mapColumns(headers);
  const source = guessSource(headers);

  // ★ パスワードもTOTPも無い CSV は「取り込めた」ことにしない。
  //   0件成功を返すと、ユーザーは移行できたと思って元ファイルを消してしまう。
  if (!map.password && !map.totp) {
    throw new BitwardenImportError(
      'この CSV にはパスワードらしき列が見つかりませんでした。' +
        `見えている列: ${headers.slice(0, 12).join(', ')}`,
      'no_password_column',
    );
  }

  const warnings = [];
  const stats = { total: 0, byType: {}, droppedUris: 0, csvLossy: true };
  const items = [];

  for (const r of rows) {
    const get = (k) => (map[k] ? String(r[map[k]] ?? '') : '');
    const name = get('name');
    const username = get('username');
    const password = get('password');
    const totp = get('totp');
    const notes = get('notes');
    const urlCell = get('url');

    // 完全に空の行は飛ばす
    if (!name && !username && !password && !totp && !notes && !urlCell) continue;

    // 複数 URL は改行・カンマ・空白のいずれかで区切られている
    const rawUris = urlCell.split(/[\n,;\s]+/).filter(Boolean);
    const { origins, dropped } = normalizeUris(rawUris);
    stats.droppedUris += dropped.length;
    if (dropped.length) {
      warnings.push(
        `"${name || username}" の ${dropped.length} 件は完全一致オリジンにできず取り込みませんでした: ` +
          dropped.slice(0, 3).join(', '),
      );
    }

    // 未知の列は捨てずに残す（移行で情報を失わない）
    const extra = {};
    for (const h of unmapped) {
      const v = r[h];
      if (v !== undefined && v !== null && String(v) !== '') extra[h] = String(v);
    }

    const type = password || username ? 'login' : notes ? 'note' : 'other';
    items.push(
      newItem({
        type,
        name: name || username || (origins[0] ?? ''),
        username,
        password,
        totp,
        notes,
        origins,
        extra,
        favorite: /^(1|true|yes|y)$/i.test(get('favorite')),
        folder: get('folder'),
        createdAt: now ?? null,
        updatedAt: now ?? null,
      }),
    );
    stats.byType[type] = (stats.byType[type] ?? 0) + 1;
  }

  stats.total = items.length;
  if (!items.length) {
    throw new BitwardenImportError('取り込める行がありませんでした（ヘッダ行だけの可能性があります）', 'empty');
  }

  warnings.push(
    'CSV での移行は情報が落ちます（URIのマッチ規則・カスタムフィールドの型・添付ファイルなど）。' +
      'Bitwarden からならパスワード保護つき JSON を使ってください。',
  );
  if (unmapped.length) {
    warnings.push(`意味が判別できなかった列は各項目の追加情報として保存しました: ${unmapped.slice(0, 8).join(', ')}`);
  }

  return { items, warnings, stats, source };
}
