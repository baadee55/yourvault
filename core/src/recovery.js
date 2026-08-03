/**
 * recovery.js — 復旧キットの表記
 *
 * 復旧キーは 256bit の CSPRNG 乱数。これが保管庫の「真の根」で、
 * パスキーは高速な入口にすぎない（DESIGN.md §3.3）。
 *
 * 表記の設計:
 *   "LV1-" + Crockford Base32( key(32B) || CRC32(key)(4B) ) を5文字ごとにハイフン区切り
 *
 *   - Crockford Base32 は I / L / O / U を除いた32文字。手書き・OCR で最も間違えやすい
 *     0↔O、1↔I↔l を構造的に排除する。復号時は I/L→1, O→0 に正規化するので、
 *     人間が間違えて書いても救える。
 *   - CRC32 は転記ミスの検出だけが目的（暗号強度には一切寄与しない）。
 *     打ち間違いを「復号失敗」ではなく「4文字目が違います」に変えるためのもの。
 *   - 大文字小文字・ハイフン・空白は無視する。紙から読み上げて入力できるように。
 */

import { randomBytes, toCrockford, fromCrockford, crc32, u32be, readU32be, concatBytes, timingSafeEqual } from './bytes.js';

export const RECOVERY_PREFIX = 'LV1';
export const RECOVERY_KEY_LEN = 32;
const GROUP = 5;

export class RecoveryKeyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'RecoveryKeyError';
  }
}

/**
 * 本体（プレフィックスとハイフンを除く）の正しい文字数。
 * 32B の鍵 + 4B の CRC = 36B = 288bit、Crockford は 1文字 5bit なので ceil(288/5) = 58。
 */
const EXPECTED_BODY_CHARS = Math.ceil(((RECOVERY_KEY_LEN + 4) * 8) / 5);

/** 新しい復旧キーを作る。返り値の bytes は使い終わったら clean() すること。 */
export function generateRecoveryKey() {
  const bytes = randomBytes(RECOVERY_KEY_LEN);
  return { bytes, text: encodeRecoveryKey(bytes) };
}

/**
 * @param {Uint8Array} bytes 32B
 * @returns {string} 例: LV1-A1B2C-D3E4F-...
 */
export function encodeRecoveryKey(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== RECOVERY_KEY_LEN) {
    throw new RecoveryKeyError(`recovery key must be ${RECOVERY_KEY_LEN} bytes`);
  }
  const payload = concatBytes(bytes, u32be(crc32(bytes)));
  const raw = toCrockford(payload);
  const groups = [];
  for (let i = 0; i < raw.length; i += GROUP) groups.push(raw.slice(i, i + GROUP));
  return `${RECOVERY_PREFIX}-${groups.join('-')}`;
}

/**
 * @param {string} text
 * @returns {Uint8Array} 32B
 * @throws {RecoveryKeyError}
 */
export function decodeRecoveryKey(text) {
  if (typeof text !== 'string') throw new RecoveryKeyError('recovery key must be a string');

  // ★ 紙に「I と 1、O と 0 は自動的に読み替えます」と書いてあるのに、
  //   その読み替えは本体（Crockford)にしか効いておらず、**プレフィックスには効いていなかった**。
  //   手で書き写した人が LVI- や LVl- と書くと、中身が完全に正しくても撥ねられる。
  //   全角で打つ人（日本語IMEの既定）も同じく撥ねられていた。まとめてここで正規化する。
  let body = text
    .normalize('NFKC') // 全角 ＬＶ１ → LV1
    .trim()
    .replace(/\s+/g, '');
  const upper = body.toUpperCase().replace(/[IL]/g, '1').replace(/O/g, '0');
  const canonPrefix = RECOVERY_PREFIX.toUpperCase().replace(/[IL]/g, '1').replace(/O/g, '0');
  if (upper.startsWith(`${canonPrefix}-`)) body = body.slice(RECOVERY_PREFIX.length + 1);
  else if (upper.startsWith(canonPrefix)) body = body.slice(RECOVERY_PREFIX.length);
  else throw new RecoveryKeyError(`recovery key must start with ${RECOVERY_PREFIX}`);

  // ★ 長さは**文字数で**見る。
  //   バイト数で見ると、Crockford は 1 文字 5bit なので端数ぶんの余裕があり、
  //   末尾に 1〜2 文字ゴミが付いても同じ 36 バイトに落ちて「成功」してしまう
  //   （余った bit は CRC の対象外なので検算も通る。監査で実測）。
  //   正しい長さはちょうど 36 バイト = 288bit = 58 文字。
  const raw = body.replace(/-/g, '');
  if (raw.length !== EXPECTED_BODY_CHARS) {
    throw new RecoveryKeyError(
      raw.length < EXPECTED_BODY_CHARS
        ? 'recovery key is too short'
        : 'recovery key is too long — 余分な文字が混ざっています',
    );
  }

  let payload;
  try {
    payload = fromCrockford(body);
  } catch (e) {
    throw new RecoveryKeyError(`invalid character in recovery key: ${e.message}`);
  }
  if (payload.length < RECOVERY_KEY_LEN + 4) {
    throw new RecoveryKeyError('recovery key is too short');
  }
  const key = payload.subarray(0, RECOVERY_KEY_LEN);
  const want = payload.subarray(RECOVERY_KEY_LEN, RECOVERY_KEY_LEN + 4);
  if (!timingSafeEqual(want, u32be(crc32(key)))) {
    throw new RecoveryKeyError('checksum mismatch — 入力に打ち間違いがあります');
  }
  return new Uint8Array(key);
}

/**
 * 印刷用の見出し付きテキスト。紙で保管する前提の文面。
 *
 * ★ accountId を必ず載せること。
 *   パスキーを全部失った状態では、サーバに「誰の封筒か」を伝える手段が
 *   これしか無い（メールアドレスも電話番号も持たない設計のため）。
 *   復旧キーだけあって accountId が無いと復旧できない。
 */
export function recoveryKitText({ accountLabel, accountId, createdAt, keyText, lang = 'ja', appName = 'YOURVAULT' }) {
  const when = createdAt ? new Date(createdAt * 1000).toISOString().slice(0, 10) : '';
  const bar = '================================================';

  if (lang === 'en') {
    return [
      bar,
      `  ${appName} RECOVERY KIT`,
      bar,
      '',
      `  Account   : ${accountLabel ?? '(unset)'}`,
      `  Issued    : ${when}`,
      '',
      '  Account ID (needed to recover; not secret, but write it down):',
      '',
      `    ${accountId ?? '(unknown)'}`,
      '',
      '  Recovery key:',
      '',
      `    ${keyText}`,
      '',
      '------------------------------------------------',
      '  THIS PAPER IS NOT ENOUGH ON ITS OWN.',
      '  You also need a BACKUP FILE (.lvault).',
      '  There is no server, so you hold both halves:',
      '    - this key  = the tool that opens the envelopes',
      '    - the file  = the envelopes and your data',
      '  Losing either one means the vault is gone forever.',
      '',
      '  - Keep this paper and the backup file in',
      '    DIFFERENT places.',
      '  - Do not photograph it, put it in the cloud, or',
      '    store it in a password manager (circular).',
      '  - Print it and keep it somewhere physically safe.',
      '',
      '  When typing it back, case and hyphens are ignored.',
      '  I/1 and O/0 are corrected automatically.',
      bar,
    ].join('\n');
  }

  return [
    bar,
    `  ${appName} 復旧キット`,
    bar,
    '',
    `  アカウント : ${accountLabel ?? '(未設定)'}`,
    `  発行日     : ${when}`,
    '',
    '  アカウントID（復旧時に必要・秘密ではないが控えること）:',
    '',
    `    ${accountId ?? '(不明)'}`,
    '',
    '  復旧キー:',
    '',
    `    ${keyText}`,
    '',
    '------------------------------------------------',
    '  ★ この紙だけでは復元できません。',
    '    バックアップファイル（.lvault）も必要です。',
    '    サーバが無いので、あなたが両方を持ちます:',
    '      ・この鍵 ＝ 封筒を開ける道具',
    '      ・ファイル ＝ 封筒と中身そのもの',
    '    どちらか一方でも失うと、保管庫は永久に開きません。',
    '',
    '  ・この紙とバックアップファイルは【別々の場所】に',
    '    保管してください',
    '  ・写真に撮らない／クラウドに置かない／',
    '    パスワードマネージャに入れない（循環参照）',
    '  ・紙で印刷し、物理的に安全な場所に保管してください',
    '',
    '  入力時、大文字小文字とハイフンは無視されます。',
    '  I と 1、O と 0 は自動的に読み替えます。',
    bar,
  ].join('\n');
}
