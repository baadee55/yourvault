/**
 * import/index.js — 取り込みの入口（形式の自動判別）
 *
 * 呼び出し側はここだけを見ればよい。
 *  1. Bitwarden の JSON（暗号化 / 平文）→ bitwarden.js
 *  2. Bitwarden の CSV                  → bitwarden.js（列が既知なので専用処理の方が正確）
 *  3. それ以外の CSV                    → generic.js（列名の同義語で推定）
 */

import { detectFormat, parseExport, toVaultItems, BitwardenImportError } from './bitwarden.js';
import { importGenericCsv, guessSource } from './generic.js';

export { BitwardenImportError };

/**
 * @param {string} raw ファイル全体
 * @param {string} [password] Bitwarden 暗号化エクスポートのファイルパスワード
 * @param {number} [now] エポック秒
 * @returns {{items: Array, warnings: string[], stats: Object, source: string, encrypted: boolean}}
 */
export function importAny(raw, password, now) {
  const fmt = detectFormat(raw);

  if (fmt === 'password-protected' || fmt === 'plain-json' || fmt === 'account-restricted') {
    const parsed = parseExport(raw, password);
    const r = toVaultItems(parsed, now);
    return {
      ...r,
      source: fmt === 'password-protected' ? 'Bitwarden JSON（暗号化）' : 'Bitwarden JSON（平文）',
      encrypted: fmt === 'password-protected',
    };
  }

  if (fmt === 'csv') {
    // Bitwarden の CSV は列が既知なので専用処理の方が正確（fields の型など）
    const parsed = parseExport(raw);
    const r = toVaultItems(parsed, now);
    return { ...r, source: 'Bitwarden CSV', encrypted: false };
  }

  // 不明な形式。CSV っぽければ汎用取り込みを試す。
  const text = raw.replace(/^﻿/, '').trimStart();
  if (text.startsWith('{') || text.startsWith('[')) {
    throw new BitwardenImportError(
      '対応していない JSON 形式です。Bitwarden のエクスポート（.json）か、' +
        '他製品の CSV を選んでください。',
      'unknown_format',
    );
  }
  const r = importGenericCsv(raw, now);
  return { ...r, encrypted: false };
}

export { guessSource };
