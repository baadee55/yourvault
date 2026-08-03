import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * i18n の取りこぼし検出。
 *
 * 手で訳を足していく作りなので、
 *   - 片方の言語だけ書いた
 *   - HTML の data-i18n に打ち間違いがある
 *   - JS の t('...') がカタログに無い
 * が起きる。画面に英語キー名がそのまま出て初めて気付くのは遅いので、
 * ここで機械的に落とす。
 */

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const i18nPath = path.join(root, 'extension', 'src', 'i18n.js');

const mod = await import(`file://${i18nPath.replace(/\\/g, '/')}`);
const { t, setLang, LANGS } = mod;

/** カタログの実体を取り出す（テスト専用。i18n.js は M を export していないので再読み込みで見る） */
async function catalogKeys() {
  const src = await readFile(i18nPath, 'utf8');
  const start = src.indexOf('const M = {');
  const end = src.indexOf('\nlet current');
  assert.ok(start > 0 && end > start, 'カタログの範囲を特定できません');
  const body = src.slice(start, end);
  // 「行頭2スペース + キー名 + :」をキーとみなす（ネストは4スペース以上なので拾わない）
  return [...body.matchAll(/^ {2}([A-Za-z_][A-Za-z0-9_]*):/gm)].map((m) => m[1]);
}

test('全キーが ja / en の両方を持っている', async () => {
  const keys = await catalogKeys();
  assert.ok(keys.length > 100, `キーが少なすぎます: ${keys.length}`);

  const missing = { ja: [], en: [] };
  for (const k of keys) {
    for (const lang of LANGS) {
      setLang(lang);
      // 未定義キーは t() がキー名をそのまま返す仕様なので、それを検出に使う
      const v = t(k, 1, 2, 3, 4);
      if (v === k) missing[lang].push(k);
    }
  }
  setLang('ja');
  assert.deepEqual(missing.ja, [], `日本語が無いキー: ${missing.ja.join(', ')}`);
  assert.deepEqual(missing.en, [], `英語が無いキー: ${missing.en.join(', ')}`);
});

test('ja と en で中身が違う（コピペのまま放置していない）', async () => {
  const keys = await catalogKeys();
  // 固有名詞などは同じでよいので、明示的に許可する
  const allowSame = new Set(['appName']);
  const same = [];
  for (const k of keys) {
    if (allowSame.has(k)) continue;
    setLang('ja');
    const ja = t(k, 1, 2, 3, 4);
    setLang('en');
    const en = t(k, 1, 2, 3, 4);
    if (ja === en) same.push(k);
  }
  setLang('ja');
  assert.deepEqual(same, [], `ja と en が同一のキー（訳し忘れの疑い）: ${same.join(', ')}`);
});

test('HTML の data-i18n がすべてカタログに存在する', async () => {
  const keys = new Set(await catalogKeys());
  for (const file of ['vault.html', 'popup.html']) {
    const html = await readFile(path.join(root, 'extension', 'ui', file), 'utf8');
    const used = [...html.matchAll(/data-i18n(?:-html|-ph)?="([^"]+)"/g)].map((m) => m[1]);
    assert.ok(used.length > 0, `${file} に data-i18n がありません`);
    const unknown = used.filter((k) => !keys.has(k));
    assert.deepEqual(unknown, [], `${file} にカタログ外のキー: ${unknown.join(', ')}`);
  }
});

test("UI の t('...') がすべてカタログに存在する", async () => {
  const keys = new Set(await catalogKeys());
  for (const file of ['ui/vault.js', 'ui/popup.js']) {
    const js = await readFile(path.join(root, 'extension', 'src', ...file.split('/')), 'utf8');
    const used = [...js.matchAll(/\bt\('([A-Za-z_][A-Za-z0-9_]*)'/g)].map((m) => m[1]);
    assert.ok(used.length > 0, `${file} に t() がありません`);
    const unknown = used.filter((k) => !keys.has(k));
    assert.deepEqual(unknown, [], `${file} にカタログ外のキー: ${unknown.join(', ')}`);
  }
});

test('UI に日本語がベタ書きされていない（カタログ経由になっている）', async () => {
  // t() の外に日本語リテラルがあると英語表示に切り替わらない
  for (const file of ['ui/vault.js', 'ui/popup.js']) {
    const js = await readFile(path.join(root, 'extension', 'src', ...file.split('/')), 'utf8');
    const lines = js.split('\n');
    const offenders = [];
    let inBlockComment = false;
    lines.forEach((line, i) => {
      const trimmed = line.trim();
      if (inBlockComment) {
        if (trimmed.includes('*/')) inBlockComment = false;
        return;
      }
      if (trimmed.startsWith('/*')) {
        if (!trimmed.includes('*/')) inBlockComment = true;
        return;
      }
      if (trimmed.startsWith('//') || trimmed.startsWith('*')) return;
      // コメントを落とした残りに日本語があるか
      // （行内の /* … */ と // … の両方を取り除く。取り除き漏れは誤検出になる）
      const code = line.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/, '');
      if (/[ぁ-んァ-ヴ一-龠]/.test(code)) offenders.push(`${file}:${i + 1}  ${trimmed.slice(0, 60)}`);
    });
    assert.deepEqual(offenders, [], `t() を通さない日本語:\n${offenders.join('\n')}`);
  }
});

test('言語の切り替えが効く', () => {
  setLang('ja');
  assert.equal(t('btnUnlock'), 'パスキーで解錠');
  setLang('en');
  assert.equal(t('btnUnlock'), 'Unlock with passkey');
  // 関数型の文言に引数が渡る
  assert.match(t('items_n', 3), /3 items/);
  setLang('ja');
  assert.equal(t('items_n', 3), '3 件');
  // 未知のキーはキー名を返す（画面が空にならない）
  assert.equal(t('__nope__'), '__nope__');
});
