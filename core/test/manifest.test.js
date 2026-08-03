import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile, access } from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * manifest.json の健全性。
 *
 * ここを間違えると **拡張がそもそも読み込めない**（＝一番手前で詰まる）ので、
 * 実際に Chrome へ持っていく前に落とす。
 * 過去に実際にやらかしたもの:
 *   - "//host_permissions" のようなコメント用キー → Unrecognized manifest key エラー
 *   - "default_locale" を書いたのに _locales/ が無い → 読み込み自体が失敗
 */

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');

// manifest.json は build が manifest.base.json + .extension-key.json から生成する。
// クローン直後（未ビルド）でもテストが動くよう、無ければ base を見る。
const generated = path.join(root, 'extension', 'manifest.json');
const base = path.join(root, 'extension', 'manifest.base.json');
let manifestPath = base;
try {
  await access(generated, constants.F_OK);
  manifestPath = generated;
} catch {
  /* 未ビルド */
}
const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));
const isGenerated = manifestPath === generated;

async function exists(p) {
  try {
    await access(p, constants.F_OK);
    return true;
  } catch {
    return false;
  }
}

/** Chrome が MV3 で認識するトップレベルキー（この拡張が使う範囲） */
const KNOWN = new Set([
  'manifest_version', 'name', 'version', 'description', 'key', 'minimum_chrome_version',
  'permissions', 'optional_permissions', 'host_permissions', 'optional_host_permissions',
  'background', 'action', 'options_page', 'options_ui', 'icons', 'content_scripts',
  'content_security_policy', 'web_accessible_resources', 'default_locale', 'side_panel',
  'declarative_net_request', 'commands', 'omnibox', 'author', 'homepage_url', 'short_name',
  'incognito', 'offline_enabled', 'update_url', 'externally_connectable', 'sandbox',
]);

test('未知のトップレベルキーが無い（コメント用キーもエラーになる）', () => {
  const unknown = Object.keys(manifest).filter((k) => !KNOWN.has(k));
  assert.deepEqual(unknown, [], `Chrome が拒否するキー: ${unknown.join(', ')}`);
});

test('default_locale を書くなら _locales/<locale>/messages.json が要る', async () => {
  if (!manifest.default_locale) return; // 使っていなければ問題なし
  const p = path.join(root, 'extension', '_locales', manifest.default_locale, 'messages.json');
  assert.ok(await exists(p), `default_locale="${manifest.default_locale}" だが ${p} が無い（拡張が読み込めません）`);
});

test('公開用の manifest.base.json に key を焼き込んでいない', async () => {
  const b = JSON.parse(await readFile(base, 'utf8'));
  assert.equal(
    b.key,
    undefined,
    'manifest.base.json に key があります。公開すると利用者全員が同じ拡張IDになります',
  );
});

test('ビルド済みなら key が入っていて、妥当な RSA 公開鍵である', () => {
  if (!isGenerated || manifest.key === undefined) return; // 未ビルド／未固定はここでは問わない
  assert.equal(typeof manifest.key, 'string');
  assert.ok(manifest.key.length > 300, 'key が短すぎます（RSA 公開鍵の base64 のはず）');
  assert.doesNotThrow(() => Buffer.from(manifest.key, 'base64'));
  assert.ok(Buffer.from(manifest.key, 'base64').length > 250);
});

test('manifest が参照するファイルが実在する', async () => {
  if (!isGenerated) return; // dist/ は未ビルドだと無い
  const refs = [
    manifest.background?.service_worker,
    manifest.action?.default_popup,
    manifest.options_page,
    ...Object.values(manifest.icons ?? {}),
  ].filter(Boolean);
  for (const r of refs) {
    assert.ok(await exists(path.join(root, 'extension', r)), `manifest が参照する ${r} が無い`);
  }
});

test('権限は必要最小限のまま（増えたら気付けるように固定する）', () => {
  assert.deepEqual([...(manifest.permissions ?? [])].sort(), ['activeTab', 'alarms', 'downloads', 'scripting', 'storage']);
  // サーバレスなのでホスト権限は持たない
  assert.equal(manifest.host_permissions, undefined, 'サーバレス設計では host_permissions は不要です');
});

test('MV3 であること', () => {
  assert.equal(manifest.manifest_version, 3);
  assert.equal(manifest.background?.type, 'module');
});
