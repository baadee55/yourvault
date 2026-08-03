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
  if (!isGenerated) return; // 未ビルドはここでは問わない
  // ★ 以前は `manifest.key === undefined` でも return していた。
  //   それは「拡張IDが固定されていないビルドが出来上がった」という
  //   **まさに検出したい壊れた状態**であり、テストがそこを見逃していた（監査で検出）。
  assert.equal(typeof manifest.key, 'string', 'ビルド済み manifest.json に key がありません（拡張IDが変わります）');
  assert.ok(manifest.key.length > 300, 'key が短すぎます（RSA 公開鍵の base64 のはず）');
  assert.doesNotThrow(() => Buffer.from(manifest.key, 'base64'));
  assert.ok(Buffer.from(manifest.key, 'base64').length > 250);
});

test('ビルド済み manifest.json の key が .extension-key.json と一致する', async () => {
  // 拡張ID＝WebAuthn の RP ID。ここがずれると全パスキーと導出鍵が同時に死ぬ。
  if (!isGenerated) return;
  const keyPath = path.join(root, 'extension', '.extension-key.json');
  let stored;
  try {
    stored = JSON.parse(await readFile(keyPath, 'utf8')).key;
  } catch {
    return; // 鍵をまだ固定していない環境（公開リポジトリを clone した直後など）
  }
  assert.equal(manifest.key, stored, 'manifest.json の key が .extension-key.json と違います（拡張IDが変わります）');
});

// @guards-removal scripts/extension-key.mjs :: if (!looksLikePublicKey(key)) throw new Error(BAD_KEY_MESSAGE);
test('★ 壊れた .extension-key.json でビルドを続行させない', async () => {
  // 以前は「ファイルが無い」と「読めない」を同じ catch で扱っていたため、
  // 破損時に **key の無い manifest.json を書いて警告だけ出し正常終了**していた。
  // 拡張ID＝RP ID なので、そのまま読み込むと全パスキーが無効になる。
  // しかも manifest.json は鍵の復元元でもあるので、上書きで復元経路まで潰す。
  const { parseExtensionKey } = await import('../../scripts/extension-key.mjs');

  // ファイルがまだ無い＝正常。null を返す（＝未固定ビルド）
  assert.equal(parseExtensionKey(null), null);

  // 壊れている・妥当でないものは **必ず落とす**（黙って null を返さない）
  for (const bad of ['', '{', '{"key":null}', '{"key":123}', '{"key":"not base64!!"}', '{"key":"c2hvcnQ="}']) {
    assert.throws(() => parseExtensionKey(bad), Error, `壊れた入力を通している: ${bad}`);
  }

  // 本物の鍵は通る
  const keyPath = path.join(root, 'extension', '.extension-key.json');
  try {
    const text = await readFile(keyPath, 'utf8');
    assert.equal(parseExtensionKey(text), JSON.parse(text).key);
  } catch (e) {
    if (e?.code !== 'ENOENT') throw e; // 未固定の環境ではここは飛ばす
  }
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
