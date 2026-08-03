/**
 * build-extension.mjs — 拡張のビルド
 *
 * ★ 意図的にやっていること
 *   - minify しない。**配布物とソースが目で対応する**ことを優先する。
 *     この製品の売りは「サーバもストアも信用しなくてよい」ことなので、
 *     読めないバンドルを配るとその主張が成立しない。
 *   - sourcemap も出さない（配布物に余計なものを増やさない）。
 *   - ビルドのたびに全出力ファイルの SHA-256 を BUILD-HASHES.txt に書く。
 *     再現ビルドの照合と、入れ替わり検知の起点にする。
 *
 * ★ Chrome ウェブストアを経由しない前提
 *   2024-12 に約36拡張（260万ユーザー）がストア経由で backdoor 化され、
 *   2025-12 には漏洩した Web Store API キーで悪性版が公開された実例がある。
 *   自分専用なら unpacked で読み込むのが最も供給網が短い。
 */

import { build } from 'esbuild';
import { createHash } from 'node:crypto';
import { readFile, writeFile, readdir, mkdir, access } from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseExtensionKey, extensionIdFromKey } from './extension-key.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const outdir = path.join(root, 'extension', 'dist');

await mkdir(outdir, { recursive: true });

// ---------------------------------------------------------------------------
// manifest.json を組み立てる
//
// ★ 拡張ID（＝WebAuthn の RP ID）を決める "key" は **リポジトリに入れない**。
//   公開リポジトリに焼き込むと利用者全員が同じ拡張IDになる。
//   各自が `node scripts/fix-extension-id.mjs` で自分の鍵を作り、
//   それを .extension-key.json（.gitignore 済み）に置いて、ここで注入する。
// ---------------------------------------------------------------------------
{
  const basePath = path.join(root, 'extension', 'manifest.base.json');
  const keyPath = path.join(root, 'extension', '.extension-key.json');
  const outPath = path.join(root, 'extension', 'manifest.json');

  const manifest = JSON.parse(await readFile(basePath, 'utf8'));

  // ★ 「鍵ファイルがまだ無い」と「鍵ファイルが壊れている」を **同じ扱いにしない**。
  //   判定は scripts/extension-key.mjs（テスト対象）にある。理由もそこに書いてある。
  let text = null;
  try {
    await access(keyPath, constants.F_OK);
    text = await readFile(keyPath, 'utf8');
  } catch {
    text = null; // まだ固定していない（正常な状態）
  }
  const key = parseExtensionKey(text);

  if (key) {
    // description の直後に置く（人が読んだ時に分かりやすい位置）
    const ordered = {};
    for (const [k, v] of Object.entries(manifest)) {
      ordered[k] = v;
      if (k === 'description') ordered.key = key;
    }
    if (!ordered.key) ordered.key = key;
    await writeFile(outPath, JSON.stringify(ordered, null, 2) + '\n', 'utf8');
    console.log(`extension id: ${extensionIdFromKey(key, createHash)}`);
  } else {
    await writeFile(outPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
    console.warn(
      '\n⚠ 拡張IDが固定されていません。`node scripts/fix-extension-id.mjs` を先に実行してください。\n' +
        '  固定しないと、フォルダを移動しただけで全パスキーが無効になります。\n',
    );
  }
}

await build({
  entryPoints: {
    sw: path.join(root, 'extension', 'src', 'sw.js'),
    vault: path.join(root, 'extension', 'src', 'ui', 'vault.js'),
    popup: path.join(root, 'extension', 'src', 'ui', 'popup.js'),
  },
  outdir,
  bundle: true,
  format: 'esm',
  target: ['chrome147'],
  platform: 'browser',
  // 読めるものを配る（この製品の主張の前提）
  minify: false,
  sourcemap: false,
  legalComments: 'inline',
  logLevel: 'info',
});

// --- 出力の指紋を残す ---------------------------------------------------------
const files = [];
async function walk(dir, rel = '') {
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    const r = rel ? `${rel}/${e.name}` : e.name;
    if (e.isDirectory()) await walk(p, r);
    else files.push([r, p]);
  }
}
await walk(path.join(root, 'extension'));

const lines = [];
for (const [rel, abs] of files.sort((a, b) => a[0].localeCompare(b[0]))) {
  if (rel === 'BUILD-HASHES.txt') continue;
  const buf = await readFile(abs);
  lines.push(`${createHash('sha256').update(buf).digest('hex')}  ${rel}`);
}
const body = lines.join('\n') + '\n';
await writeFile(path.join(root, 'extension', 'BUILD-HASHES.txt'), body, 'utf8');

console.log(`\nwrote extension/BUILD-HASHES.txt (${lines.length} files)`);
console.log(`manifest sha256 of the hash list: ${createHash('sha256').update(body).digest('hex')}`);
