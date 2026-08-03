/**
 * fix-extension-id.mjs — 拡張IDを永久に固定する
 *
 * ── なぜ必要か ───────────────────────────────────────────────────────────
 *  この拡張は **自分の拡張IDを WebAuthn の RP ID として使う**。
 *  拡張IDが変わると、パスキーも、そこから導出した鍵も、全部が同時に無効になる。
 *
 *  manifest に "key"（公開鍵）が無いと、Chrome は
 *  「読み込んだフォルダのパス」からIDを作る。つまり:
 *    - フォルダを移動した / 名前を変えた   → ID が変わる → 全部死ぬ
 *    - 別のPCで同じフォルダを読み込んだ    → 別の ID になる
 *  なので **本物のデータを入れる前に** 必ず固定する。
 *
 * ── Chrome ウェブストアは不要 ────────────────────────────────────────────
 *  "key" はただの RSA 公開鍵（DER/SPKI を base64 にしたもの）。
 *  ここで自分で鍵を作ってしまえばよく、Google のアカウントも審査も要らない。
 *
 * ── ★ 鍵はリポジトリに入れない ───────────────────────────────────────────
 *  生成物は2つとも .gitignore 済み:
 *    crx-private-key.pem          秘密鍵（.crx を作る時だけ必要）
 *    extension/.extension-key.json 公開鍵（build が manifest.json へ注入する）
 *  公開リポジトリに焼き込むと、利用者全員が同じ拡張IDになってしまう。
 *  各自が自分の鍵を作るのが正しい（自分の保管庫は自分のIDに紐づく）。
 *
 * ── 使い方 ───────────────────────────────────────────────────────────────
 *    node scripts/fix-extension-id.mjs
 *  ★ 既に鍵があるときは **何もせず終了**する。
 *    上書きは「全パスキーを殺す」操作なので、事故で起きないようにしてある。
 */

import { generateKeyPairSync, createPublicKey, createHash } from 'node:crypto';
import { readFile, writeFile, access } from 'node:fs/promises';
import { constants } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const keyJsonPath = path.join(root, 'extension', '.extension-key.json');
const privPath = path.join(root, 'crx-private-key.pem');
const legacyManifest = path.join(root, 'extension', 'manifest.json');

/** Chrome の拡張ID: SHA-256(公開鍵DER) の先頭16バイトを、4bitずつ a〜p に写す */
export function extensionIdFromDer(der) {
  const h = createHash('sha256').update(der).digest();
  let id = '';
  for (let i = 0; i < 16; i++) {
    id += String.fromCharCode(97 + (h[i] >> 4));
    id += String.fromCharCode(97 + (h[i] & 0x0f));
  }
  return id;
}

async function exists(p) {
  try {
    await access(p, constants.F_OK);
    return true;
  } catch {
    return false;
  }
}

// --- 既にある場合は触らない ---------------------------------------------------
if (await exists(keyJsonPath)) {
  const { key } = JSON.parse(await readFile(keyJsonPath, 'utf8'));
  console.log('拡張IDは既に固定されています。何も変更しません。\n');
  console.log(`  拡張ID: ${extensionIdFromDer(Buffer.from(key, 'base64'))}`);
  console.log('\n★ この値を変えてはいけません。変えると全パスキーと全ての鍵が無効になります。');
  process.exit(0);
}

// --- 旧構成（manifest.json に直接 key があった）からの移行 ---------------------
if (await exists(legacyManifest)) {
  try {
    const m = JSON.parse(await readFile(legacyManifest, 'utf8'));
    if (typeof m.key === 'string' && m.key.length > 300) {
      await writeFile(keyJsonPath, JSON.stringify({ key: m.key }, null, 2) + '\n', 'utf8');
      console.log('既存の拡張IDを manifest.json から引き継ぎました（IDは変わりません）。\n');
      console.log(`  拡張ID: ${extensionIdFromDer(Buffer.from(m.key, 'base64'))}`);
      console.log(`  保存先: ${keyJsonPath}（.gitignore 済み）`);
      console.log('\n次に `npm run build` を実行してください。');
      process.exit(0);
    }
  } catch {
    /* 壊れた manifest は無視して新規生成に進む */
  }
}

// --- 新規生成 -----------------------------------------------------------------
if (await exists(privPath)) {
  // 秘密鍵だけ残っている＝公開鍵側を失った状態。同じIDを復元する。
  const pub = createPublicKey(await readFile(privPath, 'utf8'));
  const der = pub.export({ type: 'spki', format: 'der' });
  await writeFile(keyJsonPath, JSON.stringify({ key: der.toString('base64') }, null, 2) + '\n', 'utf8');
  console.log('既存の秘密鍵から公開鍵を復元しました（IDは変わりません）。\n');
  console.log(`  拡張ID: ${extensionIdFromDer(der)}`);
  process.exit(0);
}

const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const der = publicKey.export({ type: 'spki', format: 'der' });
const id = extensionIdFromDer(der);

await writeFile(privPath, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
await writeFile(keyJsonPath, JSON.stringify({ key: der.toString('base64') }, null, 2) + '\n', 'utf8');

console.log('拡張IDを固定しました。\n');
console.log(`  拡張ID : ${id}`);
console.log(`  秘密鍵 : ${privPath}`);
console.log(`  公開鍵 : ${keyJsonPath}`);
console.log('');
console.log('次にやること:');
console.log('  1. npm run build');
console.log('  2. chrome://extensions で拡張を読み込む（または「更新」）');
console.log(`  3. 表示されるIDが ${id} と一致することを確認する`);
console.log('  4. 一致したら「この端末で使えるか診断」を押す');
console.log('');
console.log('★ 以後この鍵を変えないこと。変えると全パスキーが無効になります。');
console.log('★ どちらも .gitignore 済みです。公開リポジトリに入れないでください。');
console.log('  複数のPCで同じ保管庫を使うなら、この2ファイルを各PCへコピーしてください');
console.log('  （拡張IDが一致していないと、同じ保管庫として扱われません）。');
