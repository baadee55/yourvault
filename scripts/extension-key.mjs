/**
 * extension-key.mjs — `.extension-key.json` の読み取りと検証
 *
 * ★ なぜ切り出したか
 *   ビルドの中に埋め込まれていた頃、この判定には
 *   「鍵ファイルがまだ無い」と「鍵ファイルが壊れている」を同じ catch で扱う
 *   という穴があり、破損時に **key の無い manifest.json を書いて正常終了**していた。
 *   拡張ID＝WebAuthn の RP ID なので、IDが変わると**全パスキーと導出鍵が同時に死ぬ**。
 *   さらに manifest.json は鍵を復元する時の予備でもあるので、上書きで復元経路も潰す。
 *
 *   埋め込みのままだと「その行を消すと壊れる」形にできず、退行防止テストが書けない。
 *   （実際、テストは書いたが1行消しても通ってしまい、証明になっていなかった）
 *   → 関数にして、直接テストする。
 */

/**
 * 鍵ファイルの中身から公開鍵を取り出す。
 *
 * @param {string|null} text ファイルの中身。**ファイルが存在しない場合だけ** null。
 * @returns {string|null} 公開鍵（base64）。まだ固定していない場合のみ null。
 * @throws {Error} 読めない・妥当でない場合。**黙って null を返さない**
 *   （null は「key 無し manifest を書いてよい」の意味になり、拡張IDが変わるため）
 */
export function parseExtensionKey(text) {
  if (text === null || text === undefined) return null; // まだ固定していない（正常）

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (e) {
    throw new Error(
      `extension/.extension-key.json が読めません（${e.message}）。\n` +
        '  この状態でビルドを続けると key の無い manifest.json ができ、拡張IDが変わって\n' +
        '  全パスキーが無効になります。ファイルを復旧するか、crx-private-key.pem から\n' +
        '  `node scripts/fix-extension-id.mjs` で作り直してください。',
    );
  }

  const key = parsed?.key;
  // ★ この検査は **1行に収めてある**。退行防止テストが「この行が無いと守れない」ことを
  //   機械で示せるようにするため（複数行だと消した時に構文が壊れ、証拠にならない）。
  if (!looksLikePublicKey(key)) throw new Error(BAD_KEY_MESSAGE);
  return key;
}

const BAD_KEY_MESSAGE =
  'extension/.extension-key.json の key が公開鍵として妥当ではありません。\n' +
  '  key の無い（または別の）manifest.json を書くと拡張IDが変わり、全パスキーが無効になります。';

/** SPKI DER を base64 にしたものに見えるか（RSA-2048 なら 294 バイト程度） */
function looksLikePublicKey(key) {
  if (typeof key !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(key)) return false;
  return Buffer.from(key, 'base64').length >= 250;
}

/** 公開鍵（SPKI DER の base64）から Chrome の拡張IDを導く。 */
export function extensionIdFromKey(keyB64, createHash) {
  const h = createHash('sha256').update(Buffer.from(keyB64, 'base64')).digest();
  let id = '';
  for (let i = 0; i < 16; i++) id += String.fromCharCode(97 + (h[i] >> 4), 97 + (h[i] & 0x0f));
  return id;
}
