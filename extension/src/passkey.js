/**
 * passkey.js — WebAuthn + PRF のセレモニー
 * @canon WebAuthn・PRF セレモニー
 *
 * ── この環境で必ず守ること（実測で確認済みの制約）───────────────────────
 *
 * 1. **Service Worker では動かない**
 *    navigator.credentials は [Exposed=Window]。SW では undefined。
 *    セレモニーは必ず拡張の「ページ」で行う。
 *
 * 2. **アクションポップアップでやらない**
 *    Chrome は WebAuthn のダイアログをポップアップの WebContents 内に描画するので
 *    小さすぎて見切れる（スクロールバーも出ない）。さらに OS のダイアログに
 *    フォーカスを取られてポップアップが閉じると、RenderFrameHost ごと破棄されて
 *    promise が **永久に解決しない**（catch もできない）。
 *    → 必ずタブ（options ページ等）で行う。
 *
 * 3. **RP ID は拡張自身の ID にする（ドメインもサーバも要らない）**
 *    Chromium の chrome_web_authentication_delegate.cc に次のコメントと実装がある:
 *      「Extensions are always allowed to assert their own extension identifier.
 *        This has special handling in MaybeGetRelyingPartyIdOverride, the RP ID
 *        will be prefixed with the extension scheme to isolate it from web origins.」
 *      if (extension.id() == rp_id) { return true; }
 *    そして MaybeGetRelyingPartyIdOverride が
 *      if (caller_origin.scheme() == kExtensionScheme &&
 *          claimed_relying_party_id == caller_origin.host()) return caller_origin.Serialize();
 *    で RP ID を `chrome-extension://<id>` に書き換える。
 *
 *    → host_permissions も /.well-known も **不要**。ドメインを1つも持たずに
 *      パスキーを作れる。しかも Web オリジンから隔離されるので、
 *      どのサイトからもこの credential には触れない。
 *
 *    ★ 代償: **拡張 ID が変わると全パスキーと全導出鍵が同時に死ぬ**。
 *      manifest.json の "key" を設定して ID を固定し、二度と変えないこと。
 *      （ドメインを不変にするのと同じ制約が、自分の管理下に移っただけ）
 *
 * 4. **PRF の能力検出はアテにならない**
 *    Chrome の getClientCapabilities() は `extension:prf` を **ハードコードで true** に
 *    しており、認証器の能力を何も表していない。
 *    → 実際に評価してみるしかない。取れなければ登録を中止する（黙って劣化させない）。
 *
 * 5. **userVerification は常に 'required'。そして結果を必ず読む**
 *    CTAP2 は uv の有無で CredRandom（PRF の元）が別物になる。
 *    一度でも uv=0 のセレモニーを通すと、静かに別の鍵が導出されて復号できなくなる。
 *    ★ `userVerification:'required'` は **クライアントへの要求であって事実ではない**。
 *      authenticatorData の UV ビットを `assertUserVerified()` で実測する。
 *      これが無いと、UV と非UV を区別しない第三者パスワード管理アプリでは
 *      本人確認なしに開けてしまう（kdf.js の info にある `|uv1` も嘘になる）。
 *
 * 6. **PRF 出力の型は信用しない**
 *    仕様上は ArrayBuffer だが、1Password の拡張（8.12.22 以前）は素の Array を返す。
 *    `new Uint8Array(plainArray)` は例外を投げずに **間違ったバイト列**を作るので、
 *    型を判定して正規化し、長さ32でなければ落とす。
 */

import { PRF_SALT_V1 } from '../../core/src/format.js';
import { fromB64url, toB64url } from '../../core/src/bytes.js';

export class PasskeyError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'PasskeyError';
    this.code = code ?? 'passkey_error';
  }
}

/** SW など Window でない文脈で呼ばれたら即座に落とす。 */
function assertCeremonyContext() {
  if (typeof navigator === 'undefined' || !navigator.credentials || !window?.PublicKeyCredential) {
    throw new PasskeyError(
      'WebAuthn はこの実行文脈では使えません（Service Worker からは呼べません）',
      'wrong_context',
    );
  }
}

/**
 * この拡張の RP ID ＝ 拡張自身の ID。
 * ★ 変えてはいけない定数。manifest.json の "key" で ID を固定すること。
 *   ID が変わると、全パスキーとそこから導出した鍵が同時に無効になる。
 */
export function rpId() {
  return chrome.runtime.id;
}

/** 表示名（認証器の一覧に出る）。RP ID とは別物なので変えてよい。 */
const RP_NAME = 'YOURVAULT';

/**
 * @param {boolean} discoverable
 *   本番の credential は usernameless 解錠のため discoverable（residentKey: required）にする。
 *   ★ 診断用の使い捨ては **必ず false** にすること。
 *     ハードウェアキーの常駐鍵スロットは有限（YubiKey 5 で 25〜100 程度）で、
 *     しかも WebAuthn には credential を削除する API が無い。
 *     診断のたびに1つ消費すると、使い切った上に自分では消せなくなる。
 *     hmac-secret（PRF）は discoverable かどうかとは独立なので、
 *     診断は非 discoverable でも同じことが確かめられる
 *     （直後の get() は allowCredentials で ID を明示するため）。
 */
function baseCreateOptions(userIdBytes, label, excludeIds = [], discoverable = true) {
  return {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rp: { id: rpId(), name: RP_NAME },
    user: { id: userIdBytes, name: label || 'vault', displayName: label || 'vault' },
    /**
     * 署名アルゴリズムの一覧。
     *
     * ★ この設計では **署名を誰も検証しない**（サーバが無く、認証する相手がいない）。
     *   使うのは PRF だけで、PRF は署名鍵とは独立した CredRandom から出る。
     *   つまりここで何が選ばれても保管庫の安全性は一切変わらない。
     *   よって基準は「安全性」ではなく **互換性だけ** になる。
     *
     * ★ ES256 と RS256 は両方入れる（片方でも欠けると Chrome が警告を出す）。
     *   Chromium の pub_key_cred_params.md:
     *     「RS256 is necessary for compatibility with Microsoft Windows platform
     *       authenticators」
     *     「A Relying Party that uses an algorithm identifier list that omits either
     *       of those values will see registration failures when users attempt to
     *       use incompatible authenticators.」
     *   Windows Hello を使う端末で登録できなくなるので必ず入れる。
     *
     * ★ ML-DSA（-48/-49/-50）は **意図的に入れていない**。
     *   PQ パスキーが出荷されても、この設計では得られるものが何も無い
     *   （署名を検証しないので）。一方で、まだ実績の無いアルゴリズムを
     *   認証器に選ばせると未知の挙動を踏むだけ。必要になったら足せばよい
     *   （新しい credential は新しいスロットになるだけで、移行作業は発生しない）。
     */
    pubKeyCredParams: [
      { type: 'public-key', alg: -7 },    // ES256   … 大半のプラットフォーム/ローミング認証器
      { type: 'public-key', alg: -257 },  // RS256   … Windows プラットフォーム認証器に必要
      { type: 'public-key', alg: -8 },    // EdDSA   … 一部のセキュリティキー
    ],
    excludeCredentials: excludeIds.map((id) => ({ type: 'public-key', id: fromB64url(id) })),
    authenticatorSelection: {
      // CTAP2 は uv の有無で CredRandom（PRF の元）が別物になるので必ず required
      userVerification: 'required',
      residentKey: discoverable ? 'required' : 'discouraged',
      requireResidentKey: discoverable,
    },
    attestation: 'none',
    timeout: 120000,
  };
}

/**
 * この端末・この認証器で本当に使えるかを、**本番データに触る前に**確かめる。
 *
 * ★ 能力検出 API はあてにならない。
 *   Chrome の getClientCapabilities() は `extension:prf` を **ハードコードで true** に
 *   しており、認証器の能力を何も表していない。
 *   だから使い捨ての credential を実際に1つ作って PRF が返るかを見る。
 *
 * @returns {Promise<{ok:boolean, prfOnCreate:boolean, twoCeremonies:boolean, detail:string}>}
 */
export async function selfTest() {
  assertCeremonyContext();
  const userId = crypto.getRandomValues(new Uint8Array(32));
  // ★ discoverable=false。診断で常駐鍵スロットを消費しない（上のコメント参照）。
  const opts = baseCreateOptions(userId, 'YOURVAULT self-test', [], false);
  opts.extensions = { prf: { eval: { first: PRF_SALT_V1 } } };

  let cred;
  try {
    cred = await navigator.credentials.create({ publicKey: opts });
  } catch (e) {
    return { ok: false, prfOnCreate: false, twoCeremonies: false, detail: `パスキーを作れませんでした: ${e.message}` };
  }
  if (!cred) return { ok: false, prfOnCreate: false, twoCeremonies: false, detail: 'パスキーが作成されませんでした' };

  const ext = cred.getClientExtensionResults?.() ?? {};
  const enabled = ext.prf?.enabled;
  let prf = null;
  try {
    prf = extractPrf(cred);
  } catch (e) {
    return { ok: false, prfOnCreate: false, twoCeremonies: false, detail: e.message };
  }
  const prfOnCreate = prf !== null;

  let twoCeremonies = false;
  if (!prf) {
    twoCeremonies = true;
    try {
      const a = await navigator.credentials.get({
        publicKey: {
          challenge: crypto.getRandomValues(new Uint8Array(32)),
          rpId: rpId(),
          allowCredentials: [{ type: 'public-key', id: new Uint8Array(cred.rawId) }],
          userVerification: 'required',
          timeout: 120000,
          extensions: { prf: { eval: { first: PRF_SALT_V1 } } },
        },
      });
      prf = a ? extractPrf(a) : null;
    } catch (e) {
      return {
        ok: false,
        prfOnCreate: false,
        twoCeremonies: true,
        detail: `2回目のセレモニーに失敗しました: ${e.message}`,
      };
    }
  }

  if (!prf) {
    return {
      ok: false,
      prfOnCreate: false,
      twoCeremonies,
      detail:
        `この認証器は PRF に対応していません（prf.enabled=${String(enabled)}）。` +
        '別の認証器を使ってください（最新の Windows Hello / Google パスワード マネージャー / YubiKey ファームウェア 5.8 以降）。',
    };
  }

  // 使い捨てなので鍵素材は即座に捨てる
  prf.fill(0);
  return {
    ok: true,
    prfOnCreate,
    twoCeremonies,
    detail: prfOnCreate
      ? '対応しています（登録が1回のセレモニーで完了します）'
      : '対応しています（登録時に2回タップが必要な認証器です）',
  };
}

/**
 * PRF 出力を正規化する。仕様外の型（1Password の Array バグ）も受けるが、
 * 長さが 32 でなければ必ず落とす。
 * @returns {Uint8Array}
 */
export function normalizePrf(value) {
  let bytes;
  if (value instanceof Uint8Array) bytes = value;
  else if (value instanceof ArrayBuffer) bytes = new Uint8Array(value);
  else if (ArrayBuffer.isView(value)) bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  else if (Array.isArray(value) && value.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
    // 1Password 拡張 8.12.22 以前のバグ。仕様違反だが実在するので受ける。
    bytes = Uint8Array.from(value);
  } else {
    throw new PasskeyError('PRF の出力が想定外の型です', 'prf_type');
  }
  if (bytes.length !== 32) {
    throw new PasskeyError(`PRF の出力長が ${bytes.length} バイトでした（32 でなければなりません）`, 'prf_length');
  }
  return new Uint8Array(bytes);
}

function extractPrf(cred) {
  const ext = cred.getClientExtensionResults?.();
  const prf = ext?.prf;
  if (!prf) return null;
  if (prf.enabled === false) return null;
  if (!prf.results?.first) return null;
  return normalizePrf(prf.results.first);
}

/**
 * authenticatorData の UV ビット（flags のビット2）を実際に見る。
 *
 * ★ `userVerification: 'required'` は **クライアントへの要求であって事実ではない**。
 *   要求したまま結果を読まないと、この設計が前提にしている
 *   「認証器と UV が無ければ PRF は出てこない」の後半が確かめられていないことになる。
 *   CTAP2 の認証器なら uv の有無で CredRandom が変わるので実害は「開かない」で済むが、
 *   UV と非UV を区別しない第三者パスワード管理アプリでは、その提供者が解錠済みなら
 *   **生体認証もPINも無しに開いてしまう**（監査で検出）。
 *   kdf.js の info に焼いてある `|uv1` は、この検査があって初めて事実になる。
 *
 * @param {ArrayBuffer|null|undefined} authData
 * @returns {boolean|null} 判定できなければ null（＝古い実装等。呼び出し側で扱いを決める）
 */
function uvFromAuthData(authData) {
  if (!authData) return null;
  const b = new Uint8Array(authData);
  if (b.length < 37) return null; // rpIdHash(32) + flags(1) + signCount(4)
  return (b[32] & 0x04) !== 0;
}

function assertUserVerified(authData, where) {
  const uv = uvFromAuthData(authData);
  if (uv === null) return; // 読めない実装は素通し（fail-open。ここで閉じると使えない環境が出る）
  if (!uv) {
    throw new PasskeyError(
      'ユーザー確認（生体認証・PIN）が行われていません。' +
        'この保管庫は、認証器での本人確認を必須にしています。' +
        ` / User verification did not happen (${where}).`,
      'uv_not_performed',
    );
  }
}

/**
 * 新しいパスキーを作り、その PRF 出力も取る。
 *
 * ★ 2段階になることがある。
 *   PRF-on-create（CTAP 2.2 hmac-secret-mc）は新しく、対応していない認証器では
 *   create() の時点では PRF が返らない。その場合は直後に get() を1回行って取る。
 *   ここで取れなければ **登録を中止**する（credential だけ残して復号できない
 *   「孤児」を作らないため。呼び出し側は保存を行わないこと）。
 *
 * @param {Uint8Array} userIdBytes 32B（accountId をそのまま入れる）
 * @param {string} label 認証器の一覧に出る名前
 * @param {string[]} excludeIds 既存 credential の base64url（同じ認証器での重複登録を防ぐ）
 * @returns {Promise<{credentialId: string, prf: Uint8Array, twoCeremonies: boolean}>}
 */
export async function createPasskeyWithPrf(userIdBytes, label, excludeIds = []) {
  assertCeremonyContext();

  const opts = baseCreateOptions(userIdBytes, label, excludeIds);
  opts.extensions = { prf: { eval: { first: PRF_SALT_V1 } } };

  let cred;
  try {
    cred = await navigator.credentials.create({ publicKey: opts });
  } catch (e) {
    throw new PasskeyError(`パスキーの作成に失敗しました: ${e.message}`, 'create_failed');
  }
  if (!cred) throw new PasskeyError('パスキーが作成されませんでした', 'create_failed');
  assertUserVerified(cred.response?.getAuthenticatorData?.(), 'registration');

  let prf = extractPrf(cred);
  let twoCeremonies = false;

  if (!prf) {
    // PRF-on-create 非対応。同じ credential に対して get() を1回行う。
    twoCeremonies = true;
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rpId: rpId(),
        allowCredentials: [{ type: 'public-key', id: new Uint8Array(cred.rawId) }],
        userVerification: 'required',
        timeout: 120000,
        extensions: { prf: { eval: { first: PRF_SALT_V1 } } },
      },
    });
    if (assertion) assertUserVerified(assertion.response?.authenticatorData, 'assertion after create');
    prf = assertion ? extractPrf(assertion) : null;
  }

  if (!prf) {
    throw new PasskeyError(
      'この認証器は PRF 拡張に対応していないため、保管庫の鍵を作れません。' +
        '別の認証器（最新の Windows Hello / Google パスワード マネージャー / ' +
        'YubiKey ファームウェア 5.8 以降）を使ってください。',
      'prf_unsupported',
    );
  }

  return { credentialId: toB64url(new Uint8Array(cred.rawId)), prf, twoCeremonies };
}

/**
 * 解錠。usernameless（allowCredentials 空）で、どのパスキーが使われるかは
 * 事前に分からない。だから evalByCredential ではなく固定 salt の eval を使う。
 * （evalByCredential は allowCredentials が空だと NotSupportedError になる）
 *
 * ★ サーバが居ないので、アサーションの **署名は誰も検証しない**。
 *   検証する相手が存在しないため、検証しても意味が無い。
 *   安全性は「認証器と UV が無ければ PRF が出てこない」ことだけに依存する。
 *   これは PRF が HMAC-SHA-256 で認証器の中の CredRandom を鍵にしている以上、
 *   署名検証より強い保証（署名は偽造できても PRF は出てこない）。
 *
 * @param {string[]} [allowIds] 候補を絞る場合の credential id（base64url）
 */
export async function assertWithPrf(allowIds) {
  assertCeremonyContext();

  const opts = {
    challenge: crypto.getRandomValues(new Uint8Array(32)),
    rpId: rpId(),
    allowCredentials: (allowIds ?? []).map((id) => ({ type: 'public-key', id: fromB64url(id) })),
    userVerification: 'required',
    timeout: 120000,
    extensions: { prf: { eval: { first: PRF_SALT_V1 } } },
  };

  let assertion;
  try {
    assertion = await navigator.credentials.get({ publicKey: opts });
  } catch (e) {
    throw new PasskeyError(`パスキーの提示に失敗しました: ${e.message}`, 'get_failed');
  }
  if (!assertion) throw new PasskeyError('パスキーが提示されませんでした', 'get_failed');
  assertUserVerified(assertion.response?.authenticatorData, 'assertion');

  const prf = extractPrf(assertion);
  if (!prf) {
    throw new PasskeyError(
      'このパスキーから鍵素材（PRF）を取り出せませんでした。' +
        '同じ認証器でも、対応していないブラウザ/OS からは開けません。',
      'prf_unsupported',
    );
  }
  return { credentialId: toB64url(new Uint8Array(assertion.rawId)), prf };
}

/**
 * 登録済みのパスキーを OS の一覧から消す手がかりを出す。
 * ★ WebAuthn には「この credential を消して」という API が無い。
 *   signalUnknownCredential 等のシグナル API は「もう知らない」と伝えるだけで、
 *   消すかどうかは provider 次第。だから UI では
 *   「OS の設定から手で消してください」と案内するしかない。
 */
export async function signalRemoved(credentialIdB64) {
  try {
    if (typeof PublicKeyCredential?.signalUnknownCredential === 'function') {
      await PublicKeyCredential.signalUnknownCredential({ rpId: rpId(), credentialId: credentialIdB64 });
      return true;
    }
  } catch {
    /* 対応していない環境では黙って諦める（機能ではなく親切なので） */
  }
  return false;
}
