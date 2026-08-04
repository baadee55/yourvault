/**
 * ============================================================================
 * vaultclient.js — 登録・解錠・復旧・保存の手順（サーバレス）
 * @canon 登録/解錠/復旧/保存の手順
 * ============================================================================
 * 暗号そのものは core/ にあり、ここには一切書かない。
 * ここに書くのは「どの順で呼ぶか」と「途中で失敗したら何を捨てるか」だけ。
 *
 * ── サーバが無いことで変わったこと ───────────────────────────────────────
 *  消えたもの:
 *    - サーバ側 WebAuthn 検証（検証する相手がいないので不要）
 *    - セッション・stepup・レート制限・CAS・CSRF
 *    - 「悪意あるサーバ」という脅威クラスそのもの
 *  増えたもの:
 *    - **バックアップの責任が全部こちらに来る**。
 *      拡張のストレージが消えたら（削除・閲覧データ削除・プロファイル初期化）、
 *      バックアップファイルが無ければ復旧キーがあっても保管庫は開かない。
 *      → 保存のたびに dirty を立て、UI が常時警告する。
 *
 * ── ★ 2段階コミットの原則（変わらず重要）────────────────────────────────
 *   パスキーを作った直後に保存してしまうと、PRF が取れなかった時に
 *   「credential はあるが復号できない孤児」ができる。
 *   必ず「PRF を取る → 封筒を作れた → その後で保存」の順にする。
 * ============================================================================
 */

import {
  createAccount,
  addPasskeySlot,
  newRecoverySlot,
  rotateVrk,
  openSlot,
  checkSlot,
  kekForPasskeySlot,
  kekForRecoverySlot,
  SlotTamperError,
  SLOT_PASSKEY,
  SLOT_RECOVERY,
} from '../../core/src/envelope.js';
import {
  sealVault,
  openVault,
  reencryptVault,
  unwrapSignSeed,
  signPublicKeyFromSeed,
  verifyVaultRecord,
  vaultTag,
  newItem,
  RollbackError,
  SignatureError,
} from '../../core/src/vault.js';
import { decodeRecoveryKey, encodeRecoveryKey, recoveryKitText } from '../../core/src/recovery.js';
import { buildArchive, parseArchive, archiveFilename, ArchiveError } from '../../core/src/archive.js';
import { toB64url, fromB64url, clean, randomBytes } from '../../core/src/bytes.js';
import { createPasskeyWithPrf, assertWithPrf, selfTest, rpId, PasskeyError } from './passkey.js';
import { getDeviceSecret, getDeviceId, resetDeviceSecret, forgetDevice } from './device.js';
import * as store from './localstore.js';
import * as session from './session.js';

export { PasskeyError, RollbackError, SignatureError, ArchiveError, SlotTamperError, selfTest, rpId };
export { newItem };

const now = () => Math.floor(Date.now() / 1000);

/** スロットを一意に指す文字列（保存先はローカルのみ・ファイルには入らない） */
export const slotKeyOf = (s) =>
  s.type === SLOT_RECOVERY ? `r|${s.kdfSalt}` : `p|${s.credId}|${s.deviceId}`;

/**
 * **新しいスロットを作る流れ専用**の端末秘密取得。
 *
 * ★ 端末秘密は IndexedDB（包む鍵）と storage.local（暗号文）に分かれて置かれ、
 *   ブラウザのデータ削除は片方だけ消すことがある。そうなると decrypt が永久に失敗し、
 *   getDeviceSecret() を呼ぶ全経路が死ぬ——**復旧経路も含めて**。
 *   「復旧キーで登録し直してください」と案内しながら、その復旧が同じ例外で
 *   落ちる行き止まりになっていた（監査で検出）。
 *   ここ（新規作成・端末追加・復旧）はどうせ新しいスロットを作るので、
 *   壊れた残骸を捨てて作り直してよい。
 *   既存スロットを開く unlock() では絶対に使わないこと。
 */
async function deviceSecretForNewSlot() {
  try {
    return await getDeviceSecret();
  } catch (e) {
    if (e?.code !== 'device_secret_lost') throw e;
    await resetDeviceSecret();
    return await getDeviceSecret();
  }
}

/** この端末に保管庫があるか（無ければ「新規作成」か「バックアップから復元」しかない） */
export async function hasAccount() {
  return await store.hasAccount();
}

// ---------------------------------------------------------------------------
// 新規作成
// ---------------------------------------------------------------------------

/**
 * @returns {Promise<{kitText: string, keyText: string, accountId: string, archive: string, filename: string}>}
 *   復旧キーは **ここでしか表示できない**。
 *   バックアップファイルも同時に返すので、UI は両方を保存させること。
 */
export async function register(label = 'vault', lang = 'ja') {
  const accountIdBytes = randomBytes(32);
  const accountId = toB64url(accountIdBytes);

  // ① パスキーを作り、PRF を取る（取れなければここで例外＝何も保存されない）
  const { credentialId, prf } = await createPasskeyWithPrf(accountIdBytes, label);

  // ② 端末秘密を用意して封筒を作る
  const deviceSecret = await deviceSecretForNewSlot();
  const deviceId = await getDeviceId();
  const created = createAccount({
    accountId: accountIdBytes,
    prfOutput: prf,
    deviceSecret,
    credId: credentialId,
    deviceId,
    deviceLabel: label,
    now: now(),
  });

  // ③ 空の保管庫を1つ作る（seq=1）
  const vault = sealVault({
    accountId: created.secrets.accountId,
    vrk: created.secrets.vrk,
    signSeed: created.secrets.signSeed,
    keyEpoch: created.keyset.keyEpoch,
    seq: 1,
    items: [],
    meta: {},
  });

  // ④ ここで初めて保存する
  await store.saveState({ keyset: created.keyset, vault });

  await session.setUnlocked({
    vrk: created.secrets.vrk,
    accountId: created.secrets.accountId,
    signSeed: created.secrets.signSeed,
    keyset: created.keyset,
    vaultRecord: vault,
  });

  const keyText = encodeRecoveryKey(created.secrets.recoveryKey);
  const kitText = recoveryKitText({ accountLabel: label, accountId, createdAt: now(), keyText, lang });
  const archive = buildArchive({ accountId, keyset: created.keyset, vault, createdAt: now() });
  clean(prf, created.secrets.recoveryKey);
  return { kitText, keyText, accountId, seq: vault.seq, archive, filename: archiveFilename(accountId, vault, Date.now()) };
}

// ---------------------------------------------------------------------------
// 解錠
// ---------------------------------------------------------------------------

/**
 * @returns {Promise<{items: Array, meta: Object, needsEnrollment: boolean}>}
 *   needsEnrollment=true は「このパスキーは登録済みだが、この端末のスロットが無い」。
 *   同期パスキーを別端末で使った時に必ず起きる正常な状態で、エラーではない。
 */
export async function unlock() {
  const state = await store.loadState();
  if (!state.keyset) throw new Error('この端末に保管庫がありません。新規作成するか、バックアップから復元してください。');

  const keyset = state.keyset;
  const accountId = fromB64url(keyset.accountId);
  const passkeyIds = [...new Set(keyset.slots.filter((s) => s.type === SLOT_PASSKEY).map((s) => s.credId))];

  const { credentialId, prf } = await assertWithPrf(passkeyIds);
  const deviceSecret = await getDeviceSecret();

  // ★ 開ける前に必ず check value を検証する。
  //   iOS の PRF 破損や hybrid 経路で別値が返る既知問題があるため、
  //   「合わない」を即エラーにせず「この端末の登録が要る」に分岐させる。
  let vrk = null;
  for (const slot of keyset.slots) {
    if (slot.type !== SLOT_PASSKEY || slot.credId !== credentialId) continue;
    // ★ slot.keyEpoch はレコードから来た値なので、keyset の世代と突き合わせる。
    //   古いスロットレコードを現行 keyset に混ぜると、それ自体は辻褄が合っていて
    //   openSlot が **旧世代の VRK** を返す。今までは後段の unwrapSignSeed が
    //   意味の分からない DecryptError で落ちて、偶然そこで止まっていただけ。
    if (slot.keyEpoch !== keyset.keyEpoch) continue;
    const kek = kekForPasskeySlot(prf, deviceSecret, slot, accountId);
    if (checkSlot(accountId, slot, kek)) {
      vrk = openSlot(accountId, slot, kek);
      clean(kek);
      // ★ 「このスロットは実際に開いた」を覚えておく。失効の可否判断に使う唯一の根拠。
      await store.noteSlotOpened(slotKeyOf(slot));
      break;
    }
    clean(kek);
  }

  if (vrk === null) {
    clean(prf);
    return { items: [], meta: {}, needsEnrollment: true };
  }

  const { seed: signSeed, publicKey: signPub } = unwrapSignSeed(accountId, vrk, keyset);
  const opened = state.vault
    ? openVault({ accountId, vrk, signPublicKey: signPub, record: state.vault, lastSeen: state.lastSeen })
    : { items: [], meta: {} };

  await session.setUnlocked({ vrk, accountId, signSeed, keyset, vaultRecord: state.vault });
  clean(prf);
  return {
    items: opened.items,
    meta: opened.meta,
    needsEnrollment: false,
    seq: state.vault ? state.vault.seq : null,
  };
}

/**
 * 既に解錠済みのセッションから中身を開き直す（画面をリロードした時など）。
 * パスキーのセレモニーは行わない。ロック済みなら例外。
 */
export async function unlockFromSession() {
  const s = await session.getUnlocked();
  if (!s) throw new Error('locked');
  const state = await store.loadState();
  if (!state.keyset) throw new Error('この端末に保管庫がありません');

  const signPub = signPublicKeyFromSeed(s.signSeed);
  const opened = state.vault
    ? openVault({
        accountId: s.accountId,
        vrk: s.vrk,
        signPublicKey: signPub,
        record: state.vault,
        lastSeen: state.lastSeen,
      })
    : { items: [], meta: {} };

  // 別のタブや取り込みで状態が進んでいることがあるので、セッション側も合わせる
  await session.setUnlocked({ ...s, keyset: state.keyset, vaultRecord: state.vault });
  return { items: opened.items, meta: opened.meta, seq: state.vault ? state.vault.seq : null };
}

// ---------------------------------------------------------------------------
// 保存
// ---------------------------------------------------------------------------

/** 別の画面が先に書き込んでいて、上書きすると相手の変更が消える時に投げる。 */
export class ConflictError extends Error {
  constructor(baseSeq, currentSeq) {
    super(`vault changed since it was loaded (loaded seq ${baseSeq}, stored seq ${currentSeq})`);
    this.name = 'ConflictError';
    this.baseSeq = baseSeq;
    this.currentSeq = currentSeq;
  }
}

/**
 * 保管庫を丸ごと置き換える（アイテム単位の差分を持たない＝件数を漏らさない）。
 *
 * ★ baseSeq を必ず渡すこと。
 *   保管庫は「アイテム配列まるごと」を書き戻す方式なので、
 *   画面が読み込んだ後に別の画面が保存していると、**その変更を黙って消す**。
 *   サーバ版では seq の CAS がこれを止めていたが、サーバを消した時に
 *   その防御ごと落としてしまっていた（保管庫のタブを2つ開くだけで再現する）。
 *   ここで「読み込んだ時の seq」と「今保存されている seq」を突き合わせ、
 *   食い違ったら **書かずに** 呼び出し側へ知らせる。
 *
 * @param {Array} items
 * @param {Object} meta
 * @param {number|null} baseSeq この items を読み込んだ時点の seq（新規作成直後は null）
 */
export async function save(items, meta = {}, baseSeq = undefined) {
  const s = await session.getUnlocked();
  if (!s) throw new Error('locked');

  const state = await store.loadState();
  const storedSeq = state.vault ? state.vault.seq : 0;

  if (baseSeq === undefined) {
    throw new Error('save: baseSeq is required (pass the seq the items were loaded from)');
  }
  const base = baseSeq ?? 0;
  if (storedSeq !== base) throw new ConflictError(base, storedSeq);

  const vault = sealVault({
    accountId: s.accountId,
    vrk: s.vrk,
    signSeed: s.signSeed,
    keyEpoch: s.keyset.keyEpoch,
    seq: storedSeq + 1,
    items,
    meta,
  });

  // ★ 保存する前に「解錠状態を保持できる大きさか」を見る。
  //   session は chrome.storage.session（上限 10MB）に置くが、保管庫の実体は
  //   IndexedDB（実質無制限）。順序が saveState → setUnlocked なので、
  //   大きすぎると **IndexedDB には入ったのに session に入らない** 状態になり、
  //   以後 unlock / 端末追加 / 復旧の全経路が同じ所で落ちて二度と開けない。
  //   サーバが無く、これが唯一の保管庫である以上、入る前に断るしかない（監査で検出）。
  if (!fitsInSession(vault)) {
    throw new VaultTooLargeError();
  }

  // ★ 上の seq 比較（:282）と、この書き込みの間には sealVault があり、
  //   ML-DSA の署名で実測 40ms 超かかる。その間に別のタブが書くと
  //   **両方が「保存しました」と表示して片方の中身だけが残る**（監査で実測）。
  //   比較を書き込みと同じトランザクションの中でやり直す。
  try {
    await store.saveState({ keyset: s.keyset, vault, expectSeq: state.vault ? state.vault.seq : null });
  } catch (e) {
    if (e?.name !== 'CasMismatchError') throw e;
    throw new ConflictError(base, e.actual ?? -1);
  }
  await session.setUnlocked({ ...s, vaultRecord: vault });
  return vault.seq;
}

/** chrome.storage.session の上限(10MB)に対する安全枠。base64 と JSON の膨張込みで見る。 */
const SESSION_BUDGET_BYTES = 6 * 1024 * 1024;

function fitsInSession(vault) {
  // blob は base64url 文字列。keyset 等の同居分も含めて余裕をみる。
  return (vault?.blob?.length ?? 0) + (vault?.sig?.length ?? 0) <= SESSION_BUDGET_BYTES;
}

export class VaultTooLargeError extends Error {
  constructor() {
    super(
      '保管庫が大きすぎて、この拡張では解錠状態を保持できません（およそ 4MB が上限）。' +
        '添付や長いメモを減らすか、分けて取り込んでください。' +
        ' / The vault is too large for this extension to keep unlocked (about 4 MB max).',
    );
    this.name = 'VaultTooLargeError';
    this.code = 'vault_too_large';
  }
}

// ---------------------------------------------------------------------------
// バックアップ（＝サーバレスにおける本体）
// ---------------------------------------------------------------------------

/**
 * いまの状態をバックアップファイルの中身として返す。
 * 解錠していなくても作れる（中身は全部暗号化済みなので鍵が要らない）。
 */
export async function makeBackup() {
  const state = await store.loadState();
  if (!state.keyset) throw new Error('この端末に保管庫がありません');
  const text = buildArchive({
    accountId: state.keyset.accountId,
    keyset: state.keyset,
    vault: state.vault,
    createdAt: now(),
  });
  return {
    text,
    filename: archiveFilename(state.keyset.accountId, state.vault, Date.now()),
    seq: state.vault ? state.vault.seq : null,
  };
}

/** バックアップを保存し終えたことを記録する（UI の警告を消す）。 */
export async function noteBackupSaved(seq) {
  await store.markBackedUp(seq, Date.now());
}

/** UI が「この端末が最後に見た版」を確認するため（古いファイルの確認ダイアログ用）。 */
export async function lastSeenOf() {
  return await store.getLastSeen();
}

export async function backupState() {
  return await store.getBackupState();
}

/**
 * バックアップファイルを取り込む。
 *
 * ★ 古い場合は **黙って上書きしない**。呼び出し側が確認を取ること。
 *
 * ── 破ってはいけない約束 ───────────────────────────────────────────────
 * @invariant 手元の状態を書き換える前に、鍵無しでできる検証を全部通す
 *   （保存してからでは元の状態が無い。ここが唯一の砦）
 * @test ★ 署名が合わないバックアップは取り込まない
 *
 * @invariant アカウントの同一性（signPublicKey）が違うファイルは取り込まない
 * @test ★ 別のアカウントの署名鍵を持つファイルは取り込まない
 *
 * @invariant 手元にもあるスロットの KEK 層（kdfSalt/encKemSeed/check）は byte 一致すること
 *   （ローテーションでは触らないと決めてあるので、違うなら改変されている）
 * @test ★ 封筒だけ差し替えたバックアップは取り込まない
 *
 * @invariant keyset と vault の世代が食い違うファイルは取り込まない
 * @test ★ 鍵の世代と保管庫の世代が食い違うバックアップは取り込まない
 *
 * @invariant 解錠経路が**増える**場合も、消える場合と同様に人間の確認を要求する
 *   （VRK を握った相手は正規手順で自分用スロットを足せる。暗号では検出できない）
 * @test ★ 知らない解錠経路が増えるバックアップは、確認なしに取り込まない
 *
 * @invariant 取り込んだ直後は「未バックアップ」にする（どのファイルとも一致しないため）
 * @test ★ 取り込んだ直後は「未バックアップ」になる
 *
 * @param {string} text ファイルの中身
 * @param {boolean} force 古くても取り込む
 * @returns {Promise<{applied: boolean, older: boolean, incoming: Object, current: Object|null}>}
 */
export async function importBackup(text, force = false) {
  const inc = parseArchive(text);
  const state = await store.loadState();

  const curId = state.keyset ? state.keyset.accountId : null;
  if (curId && curId !== inc.accountId) {
    throw new ArchiveError(
      'この端末の保管庫とは別のアカウントのバックアップです。' +
        '取り込むと今の保管庫が置き換わります。先に今の保管庫をバックアップしてください。',
      'other_account',
    );
  }

  // ★ 中身の入っていないファイルで、手元の保管庫を消させない。
  //   バックアップから `"vault": null` の2行を消すだけで作れてしまい（digest は
  //   任意項目で作り直せる）、強制取り込みすると saveState が保管庫レコードごと
  //   削除する。しかもその後の「この端末を追加」は空の保管庫に対して成功するので、
  //   巻き戻し用の控えも発動しない（監査で実測）。
  if (!inc.vault && state.vault) {
    throw new ArchiveError(
      'このバックアップには保管庫の中身が入っていません（解錠経路だけのファイルです）。' +
        '取り込むとこの端末の中身が消えるため、中止しました。',
      'no_vault',
    );
  }

  const incSeq = inc.vault ? inc.vault.seq : 0;
  const incEpoch = inc.vault ? inc.vault.keyEpoch : 0;
  const seen = state.lastSeen;
  const older = !!seen && (incEpoch < seen.keyEpoch || (incEpoch === seen.keyEpoch && incSeq < seen.seq));

  // ★ 同じ番号の**別系統**（フォーク）。2台が同じ版から分岐して両方 seq を +1 すると起きる。
  //   署名も世代も KEK 層も正しいので他の検査には掛からず、取り込むと
  //   こちら側の変更が警告ゼロで消える（監査で実測）。古いファイルと同じ扱いで止める。
  //   （1行に収めてあるのは、この行を消すだけで検出が消える＝退行防止テストが
  //     「この行が無いと守れない」ことを機械で示せるようにするため）
  const forked = !!seen?.tag && !!inc.vault && incSeq === seen.seq && incEpoch === seen.keyEpoch && vaultTag(inc.vault) !== seen.tag;

  // ★ 「古いか」を seq だけで見ていると、解錠経路の消失を見逃す。
  //   パスキーの追加（addPasskey / enrollThisDevice）は **seq を進めない**ので、
  //   その前に取ったバックアップは「古くない」と判定されて素通りし、
  //   後から足した予備のハードウェアキーのスロットが黙って消える。
  //   予備の鍵は「主鍵を失った時の保険」なのに、それが消えたことに気付けない。
  //   → 手元にあって取り込むと失われるスロットも、停止理由として扱う。
  const slotKey = slotKeyOf;
  const incKeys = new Set((inc.keyset.slots ?? []).map(slotKey));
  const lostSlots = (state.keyset?.slots ?? [])
    .filter((s) => !incKeys.has(slotKey(s)))
    .map((s) => ({ type: s.type, label: s.deviceLabel ?? null }));

  // ★ 「増える解錠経路」も止める理由になる（監査で検出）。
  //
  //   消える経路しか見ていなかったので、**知らないパスキーが1本増えているファイル**が
  //   無言で通っていた。保管庫の鍵を握った相手は、正規の手順どおり自分用のスロットを
  //   1個作って足すだけでよく、中身の辻褄は完全に合う（＝暗号では検出できない）。
  //   足されたスロットはローテーションを越えて生き残るので、パスキーを失効させても
  //   相手は残り続ける。ここで人間に見せて止めるのが唯一の砦。
  //
  //   同時に「失効させたはずのパスキーが、古いバックアップの復元で黙って復活する」
  //   問題も塞がる（同じ「増えた経路」として出る）。
  const curBySlot = new Map((state.keyset?.slots ?? []).map((s) => [slotKey(s), s]));
  const gainedSlots = state.keyset
    ? (inc.keyset.slots ?? [])
        .filter((s) => !curBySlot.has(slotKey(s)))
        .map((s) => ({ type: s.type, label: s.deviceLabel ?? null }))
    : [];

  // ★ 同じ経路なのに KEK 層の中身が違うもの。
  //
  //   `kdfSalt` / `encKemSeed` / `check` はローテーションでは触らないと決めてあるので、
  //   本来ここが変わるのは異常——だが「死んだスロットの置き換え」（＝この端末を
  //   登録し直した場合）は同じ (credId, deviceId) に**新しい kdfSalt** を振る。
  //   よって **硬いエラーにはしない**。拒否にすると、登録し直しの前に取った
  //   自分の正しいバックアップが以後ずっと「改竄されています」になり、
  //   force でも通らなくなる（監査で検出した退行）。
  //   署名は保管庫レコードにしか掛かっておらず封筒は誰も検証していないので、
  //   ここは「鍵を持たずに気づける唯一の場所」ではある。人に見せて判断させる。
  const changedSlots = state.keyset
    ? (inc.keyset.slots ?? [])
        .filter((s) => {
          const cur = curBySlot.get(slotKey(s));
          return cur && ['kdfSalt', 'encKemSeed', 'check'].some((f) => s[f] !== cur[f]);
        })
        .map((s) => ({ type: s.type, label: s.deviceLabel ?? null }))
    : [];

  if ((older || forked || lostSlots.length > 0 || gainedSlots.length > 0 || changedSlots.length > 0) && !force) {
    return {
      applied: false,
      forked,
      changedSlots,
      older,
      lostSlots,
      gainedSlots,
      incoming: { seq: incSeq, keyEpoch: incEpoch },
      current: seen,
    };
  }

  // ★ コミットする前に、鍵を持たない状態でできる検証を全部やる。
  //   ここを飛ばすと、封筒がでたらめなファイルでも「取り込み成功」になり、
  //   手元の唯一の保管庫が壊れる（監査で実測）。復元は暗号が判定する——では遅い。
  //   保存してからでは元の状態が既に無い。
  if (state.keyset) {
    // 署名鍵はローテーションを越えて不変＝アカウントの同一性そのもの。
    if (state.keyset.signPublicKey !== inc.keyset.signPublicKey) {
      throw new ArchiveError(
        'このバックアップは、この端末の保管庫と同じアカウントの署名鍵を持っていません。' +
          '取り込むと今の保管庫が壊れます。',
        'signkey_mismatch',
      );
    }
  }
  if (inc.vault) {
    const ok = verifyVaultRecord({
      accountId: fromB64url(inc.accountId),
      signPublicKey: fromB64url(inc.keyset.signPublicKey),
      record: inc.vault,
    });
    if (!ok) {
      throw new ArchiveError(
        'このバックアップの署名が検証できません（壊れているか、改変されています）。取り込みを中止しました。',
        'bad_signature',
      );
    }
    // keyset と vault の世代が食い違うファイルを入れない。
    // 両方が本物でも、別々の世代を継ぎ合わせると開かない保管庫ができあがる。
    if (inc.vault.keyEpoch !== inc.keyset.keyEpoch) {
      throw new ArchiveError(
        'このバックアップは、鍵の世代と保管庫の世代が食い違っています（継ぎ合わされた可能性があります）。',
        'epoch_mismatch',
      );
    }
  }

  await store.saveState({
    keyset: inc.keyset,
    vault: inc.vault,
    // ★ 取り込んだ直後の状態は「どのファイルとも一致しない」＝未バックアップ。
    //   以前は markDirty:false のままで、古いファイルを取り込んだ後も
    //   緑の「バックアップ済み」が出続けていた（監査で検出）。
    markDirty: true,
    // 承知のうえで古い版を適用した時だけ、巻き戻し検出の基準線を張り直す。
    resetSeen: force && older,
  });
  await session.lock(); // 取り込んだら必ずロックし直す（古い鍵を持ち越さない）
  return {
    applied: true,
    older,
    forked,
    changedSlots,
    lostSlots,
    gainedSlots,
    incoming: { seq: incSeq, keyEpoch: incEpoch },
    current: seen,
  };
}

// ---------------------------------------------------------------------------
// パスキー／端末の追加
// ---------------------------------------------------------------------------

export async function addPasskey(label = 'passkey') {
  const s = await session.getUnlocked();
  if (!s) throw new Error('locked');

  const exclude = [...new Set(s.keyset.slots.filter((x) => x.type === SLOT_PASSKEY).map((x) => x.credId))];
  const { credentialId, prf } = await createPasskeyWithPrf(s.accountId, label, exclude);

  const deviceSecret = await deviceSecretForNewSlot();
  const deviceId = await getDeviceId();
  const slot = addPasskeySlot({
    vrk: s.vrk,
    accountId: s.accountId,
    keyEpoch: s.keyset.keyEpoch,
    prfOutput: prf,
    deviceSecret,
    credId: credentialId,
    deviceId,
    deviceLabel: label,
    now: now(),
  });

  const keyset = { ...s.keyset, slots: [...s.keyset.slots, slot] };
  await store.saveState({ keyset, vault: s.vaultRecord ?? undefined });
  await session.setUnlocked({ ...s, keyset });
  clean(prf);
  return { credentialId, slots: keyset.slots.length };
}

/**
 * この端末を既存アカウントに登録する（別端末でバックアップを作り、ここへ持ってきた場合）。
 * 復旧キーで一度だけ開いて、この端末のパスキー封筒を足す。
 */
export async function enrollThisDevice(recoveryKeyText, label = 'this device', { confirmCreateNew } = {}) {
  const state = await store.loadState();
  if (!state.keyset) throw new Error('先にバックアップファイルを取り込んでください');

  const keyset = state.keyset;
  const accountId = fromB64url(keyset.accountId);
  const recoveryKey = decodeRecoveryKey(recoveryKeyText);

  const rslot = keyset.slots.find((x) => x.type === SLOT_RECOVERY);
  if (!rslot) throw new Error('このバックアップには復旧用の封筒がありません');
  const kek = kekForRecoverySlot(recoveryKey, rslot, accountId);
  if (!checkSlot(accountId, rslot, kek)) {
    clean(kek, recoveryKey);
    throw new Error('復旧キーが違います');
  }
  const vrk = openSlot(accountId, rslot, kek);
  clean(kek);

  const { seed: signSeed, publicKey: signPub } = unwrapSignSeed(accountId, vrk, keyset);

  // この端末の封筒を足す。
  //
  // ★ まず「既にあるパスキーをこの端末で出せるか」を試す。
  //   これが本命の経路で、UI が案内している「同期パスキーを別のPCで初めて使う」
  //   ケースそのもの。以前は既存 credential を excludeCredentials に入れて
  //   **新規作成しかしていなかった**ため、同期パスキーを持つ提供者
  //   （Google パスワード マネージャー等）が InvalidStateError で拒否し、
  //   案内どおりに操作した利用者が必ず詰まっていた（監査で検出）。
  //   スロットは (credId, deviceId) で分かれるので、同じ credential でも
  //   別端末なら別スロットになる＝再利用して問題ない。
  const existing = [...new Set(keyset.slots.filter((x) => x.type === SLOT_PASSKEY).map((x) => x.credId))];
  let credentialId;
  let prf;
  try {
    ({ credentialId, prf } = await assertWithPrf(existing));
    // ★ 返ってきた credential が本当に登録済みのものか確かめる。
    //   allowCredentials を尊重しない提供者が別の credential を返した場合、
    //   確認しないと「身に覚えのないパスキーが解錠経路として登録される」。
    //   解錠側は vaultclient.js の unlock() で同じ検査をしている。
    if (!existing.includes(credentialId)) {
      throw new PasskeyError('登録済みでないパスキーが返されました', 'unknown_credential');
    }
  } catch (e) {
    if (!(e instanceof PasskeyError)) throw e;
    // ★ 「ユーザーが取り消した」と「この端末にパスキーが無い」は **区別できない**。
    //   WebAuthn は credential の存在を漏らさないため、どちらも NotAllowedError で返る。
    //   ここで黙って createPasskeyWithPrf に落ちると、Escape を押しただけで
    //   新しい常駐パスキーが作られる。ハードウェアキーの常駐スロットは有限で、
    //   WebAuthn に削除 API は無い＝押し間違いが不可逆に効く（監査で検出）。
    //   なので呼び出し側に確認させる。確認手段が無ければ作らない（安全側）。
    if (typeof confirmCreateNew !== 'function' || !(await confirmCreateNew(e))) throw e;
    ({ credentialId, prf } = await createPasskeyWithPrf(accountId, label, existing));
  }

  const deviceSecret = await deviceSecretForNewSlot();
  const deviceId = await getDeviceId();

  // 同じ (credential, 端末) のスロットが既にある場合。
  //
  // ★ ここを「常に拒否」にしてはいけない（監査で検出した閉ループ）。
  //   ブラウザの閲覧データ削除で IndexedDB だけが消えると、端末秘密は
  //   作り直されるのに deviceId は storage.local に残る。すると
  //   「レコードは在るが、いまの端末秘密では**開けない**」死んだスロットが残り、
  //   単純な重複判定だと必ずここで撥ねられる。
  //   その時のエラー文は「この端末を追加してください」と案内しているので、
  //   復旧キットを両方持っている人が永久に同じ画面を往復することになる。
  //
  //   なので「実際に開けるか」で判定する。開けるなら本当に登録済み（拒否）。
  //   開けないなら死骸なので**置き換える**（同時に亡霊スロットの掃除にもなる）。
  const sameId = keyset.slots.filter(
    (x) => x.type === SLOT_PASSKEY && x.credId === credentialId && x.deviceId === deviceId,
  );
  const liveDup = sameId.some((x) => {
    const kek = kekForPasskeySlot(prf, deviceSecret, x, accountId);
    try {
      return checkSlot(accountId, x, kek);
    } catch {
      // ★ 壊れたレコード（base64url でない check 等）だと checkSlot は例外を投げる。
      //   ここで外へ逃がすと登録そのものが中断し、この関数が塞いだはずの
      //   「案内どおり操作しても永久に進めない」状態が再発する（監査で検出）。
      //   開けないのだから死骸として扱えばよい。
      return false;
    } finally {
      clean(kek);
    }
  });
  if (liveDup) {
    // ★ ここを「エラー」にしてはいけない（監査で検出した退行）。
    //
    //   UI からバックアップを取り込む唯一の経路は「復元 →この端末を追加」で、
    //   取り込みの直後に必ずこの関数が走る。すると **既に登録済みの端末**では
    //   毎回ここで throw し、直前の取り込みが巻き戻される＝
    //   **自分の端末Bで足した項目を、自分の端末Aへ持って来られない**。
    //   サーバレスでバックアップファイルが唯一の同期手段なのに、同期が不可能になる。
    //
    //   実態は「もう登録されている」＝**やることが無い**のであって、失敗ではない。
    //   取り込んだ中身をそのまま開いて返す。
    clean(prf, recoveryKey);
    const opened = state.vault
      ? openVault({ accountId, vrk, signPublicKey: signPub, record: state.vault, lastSeen: state.lastSeen })
      : { items: [], meta: {} };
    await session.setUnlocked({ vrk, accountId, signSeed, keyset, vaultRecord: state.vault });
    return { items: opened.items, meta: opened.meta, seq: state.vault ? state.vault.seq : null };
  }
  const deadIds = new Set(sameId.map((x) => x.encKemSeed));
  const slot = addPasskeySlot({
    vrk,
    accountId,
    keyEpoch: keyset.keyEpoch,
    prfOutput: prf,
    deviceSecret,
    credId: credentialId,
    deviceId,
    deviceLabel: label,
    now: now(),
  });

  // ★ 保存より先に中身を開く。
  //   先に保存してしまうと、openVault が落ちた（巻き戻し・署名不一致）時に
  //   「登録も解錠も済んでいるのに画面はエラー」という食い違った状態が残る。
  const opened = state.vault
    ? openVault({ accountId, vrk, signPublicKey: signPub, record: state.vault, lastSeen: state.lastSeen })
    : { items: [], meta: {} };

  // 死骸スロットは落として新しいものに差し替える（増やさない）
  const kept = keyset.slots.filter((x) => !deadIds.has(x.encKemSeed));
  const next = { ...keyset, slots: [...kept, slot] };
  await store.saveState({ keyset: next, vault: state.vault ?? undefined });
  await session.setUnlocked({ vrk, accountId, signSeed, keyset: next, vaultRecord: state.vault });

  clean(prf, recoveryKey);
  return { items: opened.items, meta: opened.meta, seq: state.vault ? state.vault.seq : null };
}

// ---------------------------------------------------------------------------
// 失効・復旧キットの作り直し（どちらも VRK ローテーションを伴う）
// ---------------------------------------------------------------------------

/**
 * この失効を行うと、**この端末で開いた実績のあるパスキーが1本も残らなくなるか**を調べる。
 *
 * ★ なぜレコード数では足りないか
 *   `assertUnlockInvariant` も UI も数えているのはレコードの数で、開けるかは見ていない
 *   （他端末のスロットを開く鍵は手元に無いので原理的に判定できない）。
 *   そのため、ブラウザのデータを消した端末や OS からパスキーを削除した端末の
 *   **死んだレコード**が残っていると、「経路は2つある」と表示したまま
 *   唯一生きているパスキーを失効できてしまう（監査で検出）。
 *   手元で確実に言えるのは「このスロットは実際に開いた」だけなので、それで警告する。
 *   他端末に生きた鍵がある可能性は否定できないので、**拒否ではなく確認**にする。
 *
 * @returns {Promise<{losingAllOpened: boolean, remaining: number}>}
 */
export async function revokePreflight(predicate) {
  const state = await store.loadState();
  const slots = state.keyset?.slots ?? [];
  const opened = new Set(await store.openedSlots());
  const kept = slots.filter((s) => s.type === SLOT_PASSKEY && !predicate(s));
  return {
    losingAllOpened: opened.size > 0 && !kept.some((s) => opened.has(slotKeyOf(s))),
    remaining: kept.length,
  };
}

export async function revokeSlot(predicate) {
  const r = await rotateAndReplace({ keepSlot: (slot) => !predicate(slot) });
  return { slots: r.slots, seq: r.seq };
}

/**
 * 復旧キットを作り直す。
 * ★ 必ず VRK ローテーションを伴わせる。
 *   スロットのレコードを差し替えるだけでは、**古い紙が今の保管庫を開けたまま**になる
 *   （古いバックアップファイルの中に、古い復旧封筒がそのまま残っているため）。
 */
export async function reissueRecoveryKit(label = 'vault', lang = 'ja') {
  let fresh = null;
  const r = await rotateAndReplace({
    keepSlot: (slot) => slot.type !== SLOT_RECOVERY,
    addSlots: ({ vrk, accountId, keyEpoch }) => {
      fresh = newRecoverySlot({ vrk, accountId, keyEpoch, now: now() });
      return [fresh.slot];
    },
  });
  const keyText = encodeRecoveryKey(fresh.recoveryKey);
  const kitText = recoveryKitText({
    accountLabel: label,
    accountId: r.accountIdB64,
    createdAt: now(),
    keyText,
    lang,
  });
  clean(fresh.recoveryKey, fresh.recoveryAuth);
  return { kitText, keyText, seq: r.seq };
}

/**
 * VRK をローテーションし、keyset と再暗号化した保管庫を **同時に**保存する。
 * localstore.saveState が1トランザクションで書くので、
 * 「新しい鍵で古い暗号文」という状態は作れない。
 */
async function rotateAndReplace({ keepSlot, addSlots }) {
  const s = await session.getUnlocked();
  if (!s) throw new Error('locked');

  const accountIdB64 = toB64url(s.accountId);
  const signPub = signPublicKeyFromSeed(s.signSeed);
  const lastSeen = await store.getLastSeen();

  const rotated = rotateVrk({
    vrk: s.vrk,
    accountId: s.accountId,
    keyset: s.keyset,
    keepSlot,
    addSlots: addSlots ?? undefined,
  });

  let vault = s.vaultRecord ?? null;
  if (s.vaultRecord) {
    vault = reencryptVault({
      accountId: s.accountId,
      oldVrk: s.vrk,
      newVrk: rotated.vrk,
      signSeed: s.signSeed,
      oldKeyEpoch: s.keyset.keyEpoch,
      newKeyEpoch: rotated.keyset.keyEpoch,
      record: s.vaultRecord,
      signPublicKey: signPub,
      lastSeen,
    });
  }

  await store.saveState({ keyset: rotated.keyset, vault: vault ?? undefined });
  await session.setUnlocked({ ...s, vrk: rotated.vrk, keyset: rotated.keyset, vaultRecord: vault });
  return { slots: rotated.keyset.slots.length, accountIdB64, seq: vault ? vault.seq : null };
}

// ---------------------------------------------------------------------------
// 復旧（パスキーを全部失った状態）
// ---------------------------------------------------------------------------

/**
 * この端末に保管庫が残っているか（＝バックアップファイル無しで復旧できるか）。
 * UI はこれを見て「この端末のデータで復旧」を出す。
 */
export async function canRecoverLocally() {
  const state = await store.loadState();
  return !!(state.keyset && state.keyset.slots?.some((s) => s.type === SLOT_RECOVERY));
}

/**
 * **この端末に残っているデータ**と復旧キーだけで復元する。
 *
 * ★ なぜ要るか
 *   「パスキーを全部失った」だけで、拡張のストレージは無事、という状況は普通にある
 *   （OS のパスキー一覧を整理してしまった等）。
 *   その場合、この端末の keyset には復旧封筒がそのまま入っているので
 *   **バックアップファイルは要らない**。
 *   にもかかわらずファイルを要求すると、手元の（古いかもしれない）バックアップを
 *   使わせることになり、最新の変更を捨てさせてしまう。
 */
export async function recoverLocal(recoveryKeyText, label = 'recovered', lang = 'ja') {
  const state = await store.loadState();
  if (!state.keyset) throw new Error('この端末に保管庫がありません');
  return await recoverFrom({
    accountIdB64: state.keyset.accountId,
    keyset: state.keyset,
    vault: state.vault,
    recoveryKeyText,
    label,
    lang,
    // 自分自身のデータなので巻き戻しではない
    lastSeen: null,
  });
}

/**
 * バックアップファイル ＋ 復旧キー から復元する。
 *
 * ★ サーバレスでは **バックアップファイルが必須**（この端末のデータも失った場合）。
 *   復旧キーは「封筒を開ける道具」であって「中身」ではないため、
 *   キーだけでは何も戻せない。これはサーバ版との一番大きな違い。
 *
 * @param {string} archiveText バックアップファイルの中身
 * @param {string} recoveryKeyText 紙に印刷された復旧キー
 * @param {boolean} allowOlder この端末の記録より古いファイルでも進めるか
 */
export async function recover(archiveText, recoveryKeyText, label = 'recovered', lang = 'ja', allowOlder = false) {
  const inc = parseArchive(archiveText);
  return await recoverFrom({
    accountIdB64: inc.accountId,
    keyset: inc.keyset,
    vault: inc.vault,
    recoveryKeyText,
    label,
    lang,
    lastSeen: allowOlder ? null : await store.getLastSeen(),
  });
}

async function recoverFrom({ accountIdB64, keyset: srcKeyset, vault: srcVault, recoveryKeyText, label, lang, lastSeen }) {
  const accountId = fromB64url(accountIdB64);
  const recoveryKey = decodeRecoveryKey(recoveryKeyText);

  // ① 復旧スロットを開いて VRK を取り出す
  const rslot = srcKeyset.slots.find((x) => x.type === SLOT_RECOVERY);
  if (!rslot) throw new ArchiveError('復旧用の封筒がありません');
  const kek = kekForRecoverySlot(recoveryKey, rslot, accountId);
  if (!checkSlot(accountId, rslot, kek)) {
    clean(kek, recoveryKey);
    throw new Error('復旧キーが違います（バックアップと紙の組み合わせが合っていない可能性もあります）');
  }
  const oldVrk = openSlot(accountId, rslot, kek);
  clean(kek);
  const { seed: signSeed, publicKey: signPub } = unwrapSignSeed(accountId, oldVrk, srcKeyset);

  // ② 中身を取り出す（パスキーを作る前に。ここで落ちるなら何も壊さずに終わる）
  let items = [];
  let meta = {};
  if (srcVault) {
    const opened = openVault({
      accountId,
      vrk: oldVrk,
      signPublicKey: signPub,
      record: srcVault,
      lastSeen,
    });
    items = opened.items;
    meta = opened.meta;
  }
  const inc = { accountId: accountIdB64, keyset: srcKeyset, vault: srcVault };

  // ③ 新しいパスキーを作る（PRF が取れなければ何も保存しない）
  const { credentialId, prf } = await createPasskeyWithPrf(accountId, label);
  const deviceSecret = await deviceSecretForNewSlot();
  const deviceId = await getDeviceId();

  // ④ 「古い鍵を全部落とす」と「新しい鍵を足す」を1回の rotateVrk にまとめる。
  //   分けると途中で解錠経路が1個だけになり、不変条件に弾かれて復旧できなくなる。
  let fresh = null;
  const rotated = rotateVrk({
    vrk: oldVrk,
    accountId,
    keyset: inc.keyset,
    keepSlot: () => false, // 失ったパスキーも、いま使った古い復旧キットも落とす
    addSlots: ({ vrk, keyEpoch }) => {
      const passkeySlot = addPasskeySlot({
        vrk,
        accountId,
        keyEpoch,
        prfOutput: prf,
        deviceSecret,
        credId: credentialId,
        deviceId,
        deviceLabel: label,
        now: now(),
      });
      fresh = newRecoverySlot({ vrk, accountId, keyEpoch, now: now() });
      return [passkeySlot, fresh.slot];
    },
  });

  // ⑤ 新しい VRK で保管庫を作り直す
  const vault = sealVault({
    accountId,
    vrk: rotated.vrk,
    signSeed,
    keyEpoch: rotated.keyset.keyEpoch,
    seq: (inc.vault ? inc.vault.seq : 0) + 1,
    items,
    meta,
  });

  // ★ 完全復旧は「ここから新しい歴史が始まる」操作なので、巻き戻し検出の基準線も張り直す。
  //   これを付け忘れると、この端末が見た版より古いファイルから復旧した瞬間に
  //   **いま自分で書いたレコードが基準線より下**になり、以後の openVault が
  //   永久に RollbackError で落ちる＝復旧したのに二度と開けない（監査で検出）。
  //   利用者は既に「古いファイルで復旧する」と明示的に確認している。
  await store.saveState({ keyset: rotated.keyset, vault, resetSeen: true });
  await session.setUnlocked({
    vrk: rotated.vrk,
    accountId,
    signSeed,
    keyset: rotated.keyset,
    vaultRecord: vault,
  });

  const keyText = encodeRecoveryKey(fresh.recoveryKey);
  const kitText = recoveryKitText({
    accountLabel: label,
    accountId: inc.accountId,
    createdAt: now(),
    keyText,
    lang,
  });
  const archive = buildArchive({ accountId: inc.accountId, keyset: rotated.keyset, vault, createdAt: now() });
  clean(oldVrk, prf, recoveryKey, fresh.recoveryKey);
  return {
    items,
    meta,
    seq: vault.seq,
    kitText,
    keyText,
    archive,
    filename: archiveFilename(inc.accountId, vault, Date.now()),
  };
}

// ---------------------------------------------------------------------------
// この端末から消す
// ---------------------------------------------------------------------------

/**
 * ★ バックアップファイルと復旧キーが無ければ二度と戻せない。
 *   呼び出し側は明示的な確認を取ること。
 */
export async function wipeThisDevice() {
  await session.lock();
  await store.wipe();
  // ★ 端末の身元（deviceId と端末秘密）も一緒に捨てる。
  //   残すと、復元後の「この端末を追加」で **同じ (credId, deviceId) のスロットが
  //   まだ生きている** ため「既に登録されています」になり、案内どおりの経路が
  //   行き止まりになる（監査で検出）。消せば普通に新しいスロットとして登録できる。
  await forgetDevice();
}
