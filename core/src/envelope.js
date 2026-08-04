/**
 * ============================================================================
 * envelope.js — 鍵階層の【正典】
 * @canon 鍵階層・解錠スロット
 * ============================================================================
 * 「何が何を包んでいるか」はここだけが定義する。他所に鍵導出を書かない。
 *
 * ── 中心 ─────────────────────────────────────────────────────────────────
 *
 *   VRK (Vault Root Key) 32B CSPRNG。何からも導出しない。サーバに一度も送らない。
 *
 * ── 解錠スロット（unlock slot）───────────────────────────────────────────
 *
 *   スロット = 「この鍵素材でVRKが取り出せる」1経路。VRK を N 通りに包む。
 *   スロットは2種類:
 *     (A) パスキー型 : (credential × 端末) の組ごとに1つ
 *     (B) 復旧キット型: アカウントに1つ
 *   どちらも **同じレコード形状・同じコード経路**。KEK の作り方だけが違う。
 *   （復旧経路を特別扱いすると、そこにバグが集中する。ETH Zurich が Bitwarden で
 *     見つけた12件のうち3件は key escrow / account recovery のカテゴリ）
 *
 *   ┌ (A) パスキー型スロットの鍵の流れ ────────────────────────────────────┐
 *   │  PRF_i = WebAuthn PRF(cred, salt=PRF_SALT_V1)     32B  ※uv=1 必須     │
 *   │  DS_d  = 端末秘密 32B（この端末で生成・端末外に出ない・サーバに無い）  │
 *   │        ↓ HKDF-SHA-512(ikm = PRF_i‖DS_d, salt = slot.kdfSalt,          │
 *   │                       info = "…/kek-passkey|acct|credId|uv1")         │
 *   │  KEK_i 32B                                                            │
 *   │        ↓ AEAD 復号  slot.encKemSeed                                    │
 *   │  X-Wing 秘密鍵シード 32B                                               │
 *   │        ↓ X-Wing.Decap(slot.kemCt, seed)                                │
 *   │  ss 32B → HKDF → wrapKey → AEAD 復号 slot.encVrk                       │
 *   │  VRK                                                                   │
 *   └────────────────────────────────────────────────────────────────────────┘
 *
 * ── なぜ間に KEM を挟むのか（素朴に KEK で VRK を包まない理由）───────────
 *
 *   素朴案（KEK が直接 VRK を包む）だと、パスキーを1本失効させる時に
 *   「VRK を作り直して、残りの全パスキーで認証器を触って包み直す」必要がある。
 *   実際には誰もやらないので、失効はサーバのレコード削除だけになり
 *   ＝既に暗号文を持っている相手には無意味＝失効が形骸化する。
 *
 *   KEM を挟むと、各スロットの **公開鍵を VRK 由来鍵で包んでサーバに置ける**。
 *   解錠済みクライアントはそれを開いて全スロット分を Encap し直せるので、
 *   **認証器のタッチ 0 回で VRK ローテーションが完了する**。
 *   Bitwarden の RotateableKeySet と同じ発想。ただし Bitwarden の該当層は
 *   RSA-2048-OAEP-SHA1（Shor で破れる・SHA-1）なので、ここは X-Wing に置き換える。
 *
 *   結果として、ポスト量子暗号は「飾り」ではなく **VRK 配送の必須経路**になる。
 *
 * ── なぜ端末秘密（DS_d）を混ぜるのか ────────────────────────────────────
 *
 *   FIDO Credential Exchange Format (CXF, Proposed Standard 2025-08) は
 *   hmac-secret のシード（credWithUV / credWithoutUV）を **生の32Bで書き出す**
 *   仕様で、Apple は iOS 26 / macOS 26 で実装済み。しかも仕様は
 *   「取り込む側は追加の導出をしてはならない(MUST NOT)」と明記している。
 *   つまり **PRF値はハードウェアに束縛されていない**。iCloud / Google の
 *   アカウントを取られた時点で PRF は再現されうる。
 *   DS_d を AND 条件にすることで、パスキー提供者の侵害だけでは保管庫が開かない。
 *
 *   代償: 同じパスキーでも端末が変われば別スロットになる。
 *   → 逆に、同期パスキーの PRF 値が端末間で一致するかどうかという
 *     未解決問題（Apple のフォーラムに不一致の報告が複数ある）に依存しなくなる。
 *     検算値が合わなければ「新しい端末の登録」に分岐すればよい。
 *
 * ── 不変条件 ────────────────────────────────────────────────────────────
 *   1. スロットが2つ未満（うち復旧キット1つ必須）の状態で保管庫にデータを書かない
 *   2. KEK を使って何かを包む前に、必ず check を復号して KEK の正しさを確認する
 *      （iOS 18.0–18.3 の PRF 破損、Safari の hybrid 経路で別値が返る既知問題への防御）
 *   3. スロット削除は「VRK ローテーション」とセット。レコード削除だけでは失効しない
 * ============================================================================
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { KIND, CHECK_PLAINTEXT, KEY_LEN, INFO } from './format.js';
import { seal, open, tryOpen, DecryptError } from './aead.js';
import { derive, deriveSub, deriveKekPasskey, deriveKekRecovery, deriveRecoveryAuth } from './kdf.js';
import * as pq from './pq.js';
import { randomBytes, toB64url, fromB64url, u8, clean, timingSafeEqual } from './bytes.js';

export const SLOT_PASSKEY = 'passkey';
export const SLOT_RECOVERY = 'recovery';

/** スロットの objectId（AAD 用 16B）。credential と端末に決定的に紐づける。 */
export function slotObjectId(slot) {
  const label =
    slot.type === SLOT_RECOVERY
      ? 'slot:recovery'
      : `slot:passkey|${slot.credId}|${slot.deviceId}`;
  return sha256(u8(label)).subarray(0, 16);
}

/**
 * スロット内には性質の違う2つの層がある。AAD の作り方を分ける。
 *
 *  KEK層  (encKemSeed / check)  … KEK で暗号化。KEK は PRF と端末秘密からしか作れない。
 *         → VRK ローテーション時に包み直せない（認証器が必要になってしまう）。
 *         → よって **keyEpoch を AAD に含めない**。
 *         これは安全性の損失にならない: この層の暗号文は slotObjectId（credential ＋ 端末）
 *         と kind で縛られており、旧世代のこの層を再生されても、得られるのは
 *         「その世代の VRK」＝サーバが元から履歴として持っているものと同じ。
 *         世代の巻き戻しは VRK層の keyEpoch とマニフェストの seq で検出する。
 *
 *  VRK層  (encKemPub / encVrk)  … VRK 由来鍵と KEM 共有秘密で暗号化。
 *         → 解錠済みクライアントだけで包み直せる。**keyEpoch を AAD に含める**。
 */
function slotCtxKek(accountId, slot, kind) {
  return { kind, accountId, objectId: slotObjectId(slot), objectVersion: 0, keyEpoch: 0 };
}

function slotCtxVrk(accountId, slot, kind) {
  return { kind, accountId, objectId: slotObjectId(slot), objectVersion: 0, keyEpoch: slot.keyEpoch };
}

// ---------------------------------------------------------------------------
// VRK 由来の副鍵
// ---------------------------------------------------------------------------

export function subKeys(vrk, accountId) {
  return {
    itemWrap: deriveSub(vrk, accountId, INFO.ITEM_WRAP),
    manifestMac: deriveSub(vrk, accountId, INFO.MANIFEST_MAC, 64),
    blob: deriveSub(vrk, accountId, INFO.BLOB),
    kemPubWrap: deriveSub(vrk, accountId, INFO.KEM_PUB_WRAP),
    signSeedWrap: deriveSub(vrk, accountId, INFO.SIGN_SEED_WRAP),
  };
}

/** KEM 共有秘密 → VRK を包む鍵。共有秘密をそのまま鍵にしない。 */
function wrapKeyFromShared(sharedSecret, accountId) {
  return derive(sharedSecret, accountId, INFO.KEM_TO_WRAP, KEY_LEN);
}

// ---------------------------------------------------------------------------
// スロットの作成
// ---------------------------------------------------------------------------

/**
 * KEK を受け取ってスロットを1つ作る。VRK を包む本体。
 * KEK の作り方（パスキー由来 / 復旧キー由来）はここでは問わない＝経路を1本にする。
 *
 * @param {Object} p
 * @param {Uint8Array} p.vrk 32B
 * @param {Uint8Array} p.accountId 32B
 * @param {Uint8Array} p.kek 32B
 * @param {Uint8Array} p.kemPubWrapKey VRK 由来（subKeys().kemPubWrap）
 * @param {Object} p.slotMeta { type, credId?, deviceId?, deviceLabel?, kdfSalt, keyEpoch }
 * @returns {Object} サーバに保存するスロットレコード（バイト列は base64url）
 */
export function createSlot({ vrk, accountId, kek, kemPubWrapKey, slotMeta }) {
  const kp = pq.kemKeygen();
  const { cipherText, sharedSecret } = pq.kemEncapsulate(kp.publicKey);
  const wrapKey = wrapKeyFromShared(sharedSecret, accountId);

  const rec = {
    v: 1,
    type: slotMeta.type,
    credId: slotMeta.credId ?? null,
    deviceId: slotMeta.deviceId ?? null,
    deviceLabel: slotMeta.deviceLabel ?? null,
    kdfSalt: toB64url(slotMeta.kdfSalt),
    keyEpoch: slotMeta.keyEpoch,
    createdAt: slotMeta.createdAt ?? null,
    encKemSeed: null,
    check: null,
    encKemPub: null,
    kemCt: toB64url(cipherText),
    encVrk: null,
  };

  rec.encKemSeed = toB64url(seal(kek, kp.seed, slotCtxKek(accountId, rec, KIND.KEM_SEED)));
  rec.check = toB64url(seal(kek, CHECK_PLAINTEXT, slotCtxKek(accountId, rec, KIND.CHECK)));
  rec.encKemPub = toB64url(seal(kemPubWrapKey, kp.publicKey, slotCtxVrk(accountId, rec, KIND.KEM_PUB)));
  rec.encVrk = toB64url(seal(wrapKey, vrk, slotCtxVrk(accountId, rec, KIND.ENVELOPE)));

  clean(sharedSecret, wrapKey, kp.seed, kp.secretKey);
  return rec;
}

// ---------------------------------------------------------------------------
// スロットの解錠
// ---------------------------------------------------------------------------

/** KEK が正しいか（＝この端末・この認証器で開けるか）だけを判定する。 */
export function checkSlot(accountId, slot, kek) {
  const got = tryOpen(kek, fromB64url(slot.check), slotCtxKek(accountId, slot, KIND.CHECK));
  return got !== null && timingSafeEqual(got, CHECK_PLAINTEXT);
}

/**
 * スロットを開いて VRK を取り出す。
 * @throws {DecryptError} KEK が違う・改竄・別文脈の暗号文
 */
/**
 * このスロットに保存されている KEM 公開鍵が、いま手元にあるシードのものかを確かめる。
 *
 * ★ なぜ要るか（監査で再現済みの穴への検出手段）
 *   `encKemSeed`(KEK層) と `encKemPub`(VRK層) は別々に置かれていて、両者を結び付ける
 *   値が無い。`rotateVrk` は `encKemPub` を無検証で信じて新しい VRK を封入するので、
 *   VRK を握った相手が生き残るスロットの `encKemPub` を自分の公開鍵に差し替えると、
 *   **失効させた次のローテーションで新しい VRK がその相手に渡る**。
 *   そのスロットの正当な持ち主は開けなくなるが、他のパスキーは動き続けるので無症状。
 *
 * ★ 防げはしない。VRK を持つ相手は正規クライアントと同じことができ、
 *   `rotateVrk` は「認証器を触らずに回す」ために KEK を持たない＝回転時点で検証できない。
 *   ここでできるのは「持ち主が次に解錠した瞬間に**大声で気づく**」ことだけ。
 *   パスキーは毎日使うので実質すぐ気づく。復旧スロットは使う時まで気づけないが、
 *   少なくとも「復旧キーが違います」ではなく「改竄されています」と正しく出せる。
 *
 * ★ 形式は変えない。`pq.kemKeygen(seed)` は決定的なので、シードから公開鍵を作り直して
 *   突き合わせるだけでよい（実測で確認済み）。既存の保管庫はそのまま開く。
 *
 * 注意: 「スロットを**増やす**」変種はこれでは止まらない（攻撃者は seed も pub も
 *   自分で正しく作れる）。そちらは取り込み時に「増えたスロット」を報告して止める。
 */
function assertKemPubMatchesSeed(accountId, slot, seed, vrk) {
  if (typeof slot.encKemPub !== 'string' || !slot.encKemPub) {
    throw new SlotTamperError('この解錠スロットに KEM 公開鍵がありません（改変された可能性があります）');
  }
  const kemPubWrap = deriveSub(vrk, accountId, INFO.KEM_PUB_WRAP);
  let mine = null;
  try {
    const storedPub = open(kemPubWrap, fromB64url(slot.encKemPub), slotCtxVrk(accountId, slot, KIND.KEM_PUB));
    mine = pq.kemKeygen(seed).publicKey;
    if (!timingSafeEqual(storedPub, mine)) {
      throw new SlotTamperError(
        'この解錠スロットの KEM 公開鍵が、あなたの鍵と一致しません。' +
          '保管庫の鍵を握った第三者に差し替えられた可能性があります。' +
          '**パスキーの失効ではなく「完全復旧」**（鍵一式の作り直し）を行ってください。',
      );
    }
  } finally {
    clean(kemPubWrap);
  }
}

/** スロットの KEM 公開鍵が持ち主のものと食い違う＝差し替えの疑い。 */
export class SlotTamperError extends Error {
  constructor(message) {
    super(message);
    this.name = 'SlotTamperError';
    this.code = 'slot_tampered';
  }
}

/**
 * ── 破ってはいけない約束 ───────────────────────────────────────────────
 * @invariant checkSlot を通す前に、KEK で何かを包んだり開いたりしない
 * @test スロットの入れ替え攻撃
 *
 * @invariant checkSlot が通ったのに封筒が開けない場合は「鍵違い」ではなく改竄として扱う
 *   （素の DecryptError にすると「復旧キーは合っているのに開かない」としか見えない）
 * @test ★ 宛先を差し替えられたスロットは、解錠時に専用エラーで止まる
 *
 * @invariant 保存されている KEM 公開鍵が、自分のシードから作れる公開鍵と一致すること
 *   （一致しないなら、VRK を握った第三者が宛先を差し替えている。次のローテーションで
 *    新しい VRK がその相手に渡るので、渡す前にここで止める）
 * @test ★ 宛先を差し替えられたスロットは、解錠時に専用エラーで止まる
 */
export function openSlot(accountId, slot, kek) {
  // 不変条件2: 何をする前にも必ず検算する。
  if (!checkSlot(accountId, slot, kek)) throw new DecryptError('slot check value mismatch');

  const seed = open(kek, fromB64url(slot.encKemSeed), slotCtxKek(accountId, slot, KIND.KEM_SEED));
  const shared = pq.kemDecapsulate(fromB64url(slot.kemCt), seed);
  const wrapKey = wrapKeyFromShared(shared, accountId);
  try {
    // ML-KEM は理論上ごく稀に decapsulation が失敗する（ML-KEM-768 で 2^-164.8）。
    // その場合 implicit rejection で別の共有秘密が返り、ここの AEAD が落ちる。
    //
    // ★ ただし **再試行しても回復しない**。decapsulate は (ct, sk) に対して決定的なので、
    //   同じ入力なら永久に同じ失敗になる（以前ここに「もう一度試せば回復しうる」と
    //   書いていたのは誤り）。回復させたいなら rotateVrk で封入し直すしかない。
    let vrk;
    try {
      vrk = open(wrapKey, fromB64url(slot.encVrk), slotCtxVrk(accountId, slot, KIND.ENVELOPE));
      if (vrk.length !== KEY_LEN) throw new DecryptError();
    } catch (e) {
      if (!(e instanceof DecryptError)) throw e;
      // ★ ここに来た時点で checkSlot は通っている＝**KEK は正しい**。
      //   つまり「鍵が違う」ではありえない。正しい鍵なのに封筒が開かないのは、
      //   VRK 層（kemCt / encVrk）が自分の知らないところで作り直されたということ。
      //   典型は、VRK を握った相手がこのスロットの encKemPub を自分の公開鍵へ
      //   差し替えたあとにローテーションが走った場合（監査で再現済み）。
      //   ここを素の DecryptError のままにすると、利用者には
      //   「復旧キーは合っているはずなのに開かない」としか見えない。
      throw new SlotTamperError(
        'この解錠スロットは、鍵は正しいのに中身が開けません。' +
          '保管庫の鍵を握った第三者に宛先を差し替えられた可能性があります' +
          '（バックアップファイルの破損でも起こります）。' +
          'ほかのバックアップを試し、開けたら**完全復旧**で鍵一式を作り直してください。',
      );
    }

    // ★ VRK が取れて初めて encKemPub を開ける（VRK 由来鍵で包まれているため）。
    //   ここで「保存されている宛先＝自分の宛先」を確かめる。詳細は関数の説明。
    //   差し替えは**ローテーションが走る前**にこれで捕まる＝新しい VRK を渡す前に止まる。
    try {
      assertKemPubMatchesSeed(accountId, slot, seed, vrk);
    } catch (e) {
      clean(vrk);
      throw e;
    }
    return vrk;
  } finally {
    clean(seed, shared, wrapKey);
  }
}

// ---------------------------------------------------------------------------
// KEK の作り方（2種類だけ）
// ---------------------------------------------------------------------------

/**
 * @param {Uint8Array} prfOutput 32B（uv=1 のセレモニーで得たもの）
 * @param {Uint8Array} deviceSecret 32B
 * @param {Object} slot
 * @param {Uint8Array} accountId
 */
export function kekForPasskeySlot(prfOutput, deviceSecret, slot, accountId) {
  return deriveKekPasskey(prfOutput, deviceSecret, fromB64url(slot.kdfSalt), accountId, slot.credId);
}

/**
 * @param {Uint8Array} recoveryKey 32B
 * @param {Object} slot
 * @param {Uint8Array} accountId
 */
export function kekForRecoverySlot(recoveryKey, slot, accountId) {
  return deriveKekRecovery(recoveryKey, fromB64url(slot.kdfSalt), accountId);
}

// ---------------------------------------------------------------------------
// アカウント新規作成
// ---------------------------------------------------------------------------

/**
 * 新しいアカウントの鍵一式を作る。
 * 呼び出し側は、返ってきた recoveryKey を **一度だけ** 画面に出し、
 * ユーザーが控えたことを確認したら破棄すること（どこにも保存しない）。
 *
 * @param {Object} p
 * @param {Uint8Array} p.prfOutput      1本目のパスキーの PRF 出力 32B
 * @param {Uint8Array} p.deviceSecret   この端末の秘密 32B
 * @param {string} p.credId             base64url
 * @param {string} p.deviceId           base64url
 * @param {string} [p.deviceLabel]
 * @param {number} [p.now]              エポック秒
 */
export function createAccount({ accountId: givenAccountId, prfOutput, deviceSecret, credId, deviceId, deviceLabel, now }) {
  // accountId は呼び出し側が先に決めていることがある（サーバへの予約と揃える必要があるため）
  if (givenAccountId !== undefined && (!(givenAccountId instanceof Uint8Array) || givenAccountId.length !== 32)) {
    throw new Error('createAccount: accountId must be 32 bytes');
  }
  const accountId = givenAccountId ?? randomBytes(32);
  const vrk = randomBytes(KEY_LEN);
  const recoveryKey = randomBytes(32);
  const keyEpoch = 1;
  const sub = subKeys(vrk, accountId);

  // アカウント署名鍵（マニフェスト署名・将来の共有相手への真正性）
  const signKp = pq.signKeygen();
  const encSignSeed = seal(sub.signSeedWrap, signKp.seed, {
    kind: KIND.SIGN_SEED,
    accountId,
    keyEpoch,
  });

  const passkeySalt = randomBytes(32);
  const passkeyKek = deriveKekPasskey(prfOutput, deviceSecret, passkeySalt, accountId, credId);
  const passkeySlot = createSlot({
    vrk,
    accountId,
    kek: passkeyKek,
    kemPubWrapKey: sub.kemPubWrap,
    slotMeta: {
      type: SLOT_PASSKEY,
      credId,
      deviceId,
      deviceLabel: deviceLabel ?? null,
      kdfSalt: passkeySalt,
      keyEpoch,
      createdAt: now ?? null,
    },
  });

  const recoverySalt = randomBytes(32);
  const recoveryKek = deriveKekRecovery(recoveryKey, recoverySalt, accountId);
  const recoverySlot = createSlot({
    vrk,
    accountId,
    kek: recoveryKek,
    kemPubWrapKey: sub.kemPubWrap,
    slotMeta: {
      type: SLOT_RECOVERY,
      kdfSalt: recoverySalt,
      keyEpoch,
      createdAt: now ?? null,
    },
  });

  // 署名鍵の副産物（ML-DSA 秘密鍵 4032B）を残さない。
  // seed は呼び出し側に返すので触らない＝Ed25519 側も触らない（同じバッファ）。
  pq.cleanSignKeys(signKp);
  clean(passkeyKek, recoveryKek);

  return {
    /** サーバに保存する公開レコード一式 */
    keyset: {
      v: 1,
      accountId: toB64url(accountId),
      keyEpoch,
      signPublicKey: toB64url(signKp.publicKey),
      encSignSeed: toB64url(encSignSeed),
      slots: [passkeySlot, recoverySlot],
    },
    /** 登録時にサーバへ渡す。サーバは SHA-256 したものだけを保存する。 */
    recoveryAuth: deriveRecoveryAuth(recoveryKey, accountId),
    /** クライアントのメモリにだけ置くもの */
    secrets: { accountId, vrk, recoveryKey, signSeed: signKp.seed },
  };
}

export { deriveRecoveryAuth };

// ---------------------------------------------------------------------------
// スロットの追加（解錠済みクライアントが行う）
// ---------------------------------------------------------------------------

/**
 * 既に VRK を持っている状態で、新しいパスキー/端末のスロットを足す。
 * ★2段階コミット: 呼び出し側は、このレコードがサーバに保存できて初めて
 *   credential を「登録済み」として扱うこと。途中で失敗したら credential を捨てる。
 *   （create() で PRF が返らない環境があるため、「credential はあるが復号できない孤児」
 *     を作らないことが重要）
 */
export function addPasskeySlot({ vrk, accountId, keyEpoch, prfOutput, deviceSecret, credId, deviceId, deviceLabel, now }) {
  const sub = subKeys(vrk, accountId);
  const kdfSalt = randomBytes(32);
  const kek = deriveKekPasskey(prfOutput, deviceSecret, kdfSalt, accountId, credId);
  const slot = createSlot({
    vrk,
    accountId,
    kek,
    kemPubWrapKey: sub.kemPubWrap,
    slotMeta: {
      type: SLOT_PASSKEY,
      credId,
      deviceId,
      deviceLabel: deviceLabel ?? null,
      kdfSalt,
      keyEpoch,
      createdAt: now ?? null,
    },
  });
  clean(kek);
  return slot;
}

/** 復旧キットを作り直す（紛失時・定期更新時）。旧スロットは呼び出し側が差し替える。 */
export function newRecoverySlot({ vrk, accountId, keyEpoch, now }) {
  const sub = subKeys(vrk, accountId);
  const recoveryKey = randomBytes(32);
  const kdfSalt = randomBytes(32);
  const kek = deriveKekRecovery(recoveryKey, kdfSalt, accountId);
  const slot = createSlot({
    vrk,
    accountId,
    kek,
    kemPubWrapKey: sub.kemPubWrap,
    slotMeta: { type: SLOT_RECOVERY, kdfSalt, keyEpoch, createdAt: now ?? null },
  });
  clean(kek);
  return { slot, recoveryKey, recoveryAuth: deriveRecoveryAuth(recoveryKey, accountId) };
}

// ---------------------------------------------------------------------------
// VRK ローテーション（認証器を一切触らない）
// ---------------------------------------------------------------------------

/**
 * 解錠経路の**レコード**の不変条件。**唯一の定義**。ここ以外に同じ判定を書かない。
 *
 *  1. 解錠経路のレコードは常に2つ以上
 *  2. そのうち少なくとも1つは復旧キット（オフラインの根）
 *  3. そのうち少なくとも1つはパスキー（日常の入口）
 *
 * ★ 検査するのは必ず **操作後の最終状態**。途中経過を検査してはいけない。
 *   復旧は「失った鍵を全部落としてから新しい鍵を足す」順になるため、
 *   途中で必ずスロットが1個になる。途中で弾くと **復旧が原理的に不可能**になる。
 *   （実際にこのバグを作り込み、復旧の統合テストで検出した）
 *
 * ★ ここが数えるのは「レコードがあるか」であって「**開けるか**」ではない。
 *   ここでは開けるかを判定できない——他の端末のスロットを開く鍵は手元に無いため。
 *   だから死んだレコード（その端末のデータを消した／OSからパスキーを削除した等）が
 *   残っていると、この検査も UI も「経路が2つある」と言ったまま、
 *   利用者は**唯一生きているパスキーを失効できてしまう**（監査で検出）。
 *   → 「この端末で実際に開いた実績」は localstore が覚えていて、
 *     失効の直前に vaultclient/UI がそちらで追加確認する。名前を records にしてあるのは
 *     ここに強い意味を期待させないため。
 */
export function assertUnlockInvariant(slots, where = 'operation') {
  if (!Array.isArray(slots) || slots.length < 2) {
    throw new Error(`${where}: refusing to leave fewer than 2 unlock slot records`);
  }
  if (!slots.some((s) => s.type === SLOT_RECOVERY)) {
    throw new Error(`${where}: refusing to leave the account without a recovery slot record`);
  }
  if (!slots.some((s) => s.type === SLOT_PASSKEY)) {
    throw new Error(`${where}: refusing to leave the account without a passkey slot record`);
  }
}

/**
 * VRK を作り直し、残す全スロットに対して包み直す。
 * 認証器のタッチは 0 回（各スロットの KEM 公開鍵が VRK 由来鍵で包まれているため）。
 *
 * 旧 VRK で暗号化された保管庫は、呼び出し側が新 VRK で再暗号化すること。
 *
 * @param {Object} p
 * @param {Uint8Array} p.vrk        現行 VRK
 * @param {Uint8Array} p.accountId
 * @param {Object} p.keyset         現行 keyset
 * @param {(slot:Object)=>boolean} [p.keepSlot]  残すスロットの判定
 * @param {(ctx:{vrk:Uint8Array,accountId:Uint8Array,keyEpoch:number,kemPubWrapKey:Uint8Array})=>Object[]} [p.addSlots]
 *        新しい VRK の下で作る追加スロット。**失効と追加を1回の操作にまとめる**ための口。
 *        復旧のように「全部落として作り直す」場合はここで新しいスロットを返す。
 * @returns {{keyset: Object, vrk: Uint8Array}}
 */
export function rotateVrk({ vrk, accountId, keyset, keepSlot, addSlots }) {
  const oldSub = subKeys(vrk, accountId);
  const newVrk = randomBytes(KEY_LEN);
  const newEpoch = keyset.keyEpoch + 1;
  const newSub = subKeys(newVrk, accountId);

  // 署名鍵は据え置く（アカウントの同一性を保つ）。包み直すだけ。
  const signSeed = open(oldSub.signSeedWrap, fromB64url(keyset.encSignSeed), {
    kind: KIND.SIGN_SEED,
    accountId,
    keyEpoch: keyset.keyEpoch,
  });
  const encSignSeed = seal(newSub.signSeedWrap, signSeed, {
    kind: KIND.SIGN_SEED,
    accountId,
    keyEpoch: newEpoch,
  });

  const keep = keepSlot ?? (() => true);
  const slots = [];
  for (const slot of keyset.slots) {
    if (!keep(slot)) continue;
    // 旧 epoch の文脈で KEM 公開鍵を取り出す。ここが「認証器を触らずに回せる」核心。
    const pub = open(oldSub.kemPubWrap, fromB64url(slot.encKemPub), slotCtxVrk(accountId, slot, KIND.KEM_PUB));
    const { cipherText, sharedSecret } = pq.kemEncapsulate(pub);
    const wrapKey = wrapKeyFromShared(sharedSecret, accountId);

    // encKemSeed / check は KEK 層なので触らない（AAD に keyEpoch を含めていない）。
    // 触るのは VRK 層（kemCt / encKemPub / encVrk）だけ。
    const next = {
      ...slot,
      keyEpoch: newEpoch,
      kemCt: toB64url(cipherText),
      encKemPub: null,
      encVrk: null,
    };
    next.encKemPub = toB64url(seal(newSub.kemPubWrap, pub, slotCtxVrk(accountId, next, KIND.KEM_PUB)));
    next.encVrk = toB64url(seal(wrapKey, newVrk, slotCtxVrk(accountId, next, KIND.ENVELOPE)));
    slots.push(next);

    clean(sharedSecret, wrapKey);
  }

  // 新しい VRK の下で追加スロットを作る（失効と追加を1回の操作にまとめる）
  if (typeof addSlots === 'function') {
    const extra = addSlots({
      vrk: newVrk,
      accountId,
      keyEpoch: newEpoch,
      kemPubWrapKey: newSub.kemPubWrap,
    });
    for (const s of extra ?? []) slots.push(s);
  }

  // ★ 検査するのは最終状態だけ。途中経過は見ない（復旧が通らなくなる）。
  assertUnlockInvariant(slots, 'rotateVrk');

  clean(signSeed);
  return {
    keyset: { ...keyset, keyEpoch: newEpoch, encSignSeed: toB64url(encSignSeed), slots },
    vrk: newVrk,
  };
}

export { DecryptError };
