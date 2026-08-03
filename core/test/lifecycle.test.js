import test from 'node:test';
import assert from 'node:assert/strict';

/**
 * ライフサイクル全体の統合テスト。
 *
 * 実際の WebAuthn とサーバは使わず、以下を模擬する:
 *   - PRF 出力 = 認証器ごとの固定 32B（同期パスキーは端末をまたいで同じ値を返す想定）
 *   - 端末秘密 = 端末ごとの固定 32B
 *   - サーバ  = メモリ上の Map（本物のサーバと同じ不変条件を課す）
 *
 * ★ 最重要は「パスキーを全部失った状態からの復旧」。
 *   DESIGN.md §12-4 のとおり、この経路を実際に通すまで本番データは入れない。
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
  deriveRecoveryAuth,
  SlotTamperError,
  SLOT_PASSKEY,
  SLOT_RECOVERY,
} from '../src/envelope.js';
import { sealVault, openVault, reencryptVault, unwrapSignSeed, newItem, RollbackError } from '../src/vault.js';
import { encodeRecoveryKey, decodeRecoveryKey } from '../src/recovery.js';
import { randomBytes, toB64url, fromB64url, timingSafeEqual } from '../src/bytes.js';
import { DecryptError } from '../src/aead.js';
import { sha256 } from '@noble/hashes/sha2.js';

const now = () => 1_700_000_000;

/** 本物のサーバと同じ不変条件を課す模擬サーバ */
function makeServer() {
  const db = { keyset: null, vault: null, recoveryAuthHash: null, creds: new Set() };
  return {
    db,
    createAccount(keyset, recoveryAuth, credId) {
      db.keyset = structuredClone(keyset);
      db.recoveryAuthHash = toB64url(sha256(recoveryAuth));
      db.creds.add(credId);
    },
    putKeyset(keyset, recoveryAuth) {
      const slots = keyset.slots ?? [];
      if (slots.length < 2) throw new Error('server: fewer than two unlock slots');
      if (!slots.some((s) => s.type === SLOT_RECOVERY)) throw new Error('server: no recovery slot');
      if (!slots.some((s) => s.type === SLOT_PASSKEY)) throw new Error('server: no passkey slot');
      if (keyset.keyEpoch < db.keyset.keyEpoch) throw new Error('server: key epoch would go backwards');
      if (keyset.signPublicKey !== db.keyset.signPublicKey) throw new Error('server: signing key cannot change');
      db.keyset = structuredClone(keyset);
      if (recoveryAuth) db.recoveryAuthHash = toB64url(sha256(recoveryAuth));
      db.creds = new Set(slots.filter((s) => s.type === SLOT_PASSKEY).map((s) => s.credId));
    },
    getKeyset() { return structuredClone(db.keyset); },
    putVault(rec, expectedSeq) {
      if (db.vault && expectedSeq !== null && db.vault.seq !== expectedSeq) throw new Error('server: CAS failed');
      if (db.vault && rec.seq <= db.vault.seq) throw new Error('server: seq must increase');
      if (db.vault && rec.keyEpoch < db.vault.keyEpoch) throw new Error('server: key epoch must not decrease');
      db.vault = structuredClone(rec);
    },
    getVault() { return db.vault ? structuredClone(db.vault) : null; },
    checkRecoveryAuth(auth) { return toB64url(sha256(auth)) === db.recoveryAuthHash; },
  };
}

/** クライアント側のローカル記録（巻き戻し検出のため。サーバには聞かない） */
function makeLocal() {
  let lastSeen = null;
  return {
    get: () => (lastSeen ? { ...lastSeen } : null),
    set: (seq, keyEpoch) => {
      if (lastSeen && (keyEpoch < lastSeen.keyEpoch || (keyEpoch === lastSeen.keyEpoch && seq < lastSeen.seq))) return;
      lastSeen = { seq, keyEpoch };
    },
  };
}

const ITEMS = [
  newItem({ name: 'GitHub', username: 'octocat', password: 'hunter2', origins: ['https://github.com'] }),
  newItem({ name: '銀行', username: 'taro', password: 'p@ss', origins: ['https://bank.example.jp'] }),
];

/** 端末A・パスキーAで新規作成し、アイテムを保存した状態を作る */
function bootstrap() {
  const server = makeServer();
  const local = makeLocal();

  const prfA = randomBytes(32); // パスキーA（同期パスキー想定）
  const dsA = randomBytes(32); // 端末A
  const credA = toB64url(randomBytes(32));
  const devA = toB64url(randomBytes(16));

  const acc = createAccount({
    prfOutput: prfA,
    deviceSecret: dsA,
    credId: credA,
    deviceId: devA,
    deviceLabel: 'PC-A',
    now: now(),
  });
  server.createAccount(acc.keyset, acc.recoveryAuth, credA);

  const rec = sealVault({
    accountId: acc.secrets.accountId,
    vrk: acc.secrets.vrk,
    signSeed: acc.secrets.signSeed,
    keyEpoch: acc.keyset.keyEpoch,
    seq: 1,
    items: ITEMS,
    meta: {},
  });
  server.putVault(rec, null);
  local.set(1, acc.keyset.keyEpoch);

  return { server, local, acc, prfA, dsA, credA, devA };
}

/** 保管庫を開く（サーバから取得 → 署名検証 → 巻き戻し検査 → 復号） */
function readVault(accountId, vrk, keyset, server, local) {
  const rec = server.getVault();
  const out = openVault({
    accountId,
    vrk,
    signPublicKey: fromB64url(keyset.signPublicKey),
    record: rec,
    lastSeen: local.get(),
  });
  local.set(rec.seq, rec.keyEpoch);
  return out;
}

// ---------------------------------------------------------------------------

test('通し: 作成 → 保存 → 解錠 → 中身が一致する', () => {
  const { server, local, acc, prfA, dsA, credA } = bootstrap();
  const accountId = acc.secrets.accountId;

  // 解錠（サーバから keyset を取り、スロットを開く）
  const ks = server.getKeyset();
  const slot = ks.slots.find((s) => s.type === SLOT_PASSKEY && s.credId === credA);
  const kek = kekForPasskeySlot(prfA, dsA, slot, accountId);
  assert.equal(checkSlot(accountId, slot, kek), true);
  const vrk = openSlot(accountId, slot, kek);
  assert.ok(timingSafeEqual(vrk, acc.secrets.vrk));

  const out = readVault(accountId, vrk, ks, server, local);
  assert.equal(out.items.length, 2);
  assert.equal(out.items[0].password, 'hunter2');
});

test('通し: 2台目の端末を追加して、そこから解錠できる', () => {
  const { server, local, acc, prfA, credA } = bootstrap();
  const accountId = acc.secrets.accountId;

  // 端末B。同じ同期パスキー（prfA）だが端末秘密が違う。
  const dsB = randomBytes(32);
  const devB = toB64url(randomBytes(16));
  const slotB = addPasskeySlot({
    vrk: acc.secrets.vrk,
    accountId,
    keyEpoch: acc.keyset.keyEpoch,
    prfOutput: prfA,
    deviceSecret: dsB,
    credId: credA,
    deviceId: devB,
    deviceLabel: 'PC-B',
    now: now(),
  });
  server.putKeyset({ ...server.getKeyset(), slots: [...server.getKeyset().slots, slotB] });

  const ks = server.getKeyset();
  const s = ks.slots.find((x) => x.type === SLOT_PASSKEY && x.deviceId === devB);
  const vrk = openSlot(accountId, s, kekForPasskeySlot(prfA, dsB, s, accountId));
  const localB = makeLocal();
  const out = readVault(accountId, vrk, ks, server, localB);
  assert.equal(out.items[1].name, '銀行');
});

test('通し: 端末を失効させると、その端末では二度と開けない', () => {
  const { server, local, acc, prfA, dsA, credA, devA } = bootstrap();
  const accountId = acc.secrets.accountId;

  // 先に端末Bを足す（最後のパスキーは消せないため）
  const dsB = randomBytes(32);
  const devB = toB64url(randomBytes(16));
  const credB = toB64url(randomBytes(32));
  const prfB = randomBytes(32);
  const slotB = addPasskeySlot({
    vrk: acc.secrets.vrk, accountId, keyEpoch: acc.keyset.keyEpoch,
    prfOutput: prfB, deviceSecret: dsB, credId: credB, deviceId: devB, now: now(),
  });
  server.putKeyset({ ...server.getKeyset(), slots: [...server.getKeyset().slots, slotB] });

  // 端末Aを失効 ＝ VRK ローテーション ＋ 保管庫の再暗号化
  const ks = server.getKeyset();
  const rotated = rotateVrk({
    vrk: acc.secrets.vrk, accountId, keyset: ks,
    keepSlot: (s) => !(s.type === SLOT_PASSKEY && s.deviceId === devA),
  });
  const rec2 = reencryptVault({
    accountId,
    oldVrk: acc.secrets.vrk,
    newVrk: rotated.vrk,
    signSeed: acc.secrets.signSeed,
    oldKeyEpoch: ks.keyEpoch,
    newKeyEpoch: rotated.keyset.keyEpoch,
    record: server.getVault(),
    signPublicKey: fromB64url(ks.signPublicKey),
    lastSeen: local.get(),
  });
  server.putKeyset(rotated.keyset);
  server.putVault(rec2, 1);

  // 端末A: 自分のスロットがもう無い
  const after = server.getKeyset();
  assert.equal(after.slots.some((s) => s.deviceId === devA), false);

  // 端末B: 認証器を一度も触らずに新しい VRK が取れている
  const sB = after.slots.find((s) => s.deviceId === devB);
  const vrkB = openSlot(accountId, sB, kekForPasskeySlot(prfB, dsB, sB, accountId));
  assert.ok(timingSafeEqual(vrkB, rotated.vrk));
  const out = readVault(accountId, vrkB, after, server, makeLocal());
  assert.equal(out.items.length, 2);

  // 端末Aが古い keyset を保持していても、新しい blob は開けない
  const oldSlotA = ks.slots.find((s) => s.deviceId === devA);
  const oldVrkA = openSlot(accountId, oldSlotA, kekForPasskeySlot(prfA, dsA, oldSlotA, accountId));
  assert.throws(
    () => openVault({
      accountId, vrk: oldVrkA, signPublicKey: fromB64url(ks.signPublicKey),
      record: server.getVault(), lastSeen: null,
    }),
    DecryptError,
  );
});

// ★ を付けない。製品の中心的な正常系であって、退行防止（壊れていたものが直った証拠）ではない。
test('通し: パスキーを全部失っても、復旧キットだけで完全に復元できる', () => {
  const { server, local, acc } = bootstrap();
  const accountId = acc.secrets.accountId;
  const accountIdB64 = toB64url(accountId);

  // --- 紙に印刷されている2つの値だけを持っている状態にする ---
  const printedAccountId = accountIdB64;
  const printedKey = encodeRecoveryKey(acc.secrets.recoveryKey);
  // 他は全部失った（PRF も端末秘密も keyset のローカル控えも無い）

  // ① 紙から復旧キーを復元し、サーバへの合言葉を作る
  const recoveryKey = decodeRecoveryKey(printedKey);
  const auth = deriveRecoveryAuth(recoveryKey, fromB64url(printedAccountId));
  assert.equal(server.checkRecoveryAuth(auth), true, 'サーバが合言葉を受け付けること');

  // ② keyset を受け取り、復旧スロットを開いて VRK を取り出す
  const ks = server.getKeyset();
  const rslot = ks.slots.find((s) => s.type === SLOT_RECOVERY);
  const rkek = kekForRecoverySlot(recoveryKey, rslot, accountId);
  assert.equal(checkSlot(accountId, rslot, rkek), true);
  const oldVrk = openSlot(accountId, rslot, rkek);
  const { seed: signSeed } = unwrapSignSeed(accountId, oldVrk, ks);

  // 中身が読める
  const before = openVault({
    accountId, vrk: oldVrk, signPublicKey: fromB64url(ks.signPublicKey),
    record: server.getVault(), lastSeen: null,
  });
  assert.equal(before.items[0].password, 'hunter2');

  // ③ 新しいパスキー・新しい端末で登録し直し、VRK をローテーションして
  //    古いパスキースロットを全部落とす
  const prfNew = randomBytes(32);
  const dsNew = randomBytes(32);
  const credNew = toB64url(randomBytes(32));
  const devNew = toB64url(randomBytes(16));

  // ★ 失効と追加は **1回の rotateVrk にまとめる**。
  //   途中で「解錠経路が1個だけ」の状態を作らないため（不変条件は最終状態で判定される）。
  let fresh = null;
  const rotated = rotateVrk({
    vrk: oldVrk,
    accountId,
    keyset: ks,
    keepSlot: () => false, // 古いパスキーも古い復旧キットも全部落とす
    addSlots: ({ vrk, keyEpoch }) => {
      const passkey = addPasskeySlot({
        vrk, accountId, keyEpoch,
        prfOutput: prfNew, deviceSecret: dsNew, credId: credNew, deviceId: devNew, now: now(),
      });
      // ④ 復旧キットも作り直す（古い紙は無効になる）
      fresh = newRecoverySlot({ vrk, accountId, keyEpoch, now: now() });
      return [passkey, fresh.slot];
    },
  });
  const newKeyset = rotated.keyset;

  // ⑤ 保管庫を新しい VRK で再暗号化
  const newVault = sealVault({
    accountId, vrk: rotated.vrk, signSeed,
    keyEpoch: rotated.keyset.keyEpoch,
    seq: server.getVault().seq + 1,
    items: before.items, meta: before.meta,
  });
  server.putKeyset(newKeyset, fresh.recoveryAuth);
  server.putVault(newVault, server.getVault().seq);

  // --- 検証 ---
  // 新しいパスキーで開ける
  const ks2 = server.getKeyset();
  const s2 = ks2.slots.find((s) => s.type === SLOT_PASSKEY);
  const vrk2 = openSlot(accountId, s2, kekForPasskeySlot(prfNew, dsNew, s2, accountId));
  const after = openVault({
    accountId, vrk: vrk2, signPublicKey: fromB64url(ks2.signPublicKey),
    record: server.getVault(), lastSeen: null,
  });
  assert.equal(after.items.length, 2);
  assert.equal(after.items[0].password, 'hunter2', '復旧後も中身が完全に一致すること');
  assert.equal(after.items[1].name, '銀行');

  // 新しい紙で開ける
  const r2 = ks2.slots.find((s) => s.type === SLOT_RECOVERY);
  const vrk3 = openSlot(accountId, r2, kekForRecoverySlot(fresh.recoveryKey, r2, accountId));
  assert.ok(timingSafeEqual(vrk3, rotated.vrk));

  // ★ 古い紙はもう使えない
  assert.equal(server.checkRecoveryAuth(auth), false, '古い合言葉が無効になっていること');
  assert.equal(checkSlot(accountId, r2, kekForRecoverySlot(recoveryKey, r2, accountId)), false);
});

test('攻撃: サーバが古い保管庫を返す（巻き戻し）と、復号せずに止まる', () => {
  const { server, local, acc, prfA, dsA, credA } = bootstrap();
  const accountId = acc.secrets.accountId;
  const ks = server.getKeyset();
  const slot = ks.slots.find((s) => s.type === SLOT_PASSKEY);
  const vrk = openSlot(accountId, slot, kekForPasskeySlot(prfA, dsA, slot, accountId));

  const v1 = server.getVault(); // seq=1（漏洩したパスワードが入っている）

  // 漏洩に気づいてパスワードを消す
  const v2 = sealVault({
    accountId, vrk, signSeed: acc.secrets.signSeed, keyEpoch: ks.keyEpoch,
    seq: 2, items: [ITEMS[1]], meta: {},
  });
  server.putVault(v2, 1);
  local.set(2, ks.keyEpoch);

  // サーバが seq=1 の（正しく署名された）版を返してくる
  assert.throws(
    () => openVault({
      accountId, vrk, signPublicKey: fromB64url(ks.signPublicKey),
      record: v1, lastSeen: local.get(),
    }),
    RollbackError,
  );
});

test('攻撃: サーバが別アカウントのスロットを混ぜても開かない', () => {
  const a = bootstrap();
  const b = bootstrap();
  const ksA = a.server.getKeyset();
  const ksB = b.server.getKeyset();
  const slotA = ksA.slots.find((s) => s.type === SLOT_PASSKEY);
  const slotB = ksB.slots.find((s) => s.type === SLOT_PASSKEY);

  const kekA = kekForPasskeySlot(a.prfA, a.dsA, slotA, a.acc.secrets.accountId);
  // B のスロットを A のクライアントに食わせる
  assert.equal(checkSlot(a.acc.secrets.accountId, slotB, kekA), false);
  // A のスロットの中身を B のものに差し替える
  assert.equal(checkSlot(a.acc.secrets.accountId, { ...slotA, encVrk: slotB.encVrk }, kekA), true, 'check は KEK 層なので通る');
  // ★ check（KEK層）は通るので「鍵が違う」ではありえない＝VRK 層が差し替わっている。
  //   素の DecryptError ではなく SlotTamperError で落として理由を伝える。
  assert.throws(
    () => openSlot(a.acc.secrets.accountId, { ...slotA, encVrk: slotB.encVrk }, kekA),
    (e) => e instanceof SlotTamperError && e.code === 'slot_tampered',
    'VRK 層で必ず落ちること',
  );
});

test('攻撃: サーバが他アカウントの保管庫 blob を返しても開かない', () => {
  const a = bootstrap();
  const b = bootstrap();
  const ksA = a.server.getKeyset();
  const slotA = ksA.slots.find((s) => s.type === SLOT_PASSKEY);
  const vrkA = openSlot(a.acc.secrets.accountId, slotA, kekForPasskeySlot(a.prfA, a.dsA, slotA, a.acc.secrets.accountId));

  assert.throws(
    () => openVault({
      accountId: a.acc.secrets.accountId,
      vrk: vrkA,
      signPublicKey: fromB64url(ksA.signPublicKey),
      record: b.server.getVault(),
      lastSeen: null,
    }),
    // 署名鍵が違うので、復号する前の署名検証で落ちる
    /signature/i,
  );
});

test('不変条件: 復旧スロットを失う操作はサーバも拒否する', () => {
  const { server, acc } = bootstrap();
  const ks = server.getKeyset();
  assert.throws(
    () => server.putKeyset({ ...ks, slots: ks.slots.filter((s) => s.type !== SLOT_RECOVERY) }),
    /recovery slot|fewer than two/,
  );
});
