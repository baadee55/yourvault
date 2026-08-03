import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createAccount,
  addPasskeySlot,
  newRecoverySlot,
  rotateVrk,
  openSlot,
  checkSlot,
  kekForPasskeySlot,
  kekForRecoverySlot,
  subKeys,
  SLOT_PASSKEY,
  SLOT_RECOVERY,
  DecryptError,
  SlotTamperError,
} from '../src/envelope.js';
import { randomBytes, timingSafeEqual, toB64url, fromB64url } from '../src/bytes.js';

/** 実際の WebAuthn を使わずに鍵階層を検証するためのダミー PRF/端末秘密 */
function fixture() {
  const prf = randomBytes(32);
  const deviceSecret = randomBytes(32);
  const credId = toB64url(randomBytes(32));
  const deviceId = toB64url(randomBytes(16));
  const acc = createAccount({ prfOutput: prf, deviceSecret, credId, deviceId, deviceLabel: 'dev1', now: 1_700_000_000 });
  return { prf, deviceSecret, credId, deviceId, ...acc };
}

test('新規アカウント: パスキースロットで VRK が取り出せる', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const slot = f.keyset.slots.find((s) => s.type === SLOT_PASSKEY);
  const kek = kekForPasskeySlot(f.prf, f.deviceSecret, slot, accountId);
  assert.equal(checkSlot(accountId, slot, kek), true);
  assert.ok(timingSafeEqual(openSlot(accountId, slot, kek), f.secrets.vrk));
});

test('新規アカウント: 復旧キットで VRK が取り出せる', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const slot = f.keyset.slots.find((s) => s.type === SLOT_RECOVERY);
  const kek = kekForRecoverySlot(f.secrets.recoveryKey, slot, accountId);
  assert.ok(timingSafeEqual(openSlot(accountId, slot, kek), f.secrets.vrk));
});

test('新規アカウント: 必ず2スロット（パスキー＋復旧）で始まる', () => {
  const f = fixture();
  assert.equal(f.keyset.slots.length, 2);
  assert.equal(f.keyset.slots.filter((s) => s.type === SLOT_RECOVERY).length, 1);
  assert.equal(f.keyset.keyEpoch, 1);
});

test('端末秘密が違えば開かない（パスキー提供者の侵害だけでは突破できない）', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const slot = f.keyset.slots.find((s) => s.type === SLOT_PASSKEY);
  // PRF は正しいが端末秘密が違う ＝ CXF でシードを抜いた攻撃者の状況
  const kek = kekForPasskeySlot(f.prf, randomBytes(32), slot, accountId);
  assert.equal(checkSlot(accountId, slot, kek), false);
  assert.throws(() => openSlot(accountId, slot, kek), DecryptError);
});

test('PRF が違えば開かない', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const slot = f.keyset.slots.find((s) => s.type === SLOT_PASSKEY);
  const kek = kekForPasskeySlot(randomBytes(32), f.deviceSecret, slot, accountId);
  assert.equal(checkSlot(accountId, slot, kek), false);
});

test('復旧キーが違えば開かない', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const slot = f.keyset.slots.find((s) => s.type === SLOT_RECOVERY);
  const kek = kekForRecoverySlot(randomBytes(32), slot, accountId);
  assert.equal(checkSlot(accountId, slot, kek), false);
});

test('スロットの入れ替え攻撃: 別スロットのレコードを混ぜても開かない', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const pk = f.keyset.slots.find((s) => s.type === SLOT_PASSKEY);
  const rec = f.keyset.slots.find((s) => s.type === SLOT_RECOVERY);
  const kek = kekForPasskeySlot(f.prf, f.deviceSecret, pk, accountId);

  // パスキースロットの encVrk を復旧スロットのものに差し替えた
  // ★ checkSlot（KEK層）は通るので「鍵が違う」ではありえない＝VRK 層が
  //   自分の知らないところで作り直されている。素の DecryptError ではなく
  //   SlotTamperError で落として、利用者に「改変の疑い」と正しく伝える。
  const frankenstein = { ...pk, encVrk: rec.encVrk };
  assert.throws(
    () => openSlot(accountId, frankenstein, kek),
    (e) => e instanceof SlotTamperError && e.code === 'slot_tampered',
  );

  // check だけ別スロットのものに差し替え
  assert.equal(checkSlot(accountId, { ...pk, check: rec.check }, kek), false);
});

test('accountId を偽装しても開かない', () => {
  const f = fixture();
  const slot = f.keyset.slots.find((s) => s.type === SLOT_PASSKEY);
  const kek = kekForPasskeySlot(f.prf, f.deviceSecret, slot, f.secrets.accountId);
  assert.equal(checkSlot(randomBytes(32), slot, kek), false);
});

test('2本目のパスキー/端末をスロット追加できる', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const prf2 = randomBytes(32);
  const ds2 = randomBytes(32);
  const credId2 = toB64url(randomBytes(32));
  const deviceId2 = toB64url(randomBytes(16));
  const slot2 = addPasskeySlot({
    vrk: f.secrets.vrk,
    accountId,
    keyEpoch: f.keyset.keyEpoch,
    prfOutput: prf2,
    deviceSecret: ds2,
    credId: credId2,
    deviceId: deviceId2,
    deviceLabel: 'yubikey',
  });
  const kek2 = kekForPasskeySlot(prf2, ds2, slot2, accountId);
  assert.ok(timingSafeEqual(openSlot(accountId, slot2, kek2), f.secrets.vrk));
  // 1本目の鍵素材では2本目のスロットは開かない
  assert.equal(checkSlot(accountId, slot2, kekForPasskeySlot(f.prf, f.deviceSecret, slot2, accountId)), false);
});

test('同じパスキーでも端末が違えば別スロットになる（同期パスキーのPRF不一致問題を回避）', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const ds2 = randomBytes(32); // 別端末
  const deviceId2 = toB64url(randomBytes(16));
  const slot2 = addPasskeySlot({
    vrk: f.secrets.vrk,
    accountId,
    keyEpoch: f.keyset.keyEpoch,
    prfOutput: f.prf, // 同じ同期パスキー
    deviceSecret: ds2,
    credId: f.credId,
    deviceId: deviceId2,
  });
  assert.notEqual(slot2.kdfSalt, f.keyset.slots[0].kdfSalt);
  assert.ok(timingSafeEqual(openSlot(accountId, slot2, kekForPasskeySlot(f.prf, ds2, slot2, accountId)), f.secrets.vrk));
});

test('VRK ローテーション: 認証器を触らずに全スロットが新 VRK を指す', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const before = f.keyset.slots.find((s) => s.type === SLOT_PASSKEY);
  const kek = kekForPasskeySlot(f.prf, f.deviceSecret, before, accountId);

  const rotated = rotateVrk({ vrk: f.secrets.vrk, accountId, keyset: f.keyset });
  assert.equal(rotated.keyset.keyEpoch, 2);
  assert.ok(!timingSafeEqual(rotated.vrk, f.secrets.vrk), 'VRK は変わっている');

  // KEK（＝PRF と端末秘密）は変わらないまま、新 VRK が取り出せる
  const after = rotated.keyset.slots.find((s) => s.type === SLOT_PASSKEY);
  assert.ok(timingSafeEqual(openSlot(accountId, after, kek), rotated.vrk));

  // 復旧キットも同様
  const recAfter = rotated.keyset.slots.find((s) => s.type === SLOT_RECOVERY);
  const recKek = kekForRecoverySlot(f.secrets.recoveryKey, recAfter, accountId);
  assert.ok(timingSafeEqual(openSlot(accountId, recAfter, recKek), rotated.vrk));
});

test('VRK ローテーション: 失効させたスロットは新 VRK に到達できない', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const prf2 = randomBytes(32);
  const ds2 = randomBytes(32);
  const credId2 = toB64url(randomBytes(32));
  const slot2 = addPasskeySlot({
    vrk: f.secrets.vrk,
    accountId,
    keyEpoch: f.keyset.keyEpoch,
    prfOutput: prf2,
    deviceSecret: ds2,
    credId: credId2,
    deviceId: toB64url(randomBytes(16)),
  });
  const keyset = { ...f.keyset, slots: [...f.keyset.slots, slot2] };

  const rotated = rotateVrk({
    vrk: f.secrets.vrk,
    accountId,
    keyset,
    keepSlot: (s) => s.credId !== credId2,
  });
  assert.equal(rotated.keyset.slots.length, 2);
  assert.equal(rotated.keyset.slots.some((s) => s.credId === credId2), false);
});

test('VRK ローテーション: 復旧スロットを失う操作は拒否される', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  // パスキーを2本にして、復旧スロットだけ落としても残り2つになる状況を作る
  const slot2 = addPasskeySlot({
    vrk: f.secrets.vrk,
    accountId,
    keyEpoch: f.keyset.keyEpoch,
    prfOutput: randomBytes(32),
    deviceSecret: randomBytes(32),
    credId: toB64url(randomBytes(32)),
    deviceId: toB64url(randomBytes(16)),
  });
  const keyset = { ...f.keyset, slots: [...f.keyset.slots, slot2] };
  assert.throws(
    () => rotateVrk({ vrk: f.secrets.vrk, accountId, keyset, keepSlot: (s) => s.type !== SLOT_RECOVERY }),
    /recovery slot/,
  );
});

test('VRK ローテーション: スロットが2つ未満になる操作は拒否される', () => {
  const f = fixture();
  assert.throws(
    () => rotateVrk({ vrk: f.secrets.vrk, accountId: f.secrets.accountId, keyset: f.keyset, keepSlot: (s) => s.type === SLOT_RECOVERY }),
    /fewer than 2/,
  );
});

test('VRK ローテーション: パスキーを1本も残さない操作は拒否される', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const { slot } = newRecoverySlot({ vrk: f.secrets.vrk, accountId, keyEpoch: f.keyset.keyEpoch });
  const keyset = { ...f.keyset, slots: [...f.keyset.slots, slot] };
  assert.throws(
    () => rotateVrk({ vrk: f.secrets.vrk, accountId, keyset, keepSlot: (s) => s.type === SLOT_RECOVERY }),
    /passkey slot/,
  );
});

test('VRK ローテーション: 失効と追加を1回にまとめれば、途中で1個になっても通る（復旧の形）', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const prf2 = randomBytes(32);
  const ds2 = randomBytes(32);
  const cred2 = toB64url(randomBytes(32));

  let fresh = null;
  const rotated = rotateVrk({
    vrk: f.secrets.vrk,
    accountId,
    keyset: f.keyset,
    keepSlot: () => false, // 全部落とす
    addSlots: ({ vrk, keyEpoch }) => {
      const p = addPasskeySlot({
        vrk, accountId, keyEpoch,
        prfOutput: prf2, deviceSecret: ds2, credId: cred2, deviceId: toB64url(randomBytes(16)),
      });
      fresh = newRecoverySlot({ vrk, accountId, keyEpoch });
      return [p, fresh.slot];
    },
  });

  assert.equal(rotated.keyset.slots.length, 2);
  const p = rotated.keyset.slots.find((s) => s.type === SLOT_PASSKEY);
  assert.ok(timingSafeEqual(openSlot(accountId, p, kekForPasskeySlot(prf2, ds2, p, accountId)), rotated.vrk));
  const r = rotated.keyset.slots.find((s) => s.type === SLOT_RECOVERY);
  assert.ok(timingSafeEqual(openSlot(accountId, r, kekForRecoverySlot(fresh.recoveryKey, r, accountId)), rotated.vrk));
  // 古い鍵素材ではもう開かない
  assert.equal(checkSlot(accountId, p, kekForPasskeySlot(f.prf, f.deviceSecret, p, accountId)), false);
});

test('復旧キットの再発行: 新キーで開き、旧キーでは開かない', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const { slot, recoveryKey } = newRecoverySlot({
    vrk: f.secrets.vrk,
    accountId,
    keyEpoch: f.keyset.keyEpoch,
  });
  assert.ok(timingSafeEqual(openSlot(accountId, slot, kekForRecoverySlot(recoveryKey, slot, accountId)), f.secrets.vrk));
  assert.equal(checkSlot(accountId, slot, kekForRecoverySlot(f.secrets.recoveryKey, slot, accountId)), false);
});

test('署名鍵シードはローテーション後も同一（アカウントの同一性を保つ）', () => {
  const f = fixture();
  const accountId = f.secrets.accountId;
  const rotated = rotateVrk({ vrk: f.secrets.vrk, accountId, keyset: f.keyset });
  assert.equal(rotated.keyset.signPublicKey, f.keyset.signPublicKey);
  assert.notEqual(rotated.keyset.encSignSeed, f.keyset.encSignSeed, '包み直されている');
});

test('VRK 由来の副鍵はすべて異なる', () => {
  const f = fixture();
  const k = subKeys(f.secrets.vrk, f.secrets.accountId);
  const seen = new Set(Object.values(k).map((v) => toB64url(v)));
  assert.equal(seen.size, Object.keys(k).length);
});

test('サーバに保存されるレコードに秘密が含まれない', () => {
  const f = fixture();
  const json = JSON.stringify(f.keyset);
  for (const [name, secret] of Object.entries({
    vrk: f.secrets.vrk,
    recoveryKey: f.secrets.recoveryKey,
    signSeed: f.secrets.signSeed,
    prf: f.prf,
    deviceSecret: f.deviceSecret,
  })) {
    assert.equal(json.includes(toB64url(secret)), false, `${name} が keyset に漏れている`);
  }
});
