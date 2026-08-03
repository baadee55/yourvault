import test from 'node:test';
import assert from 'node:assert/strict';

import { newItem, sealItem, openItem, sealVault, openVault, reencryptVault, unwrapSignSeed, RollbackError, SignatureError } from '../src/vault.js';
import { createAccount, rotateVrk, SLOT_PASSKEY } from '../src/envelope.js';
import { DecryptError } from '../src/aead.js';
import { randomBytes, toB64url, fromB64url, timingSafeEqual } from '../src/bytes.js';
import * as pq from '../src/pq.js';

function account() {
  return createAccount({
    prfOutput: randomBytes(32),
    deviceSecret: randomBytes(32),
    credId: toB64url(randomBytes(32)),
    deviceId: toB64url(randomBytes(16)),
    now: 1_700_000_000,
  });
}

const ITEMS = [
  newItem({ type: 'login', name: 'GitHub', username: 'octocat', password: 'hunter2', origins: ['https://github.com'] }),
  newItem({ type: 'note', name: 'メモ', notes: '秘密' }),
];

test('アイテム: 封じて開ける', () => {
  const a = account();
  const sealed = sealItem(a.secrets.accountId, a.secrets.vrk, ITEMS[0], 1);
  const got = openItem(a.secrets.accountId, a.secrets.vrk, sealed, 1);
  assert.equal(got.password, 'hunter2');
  assert.equal(got.name, 'GitHub');
});

test('アイテム: 中身を別アイテムの位置に移すと開かない', () => {
  const a = account();
  const s0 = sealItem(a.secrets.accountId, a.secrets.vrk, ITEMS[0], 1);
  const s1 = sealItem(a.secrets.accountId, a.secrets.vrk, ITEMS[1], 1);
  // アイテム1の body をアイテム0のレコードに差し込む
  assert.throws(() => openItem(a.secrets.accountId, a.secrets.vrk, { ...s0, body: s1.body }, 1), DecryptError);
  // 鍵だけ入れ替える
  assert.throws(() => openItem(a.secrets.accountId, a.secrets.vrk, { ...s0, encKey: s1.encKey }, 1), DecryptError);
});

test('アイテム: 外側で主張された ver を書き換えると開かない', () => {
  const a = account();
  const s = sealItem(a.secrets.accountId, a.secrets.vrk, ITEMS[0], 1);
  assert.throws(() => openItem(a.secrets.accountId, a.secrets.vrk, { ...s, ver: 2 }, 1), DecryptError);
});

test('アイテム: key epoch が違うと開かない', () => {
  const a = account();
  const s = sealItem(a.secrets.accountId, a.secrets.vrk, ITEMS[0], 1);
  assert.throws(() => openItem(a.secrets.accountId, a.secrets.vrk, s, 2), DecryptError);
});

test('保管庫: 封じて開ける（署名・巻き戻し検査つき）', () => {
  const a = account();
  const { seed: signSeed } = unwrapSignSeed(a.secrets.accountId, a.secrets.vrk, a.keyset);
  assert.ok(timingSafeEqual(signSeed, a.secrets.signSeed));

  const rec = sealVault({
    accountId: a.secrets.accountId,
    vrk: a.secrets.vrk,
    signSeed,
    keyEpoch: 1,
    seq: 1,
    items: ITEMS,
    meta: { folders: ['仕事'] },
  });
  const opened = openVault({
    accountId: a.secrets.accountId,
    vrk: a.secrets.vrk,
    signPublicKey: fromB64url(a.keyset.signPublicKey),
    record: rec,
    lastSeen: null,
  });
  assert.equal(opened.items.length, 2);
  assert.equal(opened.items[0].password, 'hunter2');
  assert.deepEqual(opened.meta.folders, ['仕事']);
});

test('保管庫: 平文が blob に一切現れない（URL・タイトル含む）', () => {
  const a = account();
  const { seed: signSeed } = unwrapSignSeed(a.secrets.accountId, a.secrets.vrk, a.keyset);
  const rec = sealVault({ accountId: a.secrets.accountId, vrk: a.secrets.vrk, signSeed, keyEpoch: 1, seq: 1, items: ITEMS });
  const json = JSON.stringify(rec);
  for (const s of ['hunter2', 'GitHub', 'github.com', 'octocat', '秘密', 'メモ']) {
    assert.equal(json.includes(s), false, `"${s}" が漏れている`);
  }
  // base64 の中にも出ないこと
  const b = Buffer.from(fromB64url(rec.blob)).toString('latin1');
  for (const s of ['hunter2', 'github.com', 'octocat']) {
    assert.equal(b.includes(s), false, `"${s}" が blob 内に平文で存在する`);
  }
});

test('保管庫: サーバに件数を隠す（現実的な規模がすべて同じ長さになる）', () => {
  const a = account();
  const { seed: signSeed } = unwrapSignSeed(a.secrets.accountId, a.secrets.vrk, a.keyset);
  const mk = (n) =>
    fromB64url(
      sealVault({
        accountId: a.secrets.accountId,
        vrk: a.secrets.vrk,
        signSeed,
        keyEpoch: 1,
        seq: 1,
        items: Array.from({ length: n }, (_, i) => newItem({ name: `x${i}`, password: 'p'.repeat(20) })),
      }).blob,
    ).length;

  const sizes = [0, 1, 2, 10, 30].map(mk);
  assert.equal(new Set(sizes).size, 1, `0〜30件がすべて同じ blob 長になること: ${sizes.join(',')}`);
  assert.equal(sizes[0], 65536 + 29 + 16, '64KiB + ヘッダ + タグ');

  // 大きくなっても 64KiB 刻みでしか増えない（連続的に漏れない）
  const big = mk(200);
  assert.equal((big - 29 - 16) % 65536, 0);
});

test('保管庫: 署名が合わないと復号前に止まる', () => {
  const a = account();
  const { seed: signSeed } = unwrapSignSeed(a.secrets.accountId, a.secrets.vrk, a.keyset);
  const rec = sealVault({ accountId: a.secrets.accountId, vrk: a.secrets.vrk, signSeed, keyEpoch: 1, seq: 1, items: ITEMS });
  const other = pq.signKeygen();
  assert.throws(
    () =>
      openVault({
        accountId: a.secrets.accountId,
        vrk: a.secrets.vrk,
        signPublicKey: other.publicKey,
        record: rec,
        lastSeen: null,
      }),
    SignatureError,
  );
});

test('保管庫: seq / epoch を改竄すると署名が落ちる', () => {
  const a = account();
  const { seed: signSeed } = unwrapSignSeed(a.secrets.accountId, a.secrets.vrk, a.keyset);
  const rec = sealVault({ accountId: a.secrets.accountId, vrk: a.secrets.vrk, signSeed, keyEpoch: 1, seq: 5, items: ITEMS });
  const pk = fromB64url(a.keyset.signPublicKey);
  for (const bad of [{ ...rec, seq: 6 }, { ...rec, keyEpoch: 2 }]) {
    assert.throws(
      () => openVault({ accountId: a.secrets.accountId, vrk: a.secrets.vrk, signPublicKey: pk, record: bad, lastSeen: null }),
      SignatureError,
    );
  }
});

test('巻き戻し検出: 正しく署名された古い版を返されても止める', () => {
  const a = account();
  const { seed: signSeed } = unwrapSignSeed(a.secrets.accountId, a.secrets.vrk, a.keyset);
  const pk = fromB64url(a.keyset.signPublicKey);
  const base = { accountId: a.secrets.accountId, vrk: a.secrets.vrk, signSeed, keyEpoch: 1 };

  const v1 = sealVault({ ...base, seq: 1, items: ITEMS });
  const v2 = sealVault({ ...base, seq: 2, items: [ITEMS[0]] }); // 1件消した

  // v2 を見た後で v1 を返される＝消したはずのアイテムが復活する攻撃
  assert.throws(
    () => openVault({ accountId: base.accountId, vrk: base.vrk, signPublicKey: pk, record: v1, lastSeen: { seq: 2, keyEpoch: 1 } }),
    RollbackError,
  );
  // 同じ seq は許す（再取得）
  assert.doesNotThrow(() =>
    openVault({ accountId: base.accountId, vrk: base.vrk, signPublicKey: pk, record: v2, lastSeen: { seq: 2, keyEpoch: 1 } }),
  );
});

test('巻き戻し検出: 古い keyEpoch も止める', () => {
  const a = account();
  const { seed: signSeed } = unwrapSignSeed(a.secrets.accountId, a.secrets.vrk, a.keyset);
  const pk = fromB64url(a.keyset.signPublicKey);
  const old = sealVault({ accountId: a.secrets.accountId, vrk: a.secrets.vrk, signSeed, keyEpoch: 1, seq: 99, items: ITEMS });
  assert.throws(
    () => openVault({ accountId: a.secrets.accountId, vrk: a.secrets.vrk, signPublicKey: pk, record: old, lastSeen: { seq: 1, keyEpoch: 2 } }),
    RollbackError,
  );
});

test('ローテーション後の再暗号化: 新 VRK で開き、旧 VRK では開かない', () => {
  const a = account();
  const accountId = a.secrets.accountId;
  const { seed: signSeed } = unwrapSignSeed(accountId, a.secrets.vrk, a.keyset);
  const pk = fromB64url(a.keyset.signPublicKey);
  const rec = sealVault({ accountId, vrk: a.secrets.vrk, signSeed, keyEpoch: 1, seq: 1, items: ITEMS });

  const rotated = rotateVrk({ vrk: a.secrets.vrk, accountId, keyset: a.keyset });
  const rec2 = reencryptVault({
    accountId,
    oldVrk: a.secrets.vrk,
    newVrk: rotated.vrk,
    signSeed,
    oldKeyEpoch: 1,
    newKeyEpoch: rotated.keyset.keyEpoch,
    record: rec,
    signPublicKey: pk,
    lastSeen: null,
  });

  const opened = openVault({ accountId, vrk: rotated.vrk, signPublicKey: pk, record: rec2, lastSeen: null });
  assert.equal(opened.items.length, 2);
  assert.equal(opened.items[0].password, 'hunter2');
  assert.equal(opened.keyEpoch, 2);

  // 旧 VRK では新しい blob は開かない
  assert.throws(
    () => openVault({ accountId, vrk: a.secrets.vrk, signPublicKey: pk, record: rec2, lastSeen: null }),
    DecryptError,
  );
});

test('巻き戻し検出: epoch を新しくしても seq が古ければ止める（継ぎ接ぎ攻撃）', () => {
  const a = account();
  const { seed: signSeed } = unwrapSignSeed(a.secrets.accountId, a.secrets.vrk, a.keyset);
  const pk = fromB64url(a.keyset.signPublicKey);
  // サーバが「世代は進んでいるが中身は古い」レコードを正しく署名して返してくる
  const stitched = sealVault({
    accountId: a.secrets.accountId,
    vrk: a.secrets.vrk,
    signSeed,
    keyEpoch: 5,
    seq: 3,
    items: ITEMS,
  });
  assert.throws(
    () =>
      openVault({
        accountId: a.secrets.accountId,
        vrk: a.secrets.vrk,
        signPublicKey: pk,
        record: stitched,
        lastSeen: { seq: 10, keyEpoch: 4 },
      }),
    RollbackError,
  );
});

test('署名鍵の差し替え: keyset.signPublicKey がシードと一致しなければ拒否', () => {
  const a = account();
  // 悪意あるサーバが自分の公開鍵に差し替えた keyset を返してくる
  const evil = pq.signKeygen();
  const tampered = { ...a.keyset, signPublicKey: toB64url(evil.publicKey) };
  assert.throws(
    () => unwrapSignSeed(a.secrets.accountId, a.secrets.vrk, tampered),
    SignatureError,
  );
  // 正しい keyset なら導出した公開鍵が返る
  const { publicKey } = unwrapSignSeed(a.secrets.accountId, a.secrets.vrk, a.keyset);
  assert.ok(timingSafeEqual(publicKey, fromB64url(a.keyset.signPublicKey)));
});

test('seq は 1 以上の整数でなければならない', () => {
  const a = account();
  const { seed: signSeed } = unwrapSignSeed(a.secrets.accountId, a.secrets.vrk, a.keyset);
  for (const bad of [0, -1, 1.5, NaN]) {
    assert.throws(() => sealVault({ accountId: a.secrets.accountId, vrk: a.secrets.vrk, signSeed, keyEpoch: 1, seq: bad, items: [] }));
  }
});
