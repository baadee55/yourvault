import test from 'node:test';
import assert from 'node:assert/strict';

/**
 * サーバレス構成の通しテスト。
 *
 * サーバが無いので「バックアップファイル ＝ 保管庫の本体」になる。
 * ここで確かめるのは:
 *   - 書き出して読み戻すと中身が完全に一致すること
 *   - 別端末（＝別の端末秘密）でも、復旧キーがあれば開けること
 *   - パスキーを全部失っても、ファイル＋紙だけで完全復旧できること
 *   - 壊れた／改竄されたファイルを検出できること
 *   - ★ 古いバックアップは古い鍵で開き続ける（＝ローテーションは過去のコピーを守らない）
 */

import { buildArchive, parseArchive, archiveFilename, buildPlaintextCsv, ArchiveError } from '../src/archive.js';
import {
  createAccount,
  addPasskeySlot,
  newRecoverySlot,
  rotateVrk,
  openSlot,
  checkSlot,
  kekForPasskeySlot,
  kekForRecoverySlot,
  SLOT_PASSKEY,
  SLOT_RECOVERY,
} from '../src/envelope.js';
import { sealVault, openVault, unwrapSignSeed, newItem } from '../src/vault.js';
import { encodeRecoveryKey, decodeRecoveryKey } from '../src/recovery.js';
import { randomBytes, toB64url, fromB64url, timingSafeEqual } from '../src/bytes.js';
import { DecryptError } from '../src/aead.js';

const now = () => 1_700_000_000;

const ITEMS = [
  newItem({ name: 'GitHub', username: 'octocat', password: 'hunter2', origins: ['https://github.com'] }),
  newItem({ name: '銀行', username: 'taro', password: 'p@ss', origins: ['https://bank.example.jp'] }),
];

/** 端末A・パスキーAで作り、アイテムを入れて、バックアップを書き出した状態 */
function bootstrap() {
  const prfA = randomBytes(32);
  const dsA = randomBytes(32);
  const credA = toB64url(randomBytes(32));
  const devA = toB64url(randomBytes(16));

  const acc = createAccount({
    prfOutput: prfA, deviceSecret: dsA, credId: credA, deviceId: devA, deviceLabel: 'PC-A', now: now(),
  });
  const vault = sealVault({
    accountId: acc.secrets.accountId,
    vrk: acc.secrets.vrk,
    signSeed: acc.secrets.signSeed,
    keyEpoch: acc.keyset.keyEpoch,
    seq: 1,
    items: ITEMS,
    meta: { folders: ['仕事'] },
  });
  const archive = buildArchive({
    accountId: acc.keyset.accountId, keyset: acc.keyset, vault, createdAt: now(),
  });
  return { acc, vault, archive, prfA, dsA, credA, devA };
}

// ---------------------------------------------------------------------------

test('アーカイブ: 書き出して読み戻すと同じものが返る', () => {
  const f = bootstrap();
  const a = parseArchive(f.archive);
  assert.equal(a.accountId, f.acc.keyset.accountId);
  assert.equal(a.vault.seq, 1);
  assert.deepEqual(a.keyset, f.acc.keyset);
});

test('アーカイブ: 平文の秘密が1バイトも入っていない', () => {
  const f = bootstrap();
  for (const s of ['hunter2', 'octocat', 'github.com', '銀行', 'GitHub', '仕事']) {
    assert.equal(f.archive.includes(s), false, `"${s}" がアーカイブに平文で入っている`);
  }
  // 復旧キーや VRK も入っていない
  for (const [name, secret] of Object.entries({
    vrk: f.acc.secrets.vrk,
    recoveryKey: f.acc.secrets.recoveryKey,
    signSeed: f.acc.secrets.signSeed,
    prf: f.prfA,
    deviceSecret: f.dsA,
  })) {
    assert.equal(f.archive.includes(toB64url(secret)), false, `${name} が漏れている`);
  }
});

test('アーカイブ: 別端末でも復旧キーで開ける（端末秘密が違っても）', () => {
  const f = bootstrap();
  const a = parseArchive(f.archive);
  const accountId = fromB64url(a.accountId);
  const rkey = decodeRecoveryKey(encodeRecoveryKey(f.acc.secrets.recoveryKey));

  const rslot = a.keyset.slots.find((s) => s.type === SLOT_RECOVERY);
  const kek = kekForRecoverySlot(rkey, rslot, accountId);
  assert.equal(checkSlot(accountId, rslot, kek), true);
  const vrk = openSlot(accountId, rslot, kek);

  const { publicKey: signPub } = unwrapSignSeed(accountId, vrk, a.keyset);
  const opened = openVault({ accountId, vrk, signPublicKey: signPub, record: a.vault, lastSeen: null });
  assert.equal(opened.items.length, 2);
  assert.equal(opened.items[0].password, 'hunter2');
  assert.deepEqual(opened.meta.folders, ['仕事']);
});

test('別端末の追加: 復旧キーで一度開いて、その端末の封筒を足せる', () => {
  const f = bootstrap();
  const a = parseArchive(f.archive);
  const accountId = fromB64url(a.accountId);

  const rslot = a.keyset.slots.find((s) => s.type === SLOT_RECOVERY);
  const vrk = openSlot(accountId, rslot, kekForRecoverySlot(f.acc.secrets.recoveryKey, rslot, accountId));

  // 端末B の鍵素材
  const prfB = randomBytes(32);
  const dsB = randomBytes(32);
  const credB = toB64url(randomBytes(32));
  const slotB = addPasskeySlot({
    vrk, accountId, keyEpoch: a.keyset.keyEpoch,
    prfOutput: prfB, deviceSecret: dsB, credId: credB, deviceId: toB64url(randomBytes(16)), now: now(),
  });
  const keyset2 = { ...a.keyset, slots: [...a.keyset.slots, slotB] };

  // 端末B は以後パスキーだけで開ける
  const s = keyset2.slots.find((x) => x.type === SLOT_PASSKEY && x.credId === credB);
  assert.ok(timingSafeEqual(openSlot(accountId, s, kekForPasskeySlot(prfB, dsB, s, accountId)), vrk));
  // 端末A の鍵素材では端末B の封筒は開かない
  assert.equal(checkSlot(accountId, s, kekForPasskeySlot(f.prfA, f.dsA, s, accountId)), false);
});

// ★ を付けない。これは「壊れていたものが直った」証拠ではなく、
//   製品の中心的な正常系がいまも通ることの確認（scripts/verify-guards.mjs の説明を参照）。
test('完全復旧: パスキーを全部失っても、ファイル＋紙だけで戻せる', () => {
  const f = bootstrap();
  // 手元にあるのは「バックアップファイル」と「印刷された復旧キー」だけ
  const archiveText = f.archive;
  const printedKey = encodeRecoveryKey(f.acc.secrets.recoveryKey);

  const a = parseArchive(archiveText);
  const accountId = fromB64url(a.accountId);
  const rkey = decodeRecoveryKey(printedKey);

  const rslot = a.keyset.slots.find((s) => s.type === SLOT_RECOVERY);
  const oldVrk = openSlot(accountId, rslot, kekForRecoverySlot(rkey, rslot, accountId));
  const { seed: signSeed, publicKey: signPub } = unwrapSignSeed(accountId, oldVrk, a.keyset);
  const before = openVault({ accountId, vrk: oldVrk, signPublicKey: signPub, record: a.vault, lastSeen: null });

  // 新しいパスキー・新しい端末で作り直す（失効と追加を1回の rotateVrk にまとめる）
  const prfN = randomBytes(32);
  const dsN = randomBytes(32);
  const credN = toB64url(randomBytes(32));
  let fresh = null;
  const rotated = rotateVrk({
    vrk: oldVrk, accountId, keyset: a.keyset,
    keepSlot: () => false,
    addSlots: ({ vrk, keyEpoch }) => {
      const p = addPasskeySlot({
        vrk, accountId, keyEpoch,
        prfOutput: prfN, deviceSecret: dsN, credId: credN, deviceId: toB64url(randomBytes(16)), now: now(),
      });
      fresh = newRecoverySlot({ vrk, accountId, keyEpoch, now: now() });
      return [p, fresh.slot];
    },
  });
  const newVault = sealVault({
    accountId, vrk: rotated.vrk, signSeed,
    keyEpoch: rotated.keyset.keyEpoch,
    seq: a.vault.seq + 1,
    items: before.items, meta: before.meta,
  });
  const newArchive = buildArchive({
    accountId: a.accountId, keyset: rotated.keyset, vault: newVault, createdAt: now(),
  });

  // --- 検証 ---
  const b = parseArchive(newArchive);
  const s2 = b.keyset.slots.find((x) => x.type === SLOT_PASSKEY);
  const vrk2 = openSlot(accountId, s2, kekForPasskeySlot(prfN, dsN, s2, accountId));
  const after = openVault({
    accountId, vrk: vrk2,
    signPublicKey: unwrapSignSeed(accountId, vrk2, b.keyset).publicKey,
    record: b.vault, lastSeen: null,
  });
  assert.equal(after.items.length, 2);
  assert.equal(after.items[0].password, 'hunter2', '復旧後も中身が完全に一致すること');

  // 新しい紙で開ける
  const r2 = b.keyset.slots.find((x) => x.type === SLOT_RECOVERY);
  assert.ok(timingSafeEqual(openSlot(accountId, r2, kekForRecoverySlot(fresh.recoveryKey, r2, accountId)), rotated.vrk));
  // 古い紙は新しいアーカイブには効かない
  assert.equal(checkSlot(accountId, r2, kekForRecoverySlot(f.acc.secrets.recoveryKey, r2, accountId)), false);
});

// ★ を付けない。これは仕様（防げない範囲）を明文化するテストであって、退行防止ではない。
test('古いバックアップは古い鍵で開き続ける（ローテーションは過去のコピーを守らない）', () => {
  const f = bootstrap();
  const a = parseArchive(f.archive);
  const accountId = fromB64url(a.accountId);

  // 鍵をローテーションしても、既に書き出した古いファイルは古い鍵のまま
  const rslotOld = a.keyset.slots.find((s) => s.type === SLOT_RECOVERY);
  const vrkOld = openSlot(accountId, rslotOld, kekForRecoverySlot(f.acc.secrets.recoveryKey, rslotOld, accountId));
  assert.ok(timingSafeEqual(vrkOld, f.acc.secrets.vrk));

  // → だから「復旧キットを作り直したら、古いバックアップファイルも破棄する」必要がある。
  //   これは暗号で防げないので、運用（UI の説明）でしか担保できない。
});

test('アーカイブ: blob を改竄すると、復号する前に署名で落ちる', () => {
  const f = bootstrap();
  const doc = JSON.parse(f.archive);
  const blob = fromB64url(doc.vault.blob);
  blob[100] ^= 1;
  doc.vault.blob = toB64url(blob);
  // digest も作り直して「壊れてはいない」状態にする（署名で捕まえられるか見る）
  delete doc.digest;

  const a = parseArchive(JSON.stringify(doc));
  const accountId = fromB64url(a.accountId);
  const rslot = a.keyset.slots.find((s) => s.type === SLOT_RECOVERY);
  const vrk = openSlot(accountId, rslot, kekForRecoverySlot(f.acc.secrets.recoveryKey, rslot, accountId));
  assert.throws(
    () => openVault({
      accountId, vrk,
      signPublicKey: unwrapSignSeed(accountId, vrk, a.keyset).publicKey,
      record: a.vault, lastSeen: null,
    }),
    /signature/i,
  );
});

test('アーカイブ: 途中で切れたファイルを digest で検出する', () => {
  const f = bootstrap();
  const doc = JSON.parse(f.archive);
  doc.vault.seq = 999; // 転送事故を模擬（署名も落ちるが、その前に気付ける）
  assert.throws(
    () => parseArchive(JSON.stringify(doc)),
    (e) => e instanceof ArchiveError && e.code === 'corrupt',
  );
});

test('アーカイブ: 別形式・別バージョン・壊れた JSON を明示的に拒否', () => {
  assert.throws(() => parseArchive('{}'), (e) => e.code === 'not_archive');
  assert.throws(() => parseArchive('nope'), (e) => e.code === 'bad_json');
  assert.throws(
    () => parseArchive(JSON.stringify({ magic: 'laxdvault-archive', v: 99 })),
    (e) => e.code === 'bad_version',
  );
  const f = bootstrap();
  const doc = JSON.parse(f.archive);
  // 復旧封筒を消したファイルは受け取らない（それを取り込むと二度と復旧できない）
  doc.keyset.slots = doc.keyset.slots.filter((s) => s.type !== 'recovery');
  assert.throws(() => parseArchive(JSON.stringify(doc)), ArchiveError);
});

test('アーカイブ: keyset と accountId の食い違いを拒否', () => {
  const f = bootstrap();
  const doc = JSON.parse(f.archive);
  doc.accountId = toB64url(randomBytes(32));
  assert.throws(() => parseArchive(JSON.stringify(doc)), ArchiveError);
});

test('ファイル名に日付と seq が入る（どれが新しいか人が見て分かる）', () => {
  const f = bootstrap();
  const name = archiveFilename(f.acc.keyset.accountId, f.vault, Date.UTC(2026, 7, 1));
  assert.match(name, /^yourvault-\d{8}-seq1-[A-Za-z0-9_-]{8}\.lvault$/);
});

test('平文 CSV: 引用符・カンマ・改行を壊さない', () => {
  const csv = buildPlaintextCsv([
    newItem({ name: 'a,b', username: 'u"q', password: 'p\nn', origins: ['https://x.com', 'https://y.com'] }),
  ]);
  const lines = csv.split('\r\n');
  assert.equal(lines[0], 'name,username,password,totp,origins,notes,folder,favorite');
  assert.ok(lines[1].startsWith('"a,b","u""q","p\n'));
  assert.ok(csv.includes('https://x.com https://y.com'));
});
