import test from 'node:test';
import assert from 'node:assert/strict';
import { installFakeEnv, resetDevice } from '../testutil/fakeenv.js';

/**
 * 拡張側（extension/src）のロジックのテスト。
 *
 * ★ これまで extension/ には一度もテストが無く、そこに
 *   「保管庫のタブを2つ開くと片方の変更が黙って消える」というデータ消失バグが
 *   残っていた。ここで実際に動かして固定する。
 *
 * WebAuthn（PRF）は模擬しない。偽の PRF で通したテストは何も保証しないため、
 * パスキーが要る部分は core の関数で状態を作ってから検証する。
 */

installFakeEnv();

const store = await import('../../extension/src/localstore.js');
const vc = await import('../../extension/src/vaultclient.js');
const session = await import('../../extension/src/session.js');
const { createAccount, addPasskeySlot } = await import('../src/envelope.js');
const { sealVault, newItem, unwrapSignSeed } = await import('../src/vault.js');
const { randomBytes, toB64url } = await import('../src/bytes.js');
const { buildArchive } = await import('../src/archive.js');

const now = () => 1_700_000_000;

/** パスキーのセレモニーを通さずに「解錠済みの状態」を作る */
async function seed(items = []) {
  const prf = randomBytes(32);
  const ds = randomBytes(32);
  const acc = createAccount({
    prfOutput: prf,
    deviceSecret: ds,
    credId: toB64url(randomBytes(32)),
    deviceId: toB64url(randomBytes(16)),
    deviceLabel: 'test',
    now: now(),
  });
  const { seed: signSeed } = unwrapSignSeed(acc.secrets.accountId, acc.secrets.vrk, acc.keyset);
  const vault = sealVault({
    accountId: acc.secrets.accountId,
    vrk: acc.secrets.vrk,
    signSeed,
    keyEpoch: acc.keyset.keyEpoch,
    seq: 1,
    items,
    meta: {},
  });
  await store.saveState({ keyset: acc.keyset, vault });
  await session.setUnlocked({
    vrk: acc.secrets.vrk,
    accountId: acc.secrets.accountId,
    signSeed,
    keyset: acc.keyset,
    vaultRecord: vault,
  });
  return { acc, signSeed, vault };
}

// ---------------------------------------------------------------------------

test('保存すると seq が1つ進む', async () => {
  resetDevice();
  await seed([newItem({ name: 'A', password: 'p' })]);
  const seq = await vc.save([newItem({ name: 'B', password: 'q' })], {}, 1);
  assert.equal(seq, 2);
  const st = await store.loadState();
  assert.equal(st.vault.seq, 2);
});

test('★ 別の画面が先に保存していたら、上書きせずに ConflictError を投げる', async () => {
  resetDevice();
  await seed([newItem({ name: 'orig', password: 'p' })]);

  // 画面A・画面B が同じ版(seq=1)を読み込んだ状態
  const baseA = 1;
  const baseB = 1;

  // 画面A が保存 → seq=2
  await vc.save([newItem({ name: 'fromA', password: 'a' })], {}, baseA);

  // 画面B が古い版のまま保存しようとする
  await assert.rejects(
    () => vc.save([newItem({ name: 'fromB', password: 'b' })], {}, baseB),
    (e) => e instanceof vc.ConflictError && e.baseSeq === 1 && e.currentSeq === 2,
  );

  // 画面A の内容が生き残っていること（黙って消えていない）
  const st = await store.loadState();
  assert.equal(st.vault.seq, 2, '画面B の保存が書き込まれてしまっている');
});

test('baseSeq を渡し忘れたら実装ミスとして落とす', async () => {
  resetDevice();
  await seed();
  await assert.rejects(() => vc.save([], {}), /baseSeq is required/);
});

test('ロック中は保存できない', async () => {
  resetDevice();
  await seed();
  await session.lock();
  await assert.rejects(() => vc.save([], {}, 1), /locked/);
});

test('バックアップは解錠していなくても作れる（中身は全部暗号化済みなので）', async () => {
  resetDevice();
  await seed([newItem({ name: 'X', password: 'secret-value' })]);
  await session.lock();
  const b = await vc.makeBackup();
  assert.match(b.filename, /^yourvault-.*\.lvault$/);
  assert.equal(b.seq, 1);
  assert.equal(b.text.includes('secret-value'), false, '平文が漏れている');
});

test('保存すると未バックアップになり、保存を記録すると消える', async () => {
  resetDevice();
  await seed();
  await vc.save([newItem({ name: 'A', password: 'p' })], {}, 1);
  assert.equal((await vc.backupState()).dirty, true);
  const b = await vc.makeBackup();
  await vc.noteBackupSaved(b.seq);
  assert.equal((await vc.backupState()).dirty, false);
});

test('古いバックアップの取り込みは、force しない限り適用しない', async () => {
  resetDevice();
  const s = await seed([newItem({ name: 'old', password: 'p' })]);
  const oldArchive = buildArchive({
    accountId: s.acc.keyset.accountId,
    keyset: s.acc.keyset,
    vault: s.vault,
    createdAt: now(),
  });

  // 先に進める（seq=2）
  await vc.save([newItem({ name: 'new', password: 'q' })], {}, 1);

  const res = await vc.importBackup(oldArchive, false);
  assert.equal(res.applied, false);
  assert.equal(res.older, true);
  assert.equal(res.incoming.seq, 1);
  assert.equal(res.current.seq, 2);
  assert.equal((await store.loadState()).vault.seq, 2, '拒否したのに書き換わっている');

  // 明示的に force すれば戻せる（ユーザーが選んだ場合）
  const forced = await vc.importBackup(oldArchive, true);
  assert.equal(forced.applied, true);
  assert.equal((await store.loadState()).vault.seq, 1);
});

test('取り込むと必ずロックし直す（古い鍵を持ち越さない）', async () => {
  resetDevice();
  const s = await seed();
  const archive = buildArchive({
    accountId: s.acc.keyset.accountId,
    keyset: s.acc.keyset,
    vault: s.vault,
    createdAt: now(),
  });
  assert.notEqual(await session.getUnlocked(), null);
  await vc.importBackup(archive, false);
  assert.equal(await session.getUnlocked(), null, '取り込み後も解錠されたままになっている');
});

test('別アカウントのバックアップは取り込まない', async () => {
  resetDevice();
  await seed();
  // 別アカウントを作る
  const other = createAccount({
    prfOutput: randomBytes(32),
    deviceSecret: randomBytes(32),
    credId: toB64url(randomBytes(32)),
    deviceId: toB64url(randomBytes(16)),
    now: now(),
  });
  const archive = buildArchive({ accountId: other.keyset.accountId, keyset: other.keyset, vault: null });
  await assert.rejects(
    () => vc.importBackup(archive, false),
    (e) => e.code === 'other_account',
  );
});

test('★ 取り込みで解錠経路が消える場合は、seq が同じでも止める', async () => {
  // パスキーの追加は seq を進めないので、seq 比較だけでは
  // 「後から足した予備の鍵が消える」ことを検出できなかった（監査で検出）。
  resetDevice();
  const s = await seed([newItem({ name: 'A', password: 'p' })]);
  const archiveBefore = buildArchive({
    accountId: s.acc.keyset.accountId,
    keyset: s.acc.keyset,
    vault: s.vault,
    createdAt: now(),
  });

  // 予備のハードウェアキーを足す（seq は動かない）
  const extra = addPasskeySlot({
    vrk: s.acc.secrets.vrk,
    accountId: s.acc.secrets.accountId,
    keyEpoch: s.acc.keyset.keyEpoch,
    prfOutput: randomBytes(32),
    deviceSecret: randomBytes(32),
    credId: toB64url(randomBytes(32)),
    deviceId: toB64url(randomBytes(16)),
    deviceLabel: 'spare YubiKey',
    now: now(),
  });
  const withExtra = { ...s.acc.keyset, slots: [...s.acc.keyset.slots, extra] };
  await store.saveState({ keyset: withExtra, vault: s.vault });

  // 追加前のバックアップを取り込もうとする
  const res = await vc.importBackup(archiveBefore, false);
  assert.equal(res.applied, false, '予備の鍵が消えるのに適用されてしまっている');
  assert.equal(res.older, false, 'seq は同じなので older ではない');
  assert.equal(res.lostSlots.length, 1);
  assert.equal(res.lostSlots[0].label, 'spare YubiKey');

  // 現在の keyset は無傷
  const st = await store.loadState();
  assert.equal(st.keyset.slots.length, 3);

  // 明示的に force すれば取り込める（利用者が選んだ場合）
  const forced = await vc.importBackup(archiveBefore, true);
  assert.equal(forced.applied, true);
  assert.equal((await store.loadState()).keyset.slots.length, 2);
});

test('この端末に保管庫があれば、ファイル無しで復旧できると判定する', async () => {
  resetDevice();
  assert.equal(await vc.canRecoverLocally(), false);
  await seed();
  assert.equal(await vc.canRecoverLocally(), true);
});

test('自動ロックの期限は読み出すたびに判定される（アラーム待ちにしない）', async () => {
  resetDevice();
  await seed();
  assert.notEqual(await session.getUnlocked(), null);

  // 保存されている解錠時刻を大きく巻き戻す
  const raw = (await chrome.storage.session.get('unlocked')).unlocked;
  raw.at = Date.now() - 1000 * 60 * 60 * 24;
  await chrome.storage.session.set({ unlocked: raw });

  assert.equal(await session.getUnlocked(), null, '期限切れなのに解錠状態が返っている');
});

test('保管庫と keyset は同じトランザクションで書かれる（世代が食い違わない）', async () => {
  resetDevice();
  const s = await seed();
  const before = await store.loadState();
  assert.equal(before.keyset.keyEpoch, before.vault.keyEpoch);
  await vc.save([newItem({ name: 'A', password: 'p' })], {}, 1);
  const after = await store.loadState();
  assert.equal(after.keyset.keyEpoch, after.vault.keyEpoch);
  assert.equal(after.lastSeen.seq, after.vault.seq);
});

test('lastSeen は前進のみ（noteSeen で後退しない）', async () => {
  resetDevice();
  await seed();
  await store.noteSeen(10, 1);
  await store.noteSeen(5, 1);
  assert.equal((await store.getLastSeen()).seq, 10);
  await store.noteSeen(3, 0);
  assert.equal((await store.getLastSeen()).keyEpoch, 1);
});

// ---------------------------------------------------------------------------
// 敵対的監査で見つかった取り込み経路の穴（再発防止）
// ---------------------------------------------------------------------------

/** seed() した状態から、正規のバックアップ本文を作る */
async function archiveOf() {
  const st = await store.loadState();
  return buildArchive({
    accountId: st.keyset.accountId,
    keyset: st.keyset,
    vault: st.vault,
    createdAt: now(),
  });
}

test('★ saveState は lastSeen を後退させない（巻き戻し検出の基準線を守る）', async () => {
  resetDevice();
  const { acc, signSeed } = await seed();
  await vc.save([newItem({ name: 'A', password: 'p' })], {}, 1); // seq=2
  await vc.save([newItem({ name: 'B', password: 'q' })], {}, 2); // seq=3
  assert.equal((await store.getLastSeen()).seq, 3);

  // 古い版を書き戻しても基準線は下がらない
  const old = sealVault({
    accountId: acc.secrets.accountId,
    vrk: acc.secrets.vrk,
    signSeed,
    keyEpoch: acc.keyset.keyEpoch,
    seq: 1,
    items: [],
    meta: {},
  });
  const st = await store.loadState();
  await store.saveState({ keyset: st.keyset, vault: old });
  assert.equal((await store.getLastSeen()).seq, 3, 'lastSeen が後退している＝巻き戻し検出が死ぬ');

  // 「これを新しい基準にする」と明示した時だけ下がる
  await store.saveState({ keyset: st.keyset, vault: old, resetSeen: true });
  assert.equal((await store.getLastSeen()).seq, 1);
});

test('★ 署名が合わないバックアップは取り込まない（保存する前に弾く）', async () => {
  resetDevice();
  await seed([newItem({ name: 'real', password: 'p' })]);
  const good = await archiveOf();
  const before = await store.loadState();

  // 封筒の中身を差し替えた偽ファイル（digest は作り直すので「壊れている」とは判定されない）
  const doc = JSON.parse(good);
  doc.vault.blob = toB64url(randomBytes(64));
  delete doc.digest;
  const forged = JSON.stringify(doc);

  await assert.rejects(
    () => vc.importBackup(forged, true),
    (e) => e.code === 'bad_signature',
    '署名を見ずに取り込んでいる',
  );

  const after = await store.loadState();
  assert.equal(after.vault.blob, before.vault.blob, '弾いたはずなのに手元の保管庫が書き換わっている');
});

test('★ 別のアカウントの署名鍵を持つファイルは取り込まない', async () => {
  resetDevice();
  await seed();
  const good = await archiveOf();
  const doc = JSON.parse(good);
  doc.keyset.signPublicKey = toB64url(randomBytes(1988));
  delete doc.digest;

  await assert.rejects(
    () => vc.importBackup(JSON.stringify(doc), true),
    (e) => e.code === 'signkey_mismatch',
  );
});

test('★ 取り込んだ直後は「未バックアップ」になる（緑のまま嘘をつかない）', async () => {
  resetDevice();
  await seed([newItem({ name: 'A', password: 'p' })]);
  const text = await archiveOf();
  await vc.noteBackupSaved(1);
  assert.equal((await vc.backupState()).dirty, false);

  await vc.importBackup(text, true);
  assert.equal(
    (await vc.backupState()).dirty,
    true,
    '取り込んだ後も「バックアップ済み」のままだと、どのファイルとも一致しない状態を安全だと表示する',
  );
});
