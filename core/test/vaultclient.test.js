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
const { buildArchive, ArchiveError: ArchiveErrorRef } = await import('../src/archive.js');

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

// @guards-removal extension/src/vaultclient.js :: if (storedSeq !== base) throw new ConflictError(base, storedSeq);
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

// @guards-removal extension/src/localstore.js :: else await putAllIfSeq(expectSeq, entries);
test('★ 同時に保存されても、片方が黙って消えない', async () => {
  // 読み（seq 取得）と書きの間に sealVault があり、ML-DSA の署名で数十msかかる。
  // その窓で別のタブが書くと、以前は **両方が成功を返して片方の中身だけが残った**。
  resetDevice();
  await seed([newItem({ name: 'orig', password: 'p' })]);

  const results = await Promise.allSettled([
    vc.save([newItem({ name: 'fromA', password: 'a' })], {}, 1),
    vc.save([newItem({ name: 'fromB', password: 'b' })], {}, 1),
  ]);
  const ok = results.filter((r) => r.status === 'fulfilled');
  assert.equal(ok.length, 1, `両方成功している＝片方の変更が黙って消えた（${ok.length} 件成功）`);

  const st = await store.loadState();
  assert.equal(st.vault.seq, 2);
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
  // （時刻は鍵素材とは別キー unlockedAt に置いてある。理由は session.js の touch() 参照）
  await chrome.storage.session.set({ unlockedAt: Date.now() - 1000 * 60 * 60 * 24 });

  assert.equal(await session.getUnlocked(), null, '期限切れなのに解錠状態が返っている');
});

test('★ touch() は時刻だけを書き、鍵素材を古い値で上書きしない', async () => {
  // 拡張のページと Service Worker は別プロセスで、どちらも毎操作 touch() を呼ぶ。
  // 以前は「レコード全体を読む → 書き戻す」だったので、その隙に失効(rotateVrk)が
  // 走ると **失効前の keyset が書き戻され、失効させたパスキーがまた開いた**。
  resetDevice();
  await seed();

  // 別コンテキストが touch() の read と write の間に setUnlocked したのを再現する:
  // 先に「古いレコードを読んだ状態」を作り、あとから新しい keyset を書く。
  const before = (await chrome.storage.session.get('unlocked')).unlocked;
  const rotated = { ...before, keyset: { ...before.keyset, keyEpoch: 99 } };
  await chrome.storage.session.set({ unlocked: rotated });

  await session.touch();

  const after = (await chrome.storage.session.get('unlocked')).unlocked;
  assert.equal(after.keyset.keyEpoch, 99, 'touch() が古い keyset を書き戻している（失効が無効化される）');
  const at = (await chrome.storage.session.get('unlockedAt')).unlockedAt;
  assert.equal(typeof at, 'number', '時刻が別キーに書かれていない');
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

  // 古い版を黙って書き戻そうとしたら、基準線を下げるどころか書き込み自体を断る。
  // （下げれば巻き戻し検出が死に、下げなければ保存直後から開けない。どちらも不正解なので、
  //   「意図を明示しない書き込み」を通さないのが正しい）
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
  await assert.rejects(() => store.saveState({ keyset: st.keyset, vault: old }), /refusing to store a vault/);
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

test('★ 復旧は巻き戻し検出の基準線を張り直す（自分で書いたレコードを開けなくしない）', async () => {
  // 完全復旧は「ここから新しい歴史が始まる」操作。基準線を張り直さないと、
  // この端末が見た版より古いファイルから復旧した瞬間に、いま自分で書いたレコードが
  // 基準線より下になり、以後の openVault が永久に RollbackError で落ちる。
  resetDevice();
  const { acc, signSeed } = await seed();
  await vc.save([newItem({ name: 'A', password: 'p' })], {}, 1); // seq=2
  await vc.save([newItem({ name: 'B', password: 'q' })], {}, 2); // seq=3
  assert.equal((await store.getLastSeen()).seq, 3);

  // 復旧が書くレコードは、ファイルが古ければ基準線より下になりうる
  const recovered = sealVault({
    accountId: acc.secrets.accountId,
    vrk: acc.secrets.vrk,
    signSeed,
    keyEpoch: acc.keyset.keyEpoch,
    seq: 2,
    items: [],
    meta: {},
  });
  const st = await store.loadState();

  // resetSeen を付け忘れたら、開けない状態を作る前に書き込みを断ること
  await assert.rejects(
    () => store.saveState({ keyset: st.keyset, vault: recovered }),
    /refusing to store a vault/,
    '基準線より下のレコードを黙って保存している＝保存直後から二度と開けない',
  );
  const untouched = await store.loadState();
  assert.equal(untouched.vault.seq, 3, '断ったのに手元の状態が書き換わっている');

  // 明示すれば通り、基準線も張り直される
  await store.saveState({ keyset: st.keyset, vault: recovered, resetSeen: true });
  const after = await store.loadState();
  assert.ok(
    after.lastSeen.seq <= after.vault.seq,
    `基準線(${after.lastSeen.seq}) が保存したレコード(${after.vault.seq}) より先に進んでいる＝二度と開けない`,
  );
});

// @guards-removal extension/src/vaultclient.js :: const forked = !!seen?.tag
test('★ 同じ版番号の別系統（フォーク）は、確認なしに取り込まない', async () => {
  // 2台が同じ版から分岐して両方 seq を +1 すると起きる。署名も世代も KEK 層も正しいので
  // 他のどの検査にも掛からず、取り込むとこちら側の変更が警告ゼロで消える。
  resetDevice();
  const { acc, signSeed } = await seed();
  await vc.save([newItem({ name: 'こちらの変更', password: 'p' })], {}, 1); // seq=2
  const st = await store.loadState();

  // 別系統の seq=2（中身が違う）
  const other = sealVault({
    accountId: acc.secrets.accountId,
    vrk: acc.secrets.vrk,
    signSeed,
    keyEpoch: acc.keyset.keyEpoch,
    seq: 2,
    items: [newItem({ name: '向こうの変更', password: 'q' })],
    meta: {},
  });
  const text = buildArchive({
    accountId: st.keyset.accountId,
    keyset: st.keyset,
    vault: other,
    createdAt: now(),
  });

  const res = await vc.importBackup(text, false);
  assert.equal(res.applied, false, '同じ版番号の別系統を黙って適用している＝こちらの変更が消える');
  assert.equal(res.forked, true);

  const after = await store.loadState();
  assert.equal(after.vault.blob, st.vault.blob, '止めたはずなのに手元の保管庫が書き換わっている');
});

// @guards-removal extension/src/vaultclient.js :: 'no_vault',
test('★ 中身の無いバックアップで手元の保管庫を消させない', async () => {
  // 実ファイルから "vault" を null にするだけで作れる（digest は任意項目で作り直せる）。
  // 強制取り込みすると保管庫レコードごと消え、その後の端末追加は空の保管庫に成功するので
  // 巻き戻し用の控えも発動しない。
  resetDevice();
  await seed([newItem({ name: 'A', password: 'p' })]);
  const st = await store.loadState();
  const text = buildArchive({
    accountId: st.keyset.accountId,
    keyset: st.keyset,
    vault: null,
    createdAt: now(),
  });

  await assert.rejects(() => vc.importBackup(text, true), (e) => e.code === 'no_vault');
  const after = await store.loadState();
  assert.ok(after.vault, '手元の保管庫が消えている');
});

test('★ 封筒だけ差し替えたバックアップは取り込まない（署名は本物のまま）', async () => {
  // 署名は保管庫レコードにしか掛かっておらず、スロットの封筒は誰も検証していない。
  // signPublicKey と vault をそのまま残して封筒だけ乱数にしたファイルが通ると、
  // 手元の唯一の保管庫が開かなくなる。
  resetDevice();
  await seed([newItem({ name: 'A', password: 'p' })]);
  const st = await store.loadState();
  const good = buildArchive({
    accountId: st.keyset.accountId,
    keyset: st.keyset,
    vault: st.vault,
    createdAt: now(),
  });

  const doc = JSON.parse(good);
  doc.keyset.slots = doc.keyset.slots.map((s) => ({ ...s, encKemSeed: toB64url(randomBytes(64)) }));
  delete doc.digest;

  // ★ 硬いエラーにはしない（端末を登録し直すと自分の正しいバックアップも
  //   同じ差分を持つため、拒否すると自分のファイルが永久に取り込めなくなる）。
  //   「変わった経路」として必ず人に見せ、確認なしには適用しない。
  const res = await vc.importBackup(JSON.stringify(doc), false);
  assert.equal(res.applied, false, '封筒を差し替えたファイルが確認なしで通っている');
  assert.equal(res.changedSlots.length, st.keyset.slots.length);

  const after = await store.loadState();
  assert.equal(after.keyset.slots[0].encKemSeed, st.keyset.slots[0].encKemSeed, '手元の保管庫が壊れている');
});

test('★ 鍵の世代と保管庫の世代が食い違うバックアップは取り込まない', async () => {
  resetDevice();
  await seed([newItem({ name: 'A', password: 'p' })]);
  const st = await store.loadState();
  const doc = JSON.parse(
    buildArchive({ accountId: st.keyset.accountId, keyset: st.keyset, vault: st.vault, createdAt: now() }),
  );
  doc.keyset.keyEpoch = doc.keyset.keyEpoch + 1; // 別世代の keyset を継ぎ合わせた形
  delete doc.digest;

  await assert.rejects(
    () => vc.importBackup(JSON.stringify(doc), true),
    (e) => e.code === 'epoch_mismatch' || e.code === 'slot_mismatch',
  );
});

test('★ 署名鍵の封筒が欠けたバックアップは、取り込む前に弾く', async () => {
  resetDevice();
  await seed();
  const st = await store.loadState();
  const doc = JSON.parse(
    buildArchive({ accountId: st.keyset.accountId, keyset: st.keyset, vault: st.vault, createdAt: now() }),
  );
  delete doc.keyset.encSignSeed; // これが無いと解錠のたびに意味不明な型エラーで死ぬ
  delete doc.digest;

  await assert.rejects(() => vc.importBackup(JSON.stringify(doc), true), ArchiveErrorRef);
});

test('★ 知らない解錠経路が増えるバックアップは、確認なしに取り込まない', async () => {
  // 保管庫の鍵を握った相手は、正規の手順どおり自分用のスロットを1個作って足せる。
  // 中身の辻褄は完全に合うので暗号では検出できない。人間に見せて止めるのが唯一の砦。
  resetDevice();
  const { acc } = await seed([newItem({ name: 'A', password: 'p' })]);
  const accountId = acc.secrets.accountId;
  const st = await store.loadState();

  const { createSlot, subKeys, SLOT_PASSKEY: SP } = await import('../src/envelope.js');
  const evil = createSlot({
    vrk: acc.secrets.vrk,
    accountId,
    kek: randomBytes(32), // 攻撃者が選んだ KEK
    kemPubWrapKey: subKeys(acc.secrets.vrk, accountId).kemPubWrap,
    slotMeta: {
      type: SP, credId: 'cred-evil', deviceId: 'dev-evil',
      deviceLabel: 'test', // 既存と同じ名前にして紛れ込ませる
      kdfSalt: randomBytes(32), keyEpoch: st.keyset.keyEpoch, createdAt: now(),
    },
  });
  const text = buildArchive({
    accountId: st.keyset.accountId,
    keyset: { ...st.keyset, slots: [...st.keyset.slots, evil] },
    vault: st.vault,
    createdAt: now(),
  });

  const res = await vc.importBackup(text, false);
  assert.equal(res.applied, false, '知らない解錠経路が増えるのに黙って取り込んでいる');
  assert.equal(res.gainedSlots.length, 1);
  assert.equal(res.gainedSlots[0].type, SP);

  // 手元の状態は変わっていない
  const after = await store.loadState();
  assert.equal(after.keyset.slots.length, st.keyset.slots.length);
});

test('★ 宛先を差し替えられたスロットは、解錠時に専用エラーで止まる', async () => {
  // 差し替えは「鍵が違う」ではないので、DecryptError のままだと
  // 「復旧キーは合っているはずなのに開かない」としか見えない。
  resetDevice();
  const { createAccount: ca, subKeys, openSlot, kekForPasskeySlot, slotObjectId, SlotTamperError } =
    await import('../src/envelope.js');
  const { seal } = await import('../src/aead.js');
  const { KIND } = await import('../src/format.js');
  const { kemKeygen } = await import('../src/pq.js');

  const prf = randomBytes(32);
  const ds = randomBytes(32);
  const a = ca({ prfOutput: prf, deviceSecret: ds, credId: 'c', deviceId: 'd', deviceLabel: 'x', now: now() });
  const accountId = a.secrets.accountId;
  const slot = a.keyset.slots.find((s) => s.type === 'passkey');

  // 手つかずなら普通に開く（誤検知していないこと）
  const kek = kekForPasskeySlot(prf, ds, slot, accountId);
  assert.equal(openSlot(accountId, slot, kek).length, 32);

  // 宛先だけ第三者の公開鍵に差し替える
  const sub = subKeys(a.secrets.vrk, accountId);
  const tampered = {
    ...slot,
    encKemPub: toB64url(
      seal(sub.kemPubWrap, kemKeygen().publicKey, {
        kind: KIND.KEM_PUB, accountId, objectId: slotObjectId(slot), objectVersion: 0, keyEpoch: slot.keyEpoch,
      }),
    ),
  };
  const kek2 = kekForPasskeySlot(prf, ds, tampered, accountId);
  assert.throws(
    () => openSlot(accountId, tampered, kek2),
    (e) => e instanceof SlotTamperError && e.code === 'slot_tampered',
    '差し替えが検出されていない（ローテーションで新しい鍵を渡してしまう）',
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
