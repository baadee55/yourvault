import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import {
  parseExport,
  detectFormat,
  decryptEncString,
  deriveExportKey,
  toVaultItems,
  normalizeUris,
  parseCsv,
  BitwardenImportError,
} from '../src/import/bitwarden.js';

/**
 * ★ 検証方針
 * 取り込み側は @noble（純JS）で実装している。テスト側は **node:crypto（OpenSSL）** だけで
 * Bitwarden 形式の暗号化エクスポートを組み立てる。
 * 実装系統が違う2つが一致すれば、形式の理解と暗号プリミティブの両方が正しいと言える
 * （自作同士の往復テストでは何も証明できないため）。
 */

/** Bitwarden の stretchKey(): HKDF-Expand のみ・SHA-256・info "enc"/"mac" */
function nodeHkdfExpand(prk, info, len) {
  const out = Buffer.alloc(len);
  let t = Buffer.alloc(0);
  let pos = 0;
  for (let i = 1; pos < len; i++) {
    t = crypto.createHmac('sha256', prk).update(Buffer.concat([t, Buffer.from(info, 'utf8'), Buffer.from([i])])).digest();
    t.copy(out, pos);
    pos += t.length;
  }
  return out;
}

function nodeStretch(prk) {
  return Buffer.concat([nodeHkdfExpand(prk, 'enc', 32), nodeHkdfExpand(prk, 'mac', 32)]);
}

/** EncString type 2 を node:crypto で作る */
function nodeEncString(plaintext, key64) {
  const iv = crypto.randomBytes(16);
  const c = crypto.createCipheriv('aes-256-cbc', key64.subarray(0, 32), iv); // PKCS7 既定 ON
  const ct = Buffer.concat([c.update(Buffer.from(plaintext, 'utf8')), c.final()]);
  const mac = crypto.createHmac('sha256', key64.subarray(32, 64)).update(Buffer.concat([iv, ct])).digest();
  return `2.${iv.toString('base64')}|${ct.toString('base64')}|${mac.toString('base64')}`;
}

/** Bitwarden のパスワード保護エクスポートを node:crypto だけで組み立てる */
function makePasswordProtected(innerDoc, password, iterations = 600000) {
  const salt = crypto.randomBytes(16).toString('base64'); // 24文字の base64 文字列
  const prk = crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), Buffer.from(salt, 'utf8'), iterations, 32, 'sha256');
  const key = nodeStretch(prk);
  return JSON.stringify({
    encrypted: true,
    passwordProtected: true,
    salt,
    kdfType: 0,
    kdfIterations: iterations,
    encKeyValidation_DO_NOT_EDIT: nodeEncString(crypto.randomUUID(), key),
    data: nodeEncString(JSON.stringify(innerDoc), key),
  });
}

const SAMPLE = {
  encrypted: false,
  folders: [{ id: 'f1', name: '仕事' }],
  items: [
    {
      id: 'i1',
      type: 1,
      name: 'GitHub',
      notes: 'メモ',
      favorite: true,
      reprompt: 0,
      folderId: 'f1',
      collectionIds: null,
      fields: [
        { name: 'PIN', value: '1234', type: 1, linkedId: null },
        { name: 'memo', value: 'text', type: 0, linkedId: null },
      ],
      login: {
        uris: [
          { uri: 'https://github.com', match: null },
          { uri: 'github.com/login', match: 0 },
          { uri: 'androidapp://com.github', match: 3 },
        ],
        username: 'octocat',
        password: 'p@ss w/ pipe| and .dot',
        totp: 'otpauth://totp/GitHub:octocat?secret=ABC',
        fido2Credentials: [{ credentialId: 'x' }],
      },
      passwordHistory: [{ password: 'old1', lastUsedDate: '2025-01-02T03:04:05.678Z' }],
      creationDate: '2024-06-23T16:55:07.333Z',
      revisionDate: '2026-06-23T16:55:07.333Z',
      deletedDate: null,
    },
    {
      id: 'i2',
      type: 3,
      name: 'カード',
      notes: null,
      favorite: false,
      folderId: null,
      card: { cardholderName: 'TARO', brand: 'Visa', number: '4111111111111111', expMonth: '04', expYear: '2030', code: '123' },
      creationDate: '2025-01-01T00:00:00.000Z',
      revisionDate: '2025-01-01T00:00:00.000Z',
    },
    {
      id: 'i3',
      type: 2,
      name: 'ノート',
      notes: '複数行\nのメモ',
      secureNote: { type: 0 },
      favorite: false,
    },
    {
      id: 'i4',
      type: 8, // passport — 新しい型。未知として落とさず取り込むこと
      name: 'パスポート',
      passport: { passportNumber: 'TR1234567' },
      favorite: false,
    },
  ],
};

test('形式判別', () => {
  assert.equal(detectFormat(JSON.stringify(SAMPLE)), 'plain-json');
  assert.equal(detectFormat(makePasswordProtected(SAMPLE, 'pw')), 'password-protected');
  assert.equal(detectFormat(JSON.stringify({ encrypted: true, encKeyValidation_DO_NOT_EDIT: 'x', items: [] })), 'account-restricted');
  assert.equal(detectFormat('folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n'), 'csv');
  assert.equal(detectFormat('hello'), 'unknown');
  // BOM 付きでも判別できる
  assert.equal(detectFormat('﻿' + JSON.stringify(SAMPLE)), 'plain-json');
});

test('暗号化エクスポート: node:crypto で作ったものを @noble 実装で復号できる（実装系統をまたぐ検証）', () => {
  const raw = makePasswordProtected(SAMPLE, 'correct horse battery staple', 100000);
  const parsed = parseExport(raw, 'correct horse battery staple');
  assert.equal(parsed.format, 'password-protected');
  assert.equal(parsed.doc.items.length, 4);
  assert.equal(parsed.doc.items[0].login.password, 'p@ss w/ pipe| and .dot');
  assert.equal(parsed.doc.folders[0].name, '仕事');
});

test('暗号化エクスポート: パスワードが違えば MAC で弾かれる（平文の中身では判定しない）', () => {
  const raw = makePasswordProtected(SAMPLE, 'right-password');
  assert.throws(
    () => parseExport(raw, 'wrong-password'),
    (e) => e instanceof BitwardenImportError && e.code === 'bad_password',
  );
});

test('暗号化エクスポート: パスワード未指定は明示エラー', () => {
  const raw = makePasswordProtected(SAMPLE, 'pw');
  assert.throws(
    () => parseExport(raw),
    (e) => e.code === 'password_required',
  );
});

test('暗号化エクスポート: 暗号文を1バイト改竄すると弾かれる', () => {
  const doc = JSON.parse(makePasswordProtected(SAMPLE, 'pw'));
  const parts = doc.data.slice(2).split('|');
  const ct = Buffer.from(parts[1], 'base64');
  ct[0] ^= 1;
  parts[1] = ct.toString('base64');
  doc.data = '2.' + parts.join('|');
  assert.throws(
    () => parseExport(JSON.stringify(doc), 'pw'),
    (e) => e.code === 'bad_password',
  );
});

test('EncString: MAC 無しの型0 は復号を試みずに拒否する（padding oracle を作らない）', () => {
  const key = Buffer.alloc(64, 7);
  assert.throws(
    () => decryptEncString('0.aXY=|Y3Q=', key),
    (e) => e.code === 'bad_encstring',
  );
  assert.throws(
    () => decryptEncString('4.abc|def', key),
    (e) => e.code === 'bad_encstring',
  );
  assert.throws(() => decryptEncString('2.short|x|y', key), BitwardenImportError);
  assert.throws(() => decryptEncString('nodot', key), BitwardenImportError);
});

test('KDF: PBKDF2 の salt は base64 文字列の UTF-8 バイト（デコードしない）', () => {
  const doc = { salt: 'Oy0xcgVRzxQ+9NpB5GLehw==', kdfType: 0, kdfIterations: 5000 };
  const mine = deriveExportKey('pw', doc);
  const prk = crypto.pbkdf2Sync(Buffer.from('pw', 'utf8'), Buffer.from(doc.salt, 'utf8'), 5000, 32, 'sha256');
  assert.ok(Buffer.from(mine).equals(nodeStretch(prk)), 'node:crypto と一致すること');

  // base64 デコードした salt を使うと一致しない＝取り違えていないことの確認
  const wrong = crypto.pbkdf2Sync(Buffer.from('pw', 'utf8'), Buffer.from(doc.salt, 'base64'), 5000, 32, 'sha256');
  assert.ok(!Buffer.from(mine).equals(nodeStretch(wrong)));
});

test('KDF: 低すぎる反復回数は拒否する', () => {
  assert.throws(
    () => deriveExportKey('pw', { salt: 'x', kdfType: 0, kdfIterations: 100 }),
    (e) => e.code === 'bad_kdf',
  );
  assert.throws(
    () => deriveExportKey('pw', { salt: 'x', kdfType: 9, kdfIterations: 600000 }),
    (e) => e.code === 'bad_kdf',
  );
});

test('KDF: Argon2id 経路（salt を SHA-256 してから使う）', () => {
  const doc = { salt: 'AAAAAAAAAAAAAAAAAAAAAA==', kdfType: 1, kdfIterations: 2, kdfMemory: 16, kdfParallelism: 1 };
  const k = deriveExportKey('pw', doc);
  assert.equal(k.length, 64);
  // パラメータ欠落は明示エラー
  assert.throws(() => deriveExportKey('pw', { ...doc, kdfMemory: undefined }), BitwardenImportError);
  assert.throws(() => deriveExportKey('pw', { ...doc, kdfParallelism: 0 }), BitwardenImportError);
});

test('アカウント制限つきエクスポートは理由を示して拒否する', () => {
  const raw = JSON.stringify({ encrypted: true, encKeyValidation_DO_NOT_EDIT: '2.a|b|c', folders: [], items: [] });
  assert.throws(
    () => parseExport(raw, 'pw'),
    (e) => e.code === 'account_restricted' && /アカウント制限/.test(e.message),
  );
});

test('変換: 全種別が落ちずに入る', () => {
  const { items, warnings, stats } = toVaultItems(parseExport(JSON.stringify(SAMPLE)), 1_700_000_000);
  assert.equal(items.length, 4);
  assert.equal(stats.total, 4);

  const gh = items[0];
  assert.equal(gh.type, 'login');
  assert.equal(gh.name, 'GitHub');
  assert.equal(gh.username, 'octocat');
  assert.equal(gh.password, 'p@ss w/ pipe| and .dot');
  assert.equal(gh.folder, '仕事');
  assert.equal(gh.favorite, true);
  assert.equal(gh.fields.length, 2);
  assert.equal(gh.fields[0].hidden, true, 'type 1 は hidden');
  assert.equal(gh.history.length, 1);
  assert.equal(gh.history[0].password, 'old1');
  assert.equal(gh.createdAt, Math.floor(Date.parse('2024-06-23T16:55:07.333Z') / 1000));

  const card = items[1];
  assert.equal(card.type, 'card');
  assert.equal(card.extra.number, '4111111111111111');

  assert.equal(items[2].type, 'note');
  assert.equal(items[2].notes, '複数行\nのメモ');

  // passport（型8）は "other" として取り込み、元の型名を残す
  assert.equal(items[3].type, 'other');
  assert.equal(items[3].extra._bitwardenType, 'passport');
  assert.equal(items[3].extra.passportNumber, 'TR1234567');

  // 保存されたパスキーは移せないので警告する
  assert.ok(warnings.some((w) => /パスキー/.test(w)));
});

test('URI 正規化: 完全一致オリジンだけを残し、ワイルドカードを引き継がない', () => {
  const r = normalizeUris([
    { uri: 'https://example.com/login?x=1' },
    { uri: 'example.com' },
    { uri: 'https://sub.example.com' },
    { uri: 'http://localhost:8080/a' },
    { uri: 'androidapp://com.example' },
    { uri: '' },
    { uri: 'not a url at all ///' },
  ]);
  assert.deepEqual(r.origins, ['https://example.com', 'https://sub.example.com', 'http://localhost:8080']);
  assert.ok(r.dropped.includes('androidapp://com.example'));
  // サブドメインは別オリジンとして独立している（apex を継承しない）
  assert.ok(!r.origins.includes('https://*.example.com'));
});

test('CSV: 引用符・カンマ・改行を含むセルを壊さずに読む', () => {
  const csv = [
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
    '仕事,1,login,GH,"改行\nあり","PIN: 1234\nmemo: x",0,"https://a.com,https://b.com",user,"pa,ss",',
    ',,note,メモ,"引用符 "" 入り",,0,,,,',
  ].join('\n');
  const rows = parseCsv(csv);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].name, 'GH');
  assert.equal(rows[0].notes, '改行\nあり');
  assert.equal(rows[0].login_password, 'pa,ss');
  assert.equal(rows[1].notes, '引用符 " 入り');

  const { items, warnings, stats } = toVaultItems({ format: 'csv', rows }, 1);
  assert.equal(items.length, 2);
  assert.deepEqual(items[0].origins, ['https://a.com', 'https://b.com']);
  assert.equal(items[0].fields.length, 2);
  assert.equal(items[0].fields[0].name, 'PIN');
  assert.equal(items[0].fields[0].value, '1234');
  assert.equal(items[0].favorite, true);
  assert.equal(items[1].type, 'note');
  assert.equal(items[1].favorite, false, 'favorite は空欄＝false（0 ではない）');
  assert.ok(stats.csvLossy);
  assert.ok(warnings.some((w) => /CSV/.test(w)));
});

test('KDF: 上限を超えるパラメータは拒否する（悪意あるファイルでタブを固まらせない）', () => {
  assert.throws(
    () => deriveExportKey('pw', { salt: 'x', kdfType: 0, kdfIterations: 1_000_000_000 }),
    (e) => e.code === 'bad_kdf' && /範囲外/.test(e.message),
  );
  assert.throws(
    () => deriveExportKey('pw', { salt: 'x', kdfType: 1, kdfIterations: 3, kdfMemory: 4_000_000, kdfParallelism: 1 }),
    (e) => e.code === 'bad_kdf',
  );
  assert.throws(
    () => deriveExportKey('pw', { salt: 'x', kdfType: 1, kdfIterations: 9999, kdfMemory: 16, kdfParallelism: 1 }),
    (e) => e.code === 'bad_kdf',
  );
});

test('★ 悪意あるファイルでタブを固められない上限になっている', () => {
  // 仕様上の最大（1024MiB / t=10）をそのまま許すと、純JS の Argon2id では
  // 1時間以上かかり 1GiB を確保する＝ファイル1つで解錠中のタブを潰せる。
  assert.throws(
    () => deriveExportKey('pw', { salt: 'x', kdfType: 1, kdfIterations: 3, kdfMemory: 1024, kdfParallelism: 1 }),
    (e) => e.code === 'bad_kdf',
    'メモリ 1GiB が通ってしまう',
  );
  assert.throws(
    () => deriveExportKey('pw', { salt: 'x', kdfType: 0, kdfIterations: 9_000_000 }),
    (e) => e.code === 'bad_kdf',
  );
  // Bitwarden の既定（64MiB / t=3 / p=4）は当然通る
  assert.doesNotThrow(() =>
    deriveExportKey('pw', { salt: 'AAAAAAAAAAAAAAAAAAAAAA==', kdfType: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 }),
  );
});

test('★ salt が文字列でない不正ファイルも BitwardenImportError になる', () => {
  for (const bad of [{ salt: 123 }, { salt: null }, { salt: {} }, { salt: [] }, { salt: '' }]) {
    assert.throws(
      () => deriveExportKey('pw', { kdfType: 0, kdfIterations: 600000, ...bad }),
      (e) => e instanceof BitwardenImportError,
      `salt=${JSON.stringify(bad.salt)} で内部エラーが漏れている`,
    );
  }
});

test('CSV: 引用符が閉じていなければエラーにする（黙って切り捨てない）', () => {
  const csv = [
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
    ',,login,A,"閉じ忘れ,0,https://a.com,u,p,',
    ',,login,B,,,0,https://b.com,u2,p2,',
  ].join('\n');
  assert.throws(
    () => parseCsv(csv),
    (e) => e instanceof BitwardenImportError && e.code === 'bad_csv',
  );
});

test('URI 正規化: ワイルドカード・末尾ドットは取り込まず、落としたと報告する', () => {
  const r = normalizeUris([
    { uri: '*.example.com' },
    { uri: 'https://*.example.com' },
    { uri: 'https://example.com.' },
    { uri: '*' },
    { uri: 'https://ok.example.com' },
  ]);
  assert.deepEqual(r.origins, ['https://ok.example.com']);
  assert.equal(r.dropped.length, 4, `落とすべきものが残っている: ${r.origins.join(',')}`);
});

test('壊れた JSON でも内部エラーではなく BitwardenImportError になる', () => {
  const bad = [
    { encrypted: false, items: 'not-an-array' },
    { encrypted: false, items: [{ type: 1, name: 'x', login: 'nope' }] },
    { encrypted: false, items: [{ type: 1, name: 'x', login: { uris: 'nope' } }] },
    { encrypted: false, items: [{ type: 1, name: 'x', fields: 'nope' }] },
    { encrypted: false, items: ['nope'] },
    { encrypted: false, folders: 'nope', items: [] },
  ];
  for (const doc of bad) {
    assert.throws(
      () => toVaultItems(parseExport(JSON.stringify(doc)), 1),
      (e) => e instanceof BitwardenImportError,
      JSON.stringify(doc).slice(0, 60),
    );
  }
});

test('型が変な値が混ざっても "[object Object]" を保存しない', () => {
  const doc = {
    encrypted: false,
    items: [{ type: 1, name: { a: 1 }, notes: 42, login: { username: ['x'], password: null } }],
  };
  const { items } = toVaultItems(parseExport(JSON.stringify(doc)), 1);
  assert.equal(items[0].name, '');
  assert.equal(items[0].username, '');
  assert.equal(items[0].notes, '42');
});

test('CSV: 組織エクスポート（folder/favorite 列が無い）でも壊れない', () => {
  const csv = [
    'collections,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp',
    'Team,login,X,,,0,https://x.com,u,p,',
  ].join('\n');
  const { items } = toVaultItems({ format: 'csv', rows: parseCsv(csv) }, 1);
  assert.equal(items.length, 1);
  assert.equal(items[0].favorite, false);
  assert.equal(items[0].folder, '');
});
