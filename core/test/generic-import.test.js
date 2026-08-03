import test from 'node:test';
import assert from 'node:assert/strict';

/**
 * 他のパスワードマネージャからの CSV 取り込み。
 *
 * ★ 製品ごとの分岐を書かない設計なので、テストも「実際の各社のヘッダを食わせて
 *   意味が正しく推定されるか」を並べる形にする。
 *   知らない製品でも列名が常識的なら通ることを最後に確認する。
 */

import { importAny, BitwardenImportError } from '../src/import/index.js';
import { mapColumns, guessSource, importGenericCsv } from '../src/import/generic.js';
import { parseCsv } from '../src/import/bitwarden.js';

const NOW = 1_700_000_000;

function csv(lines) {
  return lines.join('\r\n') + '\r\n';
}

test('列マッピング: 各社のヘッダで意味が取れる', () => {
  const cases = [
    // Chrome / Edge
    ['name,url,username,password,note', { name: 'name', url: 'url', username: 'username', password: 'password', notes: 'note' }],
    // LastPass
    ['url,username,password,totp,extra,name,grouping,fav', { url: 'url', username: 'username', password: 'password', totp: 'totp', name: 'name' }],
    // KeePass
    ['"Group","Title","Username","Password","URL","Notes"', { folder: 'Group', name: 'Title', username: 'Username', password: 'Password', url: 'URL', notes: 'Notes' }],
    // 1Password / Apple
    ['Title,Url,Username,Password,Notes,OTPAuth', { name: 'Title', url: 'Url', username: 'Username', password: 'Password', notes: 'Notes', totp: 'OTPAuth' }],
    // Dashlane
    ['username,title,password,note,url,category,otpSecret', { username: 'username', name: 'title', password: 'password', notes: 'note', url: 'url', totp: 'otpSecret' }],
    // Proton Pass
    ['type,name,url,username,password,note,totp,vault', { name: 'name', url: 'url', username: 'username', password: 'password', notes: 'note', totp: 'totp' }],
  ];
  for (const [header, want] of cases) {
    const headers = header.replace(/"/g, '').split(',');
    const { map } = mapColumns(headers);
    for (const [k, v] of Object.entries(want)) {
      assert.equal(map[k], v, `${header} → ${k}`);
    }
  }
});

test('Chrome の CSV を取り込める', () => {
  const raw = csv([
    'name,url,username,password,note',
    'GitHub,https://github.com/login,octocat,hunter2,my note',
    'Bank,https://bank.example.jp/,taro,p@ss,',
  ]);
  const { items, stats, source } = importAny(raw, undefined, NOW);
  assert.equal(items.length, 2);
  assert.equal(items[0].name, 'GitHub');
  assert.equal(items[0].username, 'octocat');
  assert.equal(items[0].password, 'hunter2');
  // URL はパスを落として完全一致オリジンにする
  assert.deepEqual(items[0].origins, ['https://github.com']);
  assert.deepEqual(items[1].origins, ['https://bank.example.jp']);
  assert.equal(stats.total, 2);
  assert.match(source, /Chrome|CSV/);
});

test('KeePass の CSV（引用符つき・フォルダあり）を取り込める', () => {
  const raw = csv([
    '"Group","Title","Username","Password","URL","Notes"',
    '"Root/Web","GitHub","octocat","hunter2","https://github.com","line1',
    'line2"',
  ]);
  const { items } = importAny(raw, undefined, NOW);
  assert.equal(items.length, 1);
  assert.equal(items[0].folder, 'Root/Web');
  assert.equal(items[0].notes, 'line1\nline2');
});

test('LastPass の CSV（TOTP つき・複数URLなし）を取り込める', () => {
  const raw = csv([
    'url,username,password,totp,extra,name,grouping,fav',
    'https://x.com,u1,p1,JBSWY3DPEHPK3PXP,memo,X,Social,1',
  ]);
  const { items } = importAny(raw, undefined, NOW);
  assert.equal(items[0].totp, 'JBSWY3DPEHPK3PXP');
  assert.equal(items[0].favorite, true);
  assert.equal(items[0].folder, 'Social');
});

test('複数URLが1セルに入っていても分割する', () => {
  const raw = csv([
    'name,url,username,password',
    'Multi,"https://a.com https://b.com",u,p',
  ]);
  const { items } = importAny(raw, undefined, NOW);
  assert.deepEqual(items[0].origins, ['https://a.com', 'https://b.com']);
});

test('ワイルドカードや不正な URL は取り込まず警告する', () => {
  const raw = csv([
    'name,url,username,password',
    'W,"https://*.example.com https://ok.example.com",u,p',
  ]);
  const { items, warnings, stats } = importAny(raw, undefined, NOW);
  assert.deepEqual(items[0].origins, ['https://ok.example.com']);
  assert.equal(stats.droppedUris, 1);
  assert.ok(warnings.some((w) => w.includes('*.example.com')));
});

test('意味の分からない列は捨てずに残す（移行で情報を失わない）', () => {
  const raw = csv([
    'name,url,username,password,SomethingWeird,another_col',
    'A,https://a.com,u,p,keepme,alsokeep',
  ]);
  const { items, warnings } = importAny(raw, undefined, NOW);
  assert.equal(items[0].extra.SomethingWeird, 'keepme');
  assert.equal(items[0].extra.another_col, 'alsokeep');
  assert.ok(warnings.some((w) => w.includes('SomethingWeird')));
});

// @guards-removal core/src/import/generic.js :: if (!map.password && !map.totp) {
test('★ パスワード列が無い CSV は「0件成功」にせず明示的に失敗する', () => {
  // 取り込めたつもりで元ファイルを消される事故を防ぐ
  const raw = csv(['name,url,memo', 'A,https://a.com,hello']);
  assert.throws(
    () => importAny(raw, undefined, NOW),
    (e) => e instanceof BitwardenImportError && e.code === 'no_password_column',
  );
});

test('ヘッダだけの CSV も明示的に失敗する', () => {
  assert.throws(
    () => importGenericCsv(csv(['name,url,username,password']), NOW),
    (e) => e.code === 'empty',
  );
});

test('引用符が閉じていない CSV は黙って切り捨てない', () => {
  const raw = csv(['name,url,username,password', 'A,"https://a.com,u,p', 'B,https://b.com,u2,p2']);
  assert.throws(() => importAny(raw, undefined, NOW), (e) => e.code === 'bad_csv');
});

test('知らない製品でも列名が常識的なら通る', () => {
  const raw = csv([
    'Account Name,Web Site,Login,Secret,Comment',
    'MyThing,https://thing.example,alice,s3cret,note here',
  ]);
  const { items, source } = importAny(raw, undefined, NOW);
  assert.equal(items[0].name, 'MyThing');
  assert.equal(items[0].username, 'alice');
  assert.equal(items[0].password, 's3cret');
  assert.equal(items[0].notes, 'note here');
  assert.deepEqual(items[0].origins, ['https://thing.example']);
  assert.match(source, /自動判別/);
});

test('Bitwarden の JSON はこれまで通り専用処理に回る', () => {
  const doc = {
    encrypted: false,
    folders: [{ id: 'f1', name: 'Work' }],
    items: [
      {
        id: 'i1', type: 1, name: 'GH', favorite: false, folderId: 'f1',
        login: { uris: [{ uri: 'https://github.com' }], username: 'octocat', password: 'hunter2' },
      },
    ],
  };
  const { items, source, encrypted } = importAny(JSON.stringify(doc), undefined, NOW);
  assert.equal(items.length, 1);
  assert.equal(items[0].folder, 'Work');
  assert.equal(encrypted, false);
  assert.match(source, /Bitwarden JSON/);
});

test('対応していない JSON は理由を示して拒否する', () => {
  assert.throws(
    () => importAny(JSON.stringify({ hello: 'world' }), undefined, NOW),
    (e) => e.code === 'unknown_format',
  );
});

// @guards-removal core/src/import/generic.js :: return !!bad && bad.some((w) => columnNorm.includes(w));
test('★ password_hint をパスワードとして取り込まない（静かに壊れる事故）', () => {
  // 完全一致の password 列が無い CSV で、部分一致がヒントを拾ってしまう問題
  const headers = ['name', 'url', 'username', 'password_hint', 'password_strength'];
  const { map } = mapColumns(headers);
  assert.equal(map.password, undefined, `password に ${map.password} が割り当てられた`);

  // パスワード列が実質無いので、取り込み自体が明示的に失敗する
  const raw = csv([headers.join(','), 'A,https://a.com,u,"my dog name",weak']);
  assert.throws(
    () => importAny(raw, undefined, NOW),
    (e) => e.code === 'no_password_column',
  );
});

test('本物の password 列があれば、hint 列に惑わされない', () => {
  const headers = ['name', 'url', 'username', 'password', 'password_hint'];
  const { map } = mapColumns(headers);
  assert.equal(map.password, 'password');
  const raw = csv([headers.join(','), 'A,https://a.com,u,realpass,"my dog"']);
  const { items } = importAny(raw, undefined, NOW);
  assert.equal(items[0].password, 'realpass');
  assert.equal(items[0].extra.password_hint, 'my dog');
});

test('★ Bitwarden CSV 判定の枝も「0件成功」にしない', () => {
  // detectFormat は login_uri / login_username / login_password の「どれか1つ」で
  // Bitwarden CSV と判定するので、パスワード列の無いファイルもこの枝に来る。
  // 汎用CSV側にだけ保護があり、この枝は素通りしていた（監査で検出）。
  const headerOnly = csv(['folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp']);
  assert.throws(() => importAny(headerOnly, undefined, NOW), (e) => e.code === 'empty');

  const noPassword = csv([
    'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username',
    ',,login,A,,,0,https://a.com,user',
  ]);
  assert.throws(
    () => importAny(noPassword, undefined, NOW),
    (e) => e.code === 'no_password_column',
    'パスワードが1件も無いのに成功として返している',
  );
});

test('★ 同名の列があってもパスワードが空で上書きされない', () => {
  // 末尾に空の重複列があると、後ろが前を上書きして password が '' になり、
  // それでも「取り込み成功」と表示されていた（監査で検出）。
  const rows = parseCsv(csv(['name,password,password', 'A,realpass,']));
  assert.equal(rows[0].password, 'realpass');
  assert.equal(rows[0]['password#2'], '');

  const { items } = importAny(csv(['name,url,username,password,password', 'A,https://a.com,u,realpass,']), undefined, NOW);
  assert.equal(items[0].password, 'realpass', 'パスワードが空で上書きされている');
});

test('製品の推定は表示用（処理の分岐には使わない）', () => {
  assert.match(guessSource(['url', 'username', 'password', 'totp', 'extra', 'name', 'grouping', 'fav']), /LastPass/);
  assert.match(guessSource(['Group', 'Title', 'Username', 'Password', 'URL', 'Notes']), /KeePass/);
  assert.match(guessSource(['zzz', 'yyy']), /自動判別/);
});
