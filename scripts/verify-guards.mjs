/**
 * ============================================================================
 * verify-guards.mjs — 「そのテストは本当に何かを守っているか」を機械で確かめる
 * ============================================================================
 *
 * ★ なぜ要るか
 *   修正を入れたあとテストを書くと、**自分が直した所をちょうど通る**テストになりがちで、
 *   通っても何も保証していない。守っていることの唯一の証拠は
 *   「**修正前のコードなら落ちる**」こと。ここではそれを実際に走らせて確かめる。
 *
 * ★ この道具自身が嘘をついた（2026-08-03・監査で検出）
 *   初版は「TAP に出てこなかった＝ファイルごと死んだ＝守っている」と数えていた。
 *   ところが Node は **読み込みに失敗したファイルについては1行しか出さず、
 *   その中のテストは1件も TAP に現れない**（実測）。つまり基準時点に無かった
 *   シンボルを1つ import しただけで、**同じファイルの ★ が全部「守っている」に化ける**。
 *   `vaultclient.test.js` だけで13件が一度に無検証で通っていた。
 *   さらに `{ todo: true }`（＝本体が走らない）も `not ok … # TODO` として
 *   「落ちた」に数えていた。
 *
 *   → **分からないものは「守っている」にしない**。判定不能として報告し、終了コードも 1 にする。
 *     道具が「たぶん大丈夫」を言い始めたら、道具である意味が無い。
 *
 * ── 判定 ────────────────────────────────────────────────────────────────────
 *   基準（修正前）で走らせて:
 *     落ちた                        → 守っている
 *     通った                        → ✗ 守っていない（★を外すか、書き直す）
 *     todo / skip                   → ? 判定不能（本体が走っていない）
 *     TAP に出ない                  → ? 判定不能
 *        例外: そのファイル自体が「読み込み失敗」で落ちていて、かつ
 *              **そのファイルの ★ がその1件だけ**なら、守っていると数える
 *   さらに **現在のコードでは通ること**も確認する（片側だけでは退行防止にならない）。
 *
 * ── 書き方 ──────────────────────────────────────────────────────────────────
 *   退行防止テストの名前の先頭に `★` を付ける。正常系の確認には付けない。
 *   最初のコミットで入ったテスト（親コミットが無い）は、テストの直前に:
 *     // @guards-removal <リポジトリルートからの相対パス> :: <消す行に含まれる文字列>
 *   と書く。その行を削って落ちることで証明する。
 *   削除後に **構文が壊れていないこと**を `node --check` で確認する
 *   （壊れたら「意味を消した」のではなく「ファイルを壊した」だけなので証拠にならない）。
 *
 * ── 使い方 ──────────────────────────────────────────────────────────────────
 *   node scripts/verify-guards.mjs            # ★ ごとに基準を自動判定
 *   node scripts/verify-guards.mjs HEAD~1     # 基準を明示
 *   終了コード 0 = 全ての ★ が「守っている」と確定した場合のみ
 *
 * ── 安全 ────────────────────────────────────────────────────────────────────
 *   一時作業ツリーは **リポジトリの外**（OS の一時領域）に作る。
 *   node_modules は接合（junction）で参照するが、**再帰削除がこれを辿ると実体が消える**。
 *   実際に `git worktree remove --force` が辿って本物の node_modules を空にした。
 *   後片付けは必ず「リンクを rmdir で外す → 外れたか確認 → worktree を消す」の順。
 *   Ctrl+C でも外れるようにシグナルハンドラを張る。
 * ============================================================================
 */

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const BASE = process.argv[2] ?? null;

/** テストが入っているディレクトリ（基準ツリーへ上書きコピーする対象） */
const TEST_DIRS = ['core/test', 'core/testutil'];
const TEST_GLOB_DIR = path.join(ROOT, 'core', 'test');
const NM = 'node_modules';

const git = (...args) =>
  execFileSync('git', args, { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();

// ---------------------------------------------------------------------------
// 一時作業ツリー（リポジトリの外に作る）
// ---------------------------------------------------------------------------

const live = new Set(); // 後片付けが必要なディレクトリ

function newTmpDir() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'guardcheck-'));
  fs.rmSync(d, { recursive: true, force: true }); // git worktree add は空でない場所を嫌う
  return d;
}

function linkNodeModules(dir) {
  const nm = path.join(dir, NM);
  if (fs.existsSync(nm)) return;
  const r = spawnSync('cmd', ['/c', 'mklink', '/J', nm, path.join(ROOT, NM)], { encoding: 'utf8' });
  if (r.status !== 0) fs.symlinkSync(path.join(ROOT, NM), nm, 'junction');
}

/** リンクだけを外す。外れたかを必ず確認して返す（fs.rmSync は辿るので使わない）。 */
function unlinkJunction(dir) {
  const nm = path.join(dir, NM);
  if (!fs.existsSync(nm)) return true;
  try {
    fs.rmdirSync(nm);
  } catch {
    spawnSync('cmd', ['/c', 'rmdir', nm], { encoding: 'utf8' });
  }
  return !fs.existsSync(nm);
}

function removeWorktree(dir) {
  if (!dir || !fs.existsSync(dir)) {
    live.delete(dir);
    return;
  }
  if (!unlinkJunction(dir)) {
    // ★ 外せなかったら消しに行かない。辿られて実体が消えるくらいなら残す。
    console.error(`\n⚠️ ${path.join(dir, NM)} の接合を外せませんでした。`);
    console.error('   実体を巻き込む恐れがあるため、この一時ツリーは削除しません。手で確認してください。');
    live.delete(dir);
    return;
  }
  try {
    git('worktree', 'remove', '--force', dir);
  } catch {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  // ★ ここまでで実体が消えていても、git の登録が残ることがある（実際に残った）。
  //   残すと次回以降 `git worktree list` に幽霊が並び、add も失敗しうる。
  if (fs.existsSync(dir)) fs.rmSync(dir, { recursive: true, force: true });
  try {
    git('worktree', 'prune');
  } catch {
    /* 消えていれば十分 */
  }
  live.delete(dir);
}

function cleanupAll() {
  for (const d of [...live]) removeWorktree(d);
}
for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
  process.on(sig, () => {
    cleanupAll();
    process.exit(130);
  });
}
process.on('uncaughtException', (e) => {
  cleanupAll();
  throw e;
});

function copyDir(from, to) {
  fs.rmSync(to, { recursive: true, force: true });
  fs.cpSync(from, to, { recursive: true });
}

// ---------------------------------------------------------------------------
// テストの収集と TAP の解釈
// ---------------------------------------------------------------------------

/** ★ 付きテストを {name, file} で集める */
function collectStarTests() {
  const out = [];
  for (const f of fs.readdirSync(TEST_GLOB_DIR).filter((n) => n.endsWith('.test.js'))) {
    const src = fs.readFileSync(path.join(TEST_GLOB_DIR, f), 'utf8');
    for (const m of src.matchAll(/^test\(\s*(['"])(★[^'"]*)\1/gm)) out.push({ name: m[2], file: f });
  }
  return out;
}

/**
 * TAP を読む。
 * ★ ディレクティブ（# TODO / # SKIP）は**捨てずに拾う**。
 *   todo は「落ちた」ように見えるが本体が走っていないので、証拠にならない。
 */
function parseResults(o) {
  const tests = new Map(); // 名前 -> {ok, directive}
  const deadFiles = new Set(); // 読み込みに失敗したテストファイル
  for (const m of o.matchAll(/^\s*(not ok|ok)\s+\d+\s*-\s*(.+?)\s*$/gm)) {
    const raw = m[2];
    const directive = raw.match(/#\s*(TODO|SKIP)\b/i)?.[1]?.toUpperCase() ?? null;
    const name = raw.replace(/\s*#\s*(TODO|SKIP)\b.*$/i, '').trim();
    if (/\.test\.js$/.test(name.replace(/\\/g, '/'))) {
      if (m[1] === 'not ok') deadFiles.add(path.basename(name.replace(/\\/g, '/')));
      continue;
    }
    if (!name.startsWith('★')) continue;
    const prev = tests.get(name);
    tests.set(name, { ok: (prev?.ok ?? false) || m[1] === 'ok', directive: prev?.directive ?? directive });
  }
  return { tests, deadFiles };
}

function runTestsIn(dir) {
  const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap'], {
    cwd: dir,
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
  });
  const out = (run.stdout ?? '') + (run.stderr ?? '');
  // ★ 走らなかった（起動失敗・バッファ溢れ等）を「全部落ちた」と誤読しない
  const sane = run.status !== null && /^\s*(not ok|ok)\s+\d+/m.test(out);
  return { ...parseResults(out), sane, raw: out };
}

/** 作業ツリーの現物を上書きしたい範囲（テスト＋ソース＋道具） */
const SRC_DIRS = ['core/src', 'extension/src', 'scripts'];

/**
 * @param {string} ref 取り出すコミット
 * @param {boolean} withCurrentSrc 現在の作業ツリーのソースも上書きするか
 *   （@guards-removal は「いまのコード」からガード行を消したいので true）
 */
function prepareTree(ref, withCurrentSrc = false) {
  const tmp = newTmpDir();
  live.add(tmp);
  git('worktree', 'add', '--detach', '--quiet', tmp, ref);
  const dirs = withCurrentSrc ? [...TEST_DIRS, ...SRC_DIRS] : TEST_DIRS;
  for (const d of dirs) {
    const from = path.join(ROOT, d);
    if (fs.existsSync(from)) copyDir(from, path.join(tmp, d));
  }
  linkNodeModules(tmp);
  return tmp;
}

/** 基準ツリーで走らせる */
function runAt(ref) {
  const tmp = prepareTree(ref);
  try {
    return runTestsIn(tmp);
  } finally {
    removeWorktree(tmp);
  }
}

/**
 * @guards-removal 用: 指定行を削って走らせる。
 * ★ パスは必ず一時ツリー内に収まることを確認する（`../` で実ソースを壊せてしまう）。
 * ★ 削除後に構文が壊れていないことを確認する（壊れたら証拠にならない）。
 * ★ 2行以上消えたら失敗にする（意図より広く消している）。
 */
function runWithLineRemoved(file, needle) {
  const tmp = prepareTree('HEAD', true); // ソースも「いまの作業ツリー」に合わせる
  try {
    const target = path.resolve(tmp, file);
    if (!target.startsWith(path.resolve(tmp) + path.sep)) {
      return { error: `@guards-removal のパスが作業ツリーの外を指しています: ${file}` };
    }
    if (!fs.existsSync(target)) return { error: `@guards-removal のファイルがありません: ${file}` };

    const lines = fs.readFileSync(target, 'utf8').split(/\r?\n/);
    const kept = lines.filter((l) => !l.includes(needle));
    const removed = lines.length - kept.length;
    if (removed === 0) return { error: `needle が見つかりません: ${needle}` };
    if (removed > 1) return { error: `needle が ${removed} 行に一致します（1行に絞ってください）: ${needle}` };
    fs.writeFileSync(target, kept.join('\n'), 'utf8');

    const chk = spawnSync(process.execPath, ['--check', target], { encoding: 'utf8' });
    if (chk.status !== 0) {
      return {
        error:
          '削除するとファイルの構文が壊れます（' +
          (chk.stderr.match(/SyntaxError[^\n]*/)?.[0] ?? 'parse error') +
          '）。「意味を消した」証拠になりません',
      };
    }
    return runTestsIn(tmp);
  } finally {
    removeWorktree(tmp);
  }
}

// ---------------------------------------------------------------------------
// 基準コミットの決定
// ---------------------------------------------------------------------------

/**
 * そのテスト名を追加したコミットを探し、その親を返す。
 * ★ -S は部分一致なので、**そのコミットが本当に `test('<名前>'` を足しているか**を確認する。
 *   別テストの名前の一部だった場合、古すぎる基準を選んで「無関係な理由で落ちた」を
 *   「守っている」と誤読する。
 */
function baselineFor(testName) {
  let shas;
  try {
    shas = git('log', '--format=%H', '-S', testName, '--', 'core/test').split('\n').filter(Boolean);
  } catch {
    return { ref: null, reason: '履歴を辿れない' };
  }
  if (shas.length === 0) return { ref: null, reason: '未コミット（先にコミットすること）' };

  // 一番古いものから見て、実際に宣言行を追加しているコミットを採る
  for (let i = shas.length - 1; i >= 0; i--) {
    let diff = '';
    try {
      diff = execFileSync('git', ['show', '--format=', '--unified=0', shas[i], '--', 'core/test'], {
        cwd: ROOT,
        encoding: 'utf8',
        maxBuffer: 64 * 1024 * 1024,
        stdio: ['ignore', 'pipe', 'ignore'],
      });
    } catch {
      continue;
    }
    const adds = diff.split(/\r?\n/).filter((l) => l.startsWith('+') && !l.startsWith('+++'));
    const declares = adds.some((l) => /^\+\s*test\(\s*(['"])(.+?)\1/.exec(l)?.[2] === testName);
    if (!declares) continue;
    try {
      return { ref: git('rev-parse', `${shas[i]}^`), reason: `${shas[i].slice(0, 7)} の親` };
    } catch {
      return { ref: null, reason: '最初のコミットで入った（親が無い）' };
    }
  }
  return { ref: null, reason: '宣言を追加したコミットを特定できない' };
}

// ---------------------------------------------------------------------------

const stars = collectStarTests();
if (stars.length === 0) {
  console.error('★ 付きのテストが1件もありません。退行防止テストには ★ を付けてください。');
  process.exit(2);
}
/** ファイルごとの ★ 件数（「ファイルごと死んだ」を証拠にできるのは1件だけの時） */
const starsPerFile = new Map();
for (const s of stars) starsPerFile.set(s.file, (starsPerFile.get(s.file) ?? 0) + 1);

console.log(`★ テスト: ${stars.length} 件\n`);

const guarding = [];
const notGuarding = [];
const unknown = [];

// --- 0) まず現在のコードで全部通ることを確かめる（片側だけでは証拠にならない）------
//   ★ ここは **作業ツリーそのもの**で走らせる。HEAD の worktree を使うと
//     未コミットの修正が入っておらず、直したばかりのものを「通っていない」と誤報する
//     （実際に誤報した）。開発者にとって「現在のコード」は手元の状態のこと。
console.log('現在のコード（作業ツリー）で ★ が通ることを確認中…');
{
  const cur = runTestsIn(ROOT);
  if (!cur.sane) {
    console.error('現在のコードでテストを走らせられませんでした。先に npm test を通してください。');
    process.exit(2);
  }
  const bad = stars.filter((s) => {
    const r = cur.tests.get(s.name);
    return !r || !r.ok || r.directive;
  });
  if (bad.length) {
    console.error('\n現在のコードで通っていない／本体が走っていない ★ があります:');
    for (const b of bad) {
      const r = cur.tests.get(b.name);
      console.error(`  ${b.name}  （${!r ? 'TAP に出ない' : r.directive ? r.directive : '失敗'}）`);
    }
    console.error('\n退行防止テストは「修正前は落ちる」「今は通る」の両方が要ります。');
    process.exit(1);
  }
  console.log('  すべて通過\n');
}

// --- 1) 基準ごとに走らせる --------------------------------------------------
const groups = new Map();
const needRemoval = [];
for (const s of stars) {
  const b = BASE ? { ref: git('rev-parse', BASE), reason: '指定' } : baselineFor(s.name);
  if (!b.ref) {
    needRemoval.push({ ...s, reason: b.reason });
    continue;
  }
  if (!groups.has(b.ref)) groups.set(b.ref, { tests: [], reason: b.reason });
  groups.get(b.ref).tests.push(s);
}

/** 基準での結果1件を判定する */
function judge(s, res) {
  const r = res.tests.get(s.name);
  if (r && r.directive) return { verdict: 'unknown', why: `${r.directive}（本体が走っていない）` };
  if (r) return r.ok ? { verdict: 'no', why: '基準でも通る' } : { verdict: 'yes' };
  // TAP に出なかった
  if (res.deadFiles.has(s.file)) {
    if (starsPerFile.get(s.file) === 1) return { verdict: 'yes', why: 'ファイルごと読み込み失敗（★はこの1件のみ）' };
    return {
      verdict: 'unknown',
      why: `${s.file} がファイルごと読み込み失敗（★が ${starsPerFile.get(s.file)} 件あるのでどれが原因か不明）`,
    };
  }
  return { verdict: 'unknown', why: 'TAP に出てこない' };
}

for (const [ref, g] of groups) {
  const subject = git('log', '-1', '--format=%s', ref).slice(0, 46);
  console.log(`基準 ${ref.slice(0, 7)} (${g.reason}) — ${g.tests.length} 件 [${subject}]`);
  const res = runAt(ref);
  if (!res.sane) {
    for (const s of g.tests) unknown.push({ ...s, why: '基準でテストを実行できなかった' });
    continue;
  }
  for (const s of g.tests) {
    const j = judge(s, res);
    if (j.verdict === 'yes') guarding.push({ ...s, why: j.why });
    else if (j.verdict === 'no') notGuarding.push({ ...s, why: j.why, ref: ref.slice(0, 7) });
    else unknown.push({ ...s, why: j.why });
  }
}

// --- 2) 親コミットが無いものは「ガード行を消す」方式で ------------------------
function removalSpecFor(name) {
  for (const f of fs.readdirSync(TEST_GLOB_DIR).filter((n) => n.endsWith('.test.js'))) {
    const src = fs.readFileSync(path.join(TEST_GLOB_DIR, f), 'utf8');
    const re = /\/\/\s*@guards-removal\s+(\S+)\s*::\s*(.+?)\s*\r?\n(?:[^\n]*\r?\n){0,6}?\s*test\(\s*(['"])(★[^'"]*)\3/g;
    for (const m of src.matchAll(re)) if (m[4] === name) return { file: m[1], needle: m[2] };
  }
  return null;
}

for (const s of needRemoval) {
  const spec = removalSpecFor(s.name);
  if (!spec) {
    unknown.push({ ...s, why: `${s.reason}。@guards-removal も書かれていない` });
    continue;
  }
  console.log(`削除検証 ${spec.file} ← 「${spec.needle.slice(0, 44)}」`);
  const res = runWithLineRemoved(spec.file, spec.needle);
  if (res.error) {
    unknown.push({ ...s, why: res.error });
    continue;
  }
  if (!res.sane) {
    unknown.push({ ...s, why: '削除後にテストを実行できなかった' });
    continue;
  }
  const j = judge(s, res);
  if (j.verdict === 'yes') guarding.push({ ...s, why: j.why ?? 'ガード行を消すと落ちる' });
  else if (j.verdict === 'no') notGuarding.push({ ...s, why: 'ガード行を消しても通る', ref: '削除検証' });
  else unknown.push({ ...s, why: j.why });
}

// ---------------------------------------------------------------------------

console.log('');
for (const g of guarding) console.log(`  守っている     ${g.name}${g.why ? `   （${g.why}）` : ''}`);
for (const u of unknown) console.log(`  ? 判定不能     ${u.name}   （${u.why}）`);
for (const n of notGuarding) console.log(`  ✗ 守っていない ${n.name}   （${n.why}）`);

console.log(
  `\n守っている ${guarding.length} / ${stars.length}` +
    (unknown.length ? ` ／ 判定不能 ${unknown.length}` : '') +
    (notGuarding.length ? ` ／ 守っていない ${notGuarding.length}` : ''),
);
if (notGuarding.length || unknown.length) {
  console.log(
    '\n★ は「修正前なら落ちる」「今は通る」の両方が証拠です。' +
      '\n判定不能を「たぶん大丈夫」で通さないこと（この道具が一度それをやって、13件を無検証で通した）。',
  );
}
cleanupAll();
process.exit(notGuarding.length || unknown.length ? 1 : 0);
