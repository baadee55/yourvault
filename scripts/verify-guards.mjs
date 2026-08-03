/**
 * ============================================================================
 * verify-guards.mjs — 「そのテストは本当に何かを守っているか」を機械で確かめる
 * ============================================================================
 *
 * ★ なぜ要るか
 *   修正を入れたあとテストを書くと、**自分が直した所をちょうど通る**テストになりがちで、
 *   通っても何も保証していない。実際にそれをやった:
 *   「封筒を乱数にしたファイルを弾くようにした」とコミットに書いたが、テストは
 *   自分が検査したフィールドだけを壊していて、別の壊し方は素通りしていた。
 *
 *   守っていることの唯一の証拠は「**修正前のコードなら落ちる**」こと。
 *   ここではそれを実際に走らせて確かめる。
 *
 * ── やること ────────────────────────────────────────────────────────────────
 *   1. ★ 付きテストごとに「そのテストを追加したコミット」を git log -S で特定し、
 *      その **親コミット**（＝修正が入る直前の状態）を基準にする。
 *      ★ 基準を1点に固定してはいけない。テストごとに守っている対象が違うので、
 *        「公開時点」などを一律に使うと、それ以前に直したバグのテストが
 *        「通ってしまった＝守っていない」と誤判定される（実際に誤判定した）。
 *   2. その基準の作業ツリーを git worktree で取り出す（＝修正前のソース）
 *   3. そこへ **いまのテストだけ** を上書きコピーする
 *   4. テストを走らせ、★ が **落ちること** を確認する
 *
 *   ★ を付けるのは「これは退行防止（regression guard）だ」と主張するテストだけ。
 *   主張した以上、修正前に落ちなければ嘘なので、ここで落ちる。
 *   正常系の動作確認テスト（「復旧できる」等）に ★ を付けないこと。
 *
 * ── 使い方 ──────────────────────────────────────────────────────────────────
 *   node scripts/verify-guards.mjs            # 全 ★ を自動判定（推奨）
 *   node scripts/verify-guards.mjs HEAD~1     # 基準を明示（全 ★ をこの1点で見る）
 *
 *   終了コード 0 = 全ての ★ が基準で落ちた（＝全部ちゃんと守っている）
 *              1 = 守っていない ★ がある
 *
 * ── 注意 ────────────────────────────────────────────────────────────────────
 *   - 基準に存在しない機能を試すテストは、落ちるのではなく**エラーで死ぬ**。
 *     それも「落ちた」として数える（守っている証拠になる）。
 *   - 最初のコミットで入ったテストは親が無いので判定不能。★ を外すか、
 *     壊れていた側を再現する形に書き直すこと。
 * ============================================================================
 */

import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
/** 省略時は ★ ごとに「そのテストを追加したコミットの親」を自動で基準にする */
const BASE = process.argv[2] ?? null;

/** テストが入っているディレクトリ（基準ツリーへ上書きコピーする対象） */
const TEST_DIRS = ['core/test', 'core/testutil'];
/** ★ 付きテスト名を集める対象 */
const TEST_GLOB_DIR = path.join(ROOT, 'core', 'test');

const git = (...args) =>
  execFileSync('git', args, { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();

/**
 * 親コミットが無い（最初のコミットで入った）テスト用の、もう一つの証明方法。
 *
 * テストの直前にこう書いておくと、指定したソースの一部を**消して**走らせ、
 * そのテストが落ちることを確認する（＝そのコードが無いと守れないことの証明）:
 *
 *   // @guards-removal core/src/import/generic.js :: throw new BitwardenImportError(
 *
 * 「::」の右は、そのファイル内で**一意に決まる文字列**。その文字を含む行を削って試す。
 */
function collectRemovalGuards() {
  const map = new Map(); // testName -> {file, needle}
  for (const f of fs.readdirSync(TEST_GLOB_DIR).filter((n) => n.endsWith('.test.js'))) {
    const src = fs.readFileSync(path.join(TEST_GLOB_DIR, f), 'utf8');
    const re = /\/\/\s*@guards-removal\s+(\S+)\s*::\s*(.+?)\s*\r?\n(?:[^\n]*\r?\n){0,6}?\s*test\(\s*(['"])(★[^'"]*)\3/g;
    for (const m of src.matchAll(re)) map.set(m[4], { file: m[1], needle: m[2] });
  }
  return map;
}

/** 指定ファイルから needle を含む行を削って、そのテストが落ちるか見る */
function runWithLineRemoved(file, needle) {
  const tmp = path.join(ROOT, '.guardcheck');
  // ★ 前回の残骸を消すときも、必ずリンクを外してから。
  //   残骸に node_modules のジャンクションが残っていると、再帰削除が辿って
  //   **本物の node_modules を空にする**（実際にやった）。
  removeWorktree(tmp);
  try {
    git('worktree', 'add', '--detach', '--quiet', tmp, 'HEAD');
    const target = path.join(tmp, file);
    const before = fs.readFileSync(target, 'utf8');
    const lines = before.split(/\r?\n/);
    const kept = lines.filter((l) => !l.includes(needle));
    if (kept.length === lines.length) return { error: `needle が見つかりません: ${needle}` };
    fs.writeFileSync(target, kept.join('\n'), 'utf8');

    for (const d of TEST_DIRS) {
      const from = path.join(ROOT, d);
      if (fs.existsSync(from)) copyDir(from, path.join(tmp, d));
    }
    linkNodeModules(tmp);
    const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap'], {
      cwd: tmp,
      encoding: 'utf8',
      maxBuffer: 256 * 1024 * 1024,
    });
    return { results: parseResults((run.stdout ?? '') + (run.stderr ?? '')) };
  } finally {
    removeWorktree(tmp);
  }
}

function collectStarTests() {
  const names = [];
  for (const f of fs.readdirSync(TEST_GLOB_DIR).filter((n) => n.endsWith('.test.js'))) {
    const src = fs.readFileSync(path.join(TEST_GLOB_DIR, f), 'utf8');
    for (const m of src.matchAll(/^test\(\s*(['"])(★[^'"]*)\1/gm)) names.push(m[2]);
  }
  return names;
}

function copyDir(from, to) {
  fs.rmSync(to, { recursive: true, force: true });
  fs.cpSync(from, to, { recursive: true });
}

const NM = 'node_modules';

/**
 * 一時ツリーから本物の node_modules を参照できるようにする。
 *
 * ★ 危険。ここで作るのはディレクトリ接合（junction）で、**再帰削除がこれを辿ると
 *   リンク先の実体まで消える**。実際に `git worktree remove --force` が辿って
 *   本物の node_modules を空にした（npm ci で復旧した）。
 *   後片付けでは必ず `unlinkJunction()` を先に呼び、リンク自体だけを外すこと。
 */
function linkNodeModules(dir) {
  const nm = path.join(dir, NM);
  if (fs.existsSync(nm)) return;
  const r = spawnSync('cmd', ['/c', 'mklink', '/J', nm, path.join(ROOT, NM)], { encoding: 'utf8' });
  if (r.status !== 0) fs.symlinkSync(path.join(ROOT, NM), nm, 'junction');
}

/** リンクだけを外す（rmdir はリンク先を辿らない。fs.rmSync は辿るので使わない）。 */
function unlinkJunction(dir) {
  const nm = path.join(dir, NM);
  try {
    if (!fs.existsSync(nm)) return;
    // lstat で「リンクそのもの」を見る。実体ディレクトリなら触らない（安全側）。
    const st = fs.lstatSync(nm);
    if (st.isSymbolicLink() || st.isDirectory()) fs.rmdirSync(nm);
  } catch {
    spawnSync('cmd', ['/c', 'rmdir', nm], { encoding: 'utf8' });
  }
}

/** 一時ツリーを消す。必ずリンクを外してから消す。 */
function removeWorktree(dir) {
  unlinkJunction(dir);
  try {
    git('worktree', 'remove', '--force', dir);
  } catch {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  try {
    git('worktree', 'prune');
  } catch {
    /* 消えていれば十分 */
  }
}

/** node --test の TAP 出力から「テスト名 → 通ったか」を拾う */
function parseResults(out) {
  const res = new Map();
  // 例:  "not ok 12 - ★ …" / "ok 12 - ★ …"
  for (const m of out.matchAll(/^\s*(not ok|ok)\s+\d+\s*-\s*(.+?)\s*$/gm)) {
    const name = m[2].replace(/\s*#.*$/, '').trim();
    if (!name.startsWith('★')) continue;
    // 同名が複数あっても「1回でも通った」を通ったとみなす（甘い方に倒す＝見逃さない）
    res.set(name, (res.get(name) ?? false) || m[1] === 'ok');
  }
  return res;
}

/**
 * そのテスト名を追加したコミットを探し、その親を返す（＝修正が入る直前）。
 * 見つからない（＝まだコミットしていない）場合は HEAD を返す。
 */
function baselineFor(testName) {
  // -S は「その文字列の出現数が変わったコミット」を拾う。テスト名は一意なので十分。
  let shas;
  try {
    shas = git('log', '--format=%H', '-S', testName, '--', 'core/test').split('\n').filter(Boolean);
  } catch {
    return { ref: 'HEAD', reason: '未コミット' };
  }
  if (shas.length === 0) return { ref: 'HEAD', reason: '未コミット' };
  const introduced = shas[shas.length - 1]; // 一番古い＝追加したコミット
  try {
    return { ref: git('rev-parse', `${introduced}^`), reason: `${introduced.slice(0, 7)} の親` };
  } catch {
    return { ref: null, reason: '最初のコミットで入った（親が無い）' };
  }
}

function runAt(ref) {
  const tmp = path.join(ROOT, '.guardcheck');
  // ★ 前回の残骸を消すときも、必ずリンクを外してから。
  //   残骸に node_modules のジャンクションが残っていると、再帰削除が辿って
  //   **本物の node_modules を空にする**（実際にやった）。
  removeWorktree(tmp);
  try {
    git('worktree', 'add', '--detach', '--quiet', tmp, ref);
    for (const d of TEST_DIRS) {
      const from = path.join(ROOT, d);
      if (fs.existsSync(from)) copyDir(from, path.join(tmp, d));
    }
    linkNodeModules(tmp);
    const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap'], {
      cwd: tmp,
      encoding: 'utf8',
      maxBuffer: 256 * 1024 * 1024,
    });
    return parseResults((run.stdout ?? '') + (run.stderr ?? ''));
  } finally {
    removeWorktree(tmp);
  }
}

const stars = collectStarTests();
if (stars.length === 0) {
  console.error('★ 付きのテストが1件もありません。退行防止テストには ★ を付けてください。');
  process.exit(2);
}
console.log(`★ テスト: ${stars.length} 件\n`);

// テストごとの基準を決めて、同じ基準のものはまとめて1回で走らせる
const groups = new Map(); // ref -> {tests, reason}
const unverifiable = [];
for (const name of stars) {
  const b = BASE ? { ref: git('rev-parse', BASE), reason: '指定' } : baselineFor(name);
  if (!b.ref) {
    unverifiable.push({ name, reason: b.reason });
    continue;
  }
  if (!groups.has(b.ref)) groups.set(b.ref, { tests: [], reason: b.reason });
  groups.get(b.ref).tests.push(name);
}

const guarding = [];
const notGuarding = [];
for (const [ref, g] of groups) {
  const subject = git('log', '-1', '--format=%s', ref).slice(0, 48);
  console.log(`基準 ${ref.slice(0, 7)} (${g.reason}) — ${g.tests.length} 件を確認中… [${subject}]`);
  const results = runAt(ref);
  for (const name of g.tests) {
    // 実行されなかった＝ファイルごとエラーで死んだ＝守っている
    if (!results.has(name) || results.get(name) === false) guarding.push(name);
    else notGuarding.push({ name, ref: ref.slice(0, 7) });
  }
}

// 親コミットが無いものは「ガード行を消す」方式で証明する
const removalGuards = collectRemovalGuards();
const stillUnverifiable = [];
for (const u of unverifiable) {
  const spec = removalGuards.get(u.name);
  if (!spec) {
    stillUnverifiable.push(u);
    continue;
  }
  console.log(`削除検証 ${spec.file} から「${spec.needle.slice(0, 40)}」を消して確認中…`);
  const r = runWithLineRemoved(spec.file, spec.needle);
  if (r.error) {
    stillUnverifiable.push({ name: u.name, reason: r.error });
  } else if (!r.results.has(u.name) || r.results.get(u.name) === false) {
    guarding.push(u.name);
  } else {
    notGuarding.push({ name: u.name, ref: '削除しても通る' });
  }
}

console.log('');
for (const n of guarding) console.log(`  守っている     ${n}`);
for (const u of stillUnverifiable) console.log(`  ? 判定不能     ${u.name}   （${u.reason}）`);
for (const n of notGuarding) console.log(`  ✗ 守っていない ${n.name}   （${n.ref} でも通る）`);

console.log(
  `\n守っている ${guarding.length} / ${stars.length}` +
    (stillUnverifiable.length ? `（判定不能 ${stillUnverifiable.length}）` : ''),
);
if (notGuarding.length || stillUnverifiable.length) {
  console.log(
    '\n★ は「修正前なら落ちる」ことが証拠です。通ってしまった／判定できないものは、' +
      '\n壊れていた側を再現する形に書き直すか、★ を外してください（正常系の確認に ★ は付けない）。',
  );
}
process.exit(notGuarding.length ? 1 : 0);
