/**
 * vault.js — 保管庫の画面（タブで開く）
 *
 * ★ WebAuthn のセレモニーは必ずこの画面で行う。
 *   ポップアップでは Chrome の認証ダイアログが見切れ、フォーカスを失うと
 *   promise が永久に解決しない。Service Worker には navigator.credentials が無い。
 *
 * ★ サーバレス版の一番大事な UI 要素は「未バックアップ警告」。
 *   拡張のストレージが消えたらバックアップファイルが唯一の命綱なので、
 *   保存のたびに目立つ警告を出し続ける。
 *
 * ★ 画面に出る文字列はここに直書きしない。すべて i18n.js のカタログから引く。
 */

import * as vc from '../vaultclient.js';
import { importAny, BitwardenImportError } from '../../../core/src/import/index.js';
import { buildPlaintextExport, buildPlaintextCsv, parseArchive, ArchiveError } from '../../../core/src/archive.js';
import { newItem } from '../../../core/src/vault.js';
import * as session from '../session.js';
import { getDeviceId } from '../device.js';
import { t, applyDom, initLang, saveLang, getLang } from '../i18n.js';

const $ = (id) => document.getElementById(id);
let items = [];
let meta = {};
let editingId = null;
let restoreArchiveText = null;
let restoreMode = 'enroll';
// この画面が読み込んだ保管庫の版。保存時に照合して、別画面の変更を踏み潰さない。
let loadedSeq = null;

// ---------------------------------------------------------------------------
function show(id) {
  for (const s of document.querySelectorAll('section')) s.classList.toggle('on', s.id === id);
}

function banner(html, cls = 'ok') {
  $('banner').innerHTML = html ? `<div class="${cls}">${html}</div>` : '';
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

/**
 * 操作中はボタンを止める。dialog 内は対象外
 * （復旧キット表示中に「保存」まで押せなくなると、キットを残せずに閉じる事故になる）。
 */
function busy(on, label) {
  for (const b of document.querySelectorAll('section button')) b.disabled = on;
  $('btn-lang').disabled = on;
  if (on && label) banner(esc(label), 'warn');
}

async function guard(label, fn) {
  try {
    busy(true, label);
    banner('');
    await fn();
  } catch (e) {
    if (e instanceof vc.ConflictError) {
      banner(t('errConflict', e.baseSeq, e.currentSeq), 'err');
    } else if (e instanceof vc.RollbackError) {
      banner(`${t('errRollback')}<br>${esc(e.message)}`, 'err');
    } else if (e instanceof vc.SignatureError) {
      banner(t('errSignature'), 'err');
    } else if (e instanceof vc.PasskeyError || e instanceof ArchiveError || e instanceof BitwardenImportError) {
      banner(esc(e.message), 'err');
    } else if (e?.code === 'slot_tampered') {
      banner(t('errSlotTampered'), 'err');
    } else if (e?.code === 'device_secret_lost') {
      banner(t('errDeviceSecretLost'), 'err');
    } else if (e?.message === 'locked') {
      banner(t('errLocked'), 'err');
    } else {
      banner(esc(e?.message ?? String(e)), 'err');
    }
  } finally {
    busy(false);
  }
}

/**
 * ファイルを保存する。**完了するまで解決しない**。
 *
 * ★ 以前は `<a download>` をクリックして即「保存した」ことにしていた。
 *   それは事実ではない:
 *     - 「保存先を毎回確認する」設定なら Save-As が出る。利用者が取り消せば1バイトも書かれない
 *     - USBメモリまで辿るのに 10 秒を超えると、以前は blob URL を先に revoke していたので
 *       ダウンロードが失敗していた
 *   それでも「バックアップ済み」の緑バナーが出ていた。
 *   この製品では **バックアップファイルが保管庫の本体**なので、
 *   ここで嘘をつくと安全指標そのものが逆効果になる。
 *   chrome.downloads で実際に complete を待つ。
 */
function download(filename, text, mime = 'application/json') {
  const url = URL.createObjectURL(new Blob([text], { type: mime }));
  return new Promise((resolve, reject) => {
    chrome.downloads.download({ url, filename, saveAs: true }, (id) => {
      if (chrome.runtime.lastError || id === undefined) {
        URL.revokeObjectURL(url);
        reject(new Error(chrome.runtime.lastError?.message ?? 'download did not start'));
        return;
      }
      const done = (ok, msg) => {
        chrome.downloads.onChanged.removeListener(onChanged);
        URL.revokeObjectURL(url);
        ok ? resolve() : reject(new Error(msg));
      };
      const onChanged = (d) => {
        if (d.id !== id || !d.state) return;
        if (d.state.current === 'complete') done(true);
        else if (d.state.current === 'interrupted') done(false, 'download was cancelled or interrupted');
      };
      chrome.downloads.onChanged.addListener(onChanged);
    });
  });
}

/**
 * 復旧キットを表示している間だけ立つ。
 *
 * ★ この製品で最悪の事故を防ぐためのフラグ。
 *   復旧キーは「いま画面に出ている1回きり」で、メモリにもストレージにも残らない。
 *   利用者はそれを紙に書き写す（58文字＝5分の自動ロックを普通に超える）。
 *   自動ロックがこの最中に走ると wipeLocalState() が唯一の控えを消し、
 *   **新しい鍵はこの世から消える**。保管庫は当面パスキーで開くので誰も気付かず、
 *   パスキーを失った日に「復旧できない」ことが初めて分かる。
 *   → 表示中はセッションを延命し、この dialog だけは wipe の対象から外す。
 */
let kitOpen = false;
let kitKeepAlive = null;

/** 編集ダイアログで平文が入る欄（ロック時に必ず空にする） */
const EDITOR_SECRET_FIELDS = ['it-name', 'it-user', 'it-pass', 'it-totp', 'it-origins', 'it-notes'];
/** 下書きとして預かる欄（種別の select も戻さないと編集が壊れる） */
const EDITOR_FIELDS = [...EDITOR_SECRET_FIELDS, 'it-type'];
/** ロック中に預かる下書き。次に解錠したら戻す。 */
let editorDraft = null;

/**
 * ★ ロックしたら「画面から消す」まで含めてロックである。
 *   自動ロック後に席を離れる、というまさに想定している状況で
 *   タブに平文が残っていては意味がない。
 *
 * ★ 編集中の入力欄も**必ず空にする**。
 *   以前はここを飛ばしていた（長いメモを書いている最中に消えるのを避けるため）。
 *   だが飛ばすと、ロック後もパスワードと TOTP シードが `#it-pass` / `#it-totp` に
 *   平文で残る。DevTools でも読めるし、input の値はタブ復元の対象でもある。
 *   同じ理由で復旧キーの欄は消していたのに、パスワードだけ残っていた（監査で検出）。
 *   → 消したうえで**下書きを JS 側に預かり**、次の解錠で戻す。両方成り立つ。
 *
 * 例外は1つだけ: 復旧キット表示中は消さない（消すと永久に復元不能になる）。
 */
function wipeLocalState() {
  items.length = 0;
  items = [];
  meta = {};
  restoreArchiveText = null;
  for (const id of ['rows', 'slots', 'backup-warn', 'rec-info', 'selftest-out', 'imp-report']) {
    const el = $(id);
    if (el) el.innerHTML = '';
  }

  // 編集中なら下書きを預かってから空にする。
  //
  // ★ ただし **秘密は預からない**（監査で検出）。
  //   入力欄を空にしても、パスワード・TOTP・メモを JS 側に移し替えていたら
  //   ロックした意味がない。席を離れた間、タブの寿命ぶんずっと平文が生きている。
  //   ここで守りたいのは「長いメモを書いている最中に全部消える」ことなので、
  //   **どの項目を編集していたか**だけ覚えて、中身は捨てる。
  //   解錠し直したら、保存済みの内容からその項目を開き直す。
  const dlgItem = $('dlg-item');
  if (dlgItem?.open) editorDraft = { id: editingId };
  editingId = null;

  for (const id of ['filter', 'rec-key', 'imp-pass', ...EDITOR_SECRET_FIELDS]) {
    const el = $(id);
    if (el) el.value = '';
  }
  if (!kitOpen) $('kit-text').textContent = '';
  for (const d of document.querySelectorAll('dialog')) {
    if (!d.open) continue;
    if (kitOpen && d.id === 'dlg-kit') continue; // 唯一の復旧キーを閉じない
    d.close();
  }
}

/**
 * 解錠し直したら、編集していた項目を **保存済みの内容から** 開き直す。
 * ロック中に平文を持ち回らないため、書きかけの変更は復元しない（そう伝える）。
 */
function restoreEditorDraft() {
  if (!editorDraft) return;
  const { id } = editorDraft;
  editorDraft = null;
  if (!items.some((x) => x.id === id)) return; // 新規作成の途中だった場合は何も開かない
  openItem(id);
  banner(t('draftDiscarded'), 'warn');
}

chrome.storage.session.onChanged.addListener((changes) => {
  if (!('unlocked' in changes)) return;
  if (changes.unlocked.newValue === undefined) {
    wipeLocalState();
    if (!kitOpen) {
      show('s-locked');
      banner(t('autoLocked'), 'warn');
    }
  }
});

/**
 * 利用者が触っている間は自動ロックの時計を戻す。
 *
 * ★ これが無いと、時計は「解錠した瞬間」から数え始めて、
 *   何をしていても5分で切れる。長いメモを書いている最中に
 *   無言で消えるのは正当な使い方を壊しているだけ。
 *   書き込みは 30 秒に1回までに絞る（storage への書き込み頻度を上げない）。
 */
let lastTouch = 0;
function touchNow() {
  const now = Date.now();
  if (now - lastTouch < 30_000) return;
  lastTouch = now;
  session.touch().catch(() => {});
}
for (const ev of ['pointerdown', 'keydown']) {
  document.addEventListener(ev, touchNow, { capture: true, passive: true });
}

// ---------------------------------------------------------------------------
// 言語
// ---------------------------------------------------------------------------

$('btn-lang').addEventListener('click', async () => {
  await saveLang(getLang() === 'ja' ? 'en' : 'ja');
  applyDom();
  setRestoreMode(restoreMode);
  render();
  await renderSlots();
  await renderBackupWarning();
});

// ---------------------------------------------------------------------------
// バックアップ警告（サーバレス版の中核）
// ---------------------------------------------------------------------------

async function renderBackupWarning() {
  const b = await vc.backupState();
  const el = $('backup-warn');
  if (!el) return;
  if (b.dirty) {
    el.innerHTML = `<div class="err">${t('backupDirty')}</div>`;
  } else if (b.at) {
    el.innerHTML = `<div class="ok">${esc(t('backupClean', new Date(b.at).toLocaleString(), b.seq ?? '-'))}</div>`;
  } else {
    el.innerHTML = '';
  }
}

async function doBackup() {
  const { text, filename, seq } = await vc.makeBackup();
  await download(filename, text);
  await vc.noteBackupSaved(seq);
  await renderBackupWarning();
  return filename;
}

// ---------------------------------------------------------------------------
// 一覧
// ---------------------------------------------------------------------------

function render() {
  const q = $('filter').value.trim().toLowerCase();
  const rows = $('rows');
  rows.innerHTML = '';
  const list = items
    .filter((it) =>
      !q ||
      (it.name ?? '').toLowerCase().includes(q) ||
      (it.username ?? '').toLowerCase().includes(q) ||
      (it.origins ?? []).some((o) => o.toLowerCase().includes(q)),
    )
    .sort((a, b) => (a.name ?? '').localeCompare(b.name ?? '', getLang()));

  $('count').textContent = t('items_n', items.length);
  for (const it of list) {
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${esc(it.name) || `<span class="muted">${esc(t('unnamed'))}</span>`}</td>` +
      `<td>${esc(it.username)}</td>` +
      `<td class="muted">${esc((it.origins ?? []).join(' / '))}</td>`;
    const td = document.createElement('td');
    const edit = document.createElement('button');
    edit.textContent = t('edit');
    edit.addEventListener('click', () => openItem(it.id));
    td.append(edit);
    tr.append(td);
    rows.append(tr);
  }
}

async function renderSlots() {
  const s = await session.getUnlocked();
  const tb = $('slots');
  tb.innerHTML = '';
  if (!s) return;
  // ★ 「いま自分が使っている端末」を必ず見分けられるようにする。
  //   端末名は復元経路でも作成画面の入力欄を使い回すので、実際には同じ名前が
  //   何行も並ぶ。印が無いと、自分の解錠経路を1クリックで消せてしまう（監査で検出）。
  const myDeviceId = await getDeviceId().catch(() => null);
  for (const slot of s.keyset.slots) {
    const tr = document.createElement('tr');
    const kind = slot.type === 'recovery' ? t('kindRecovery') : t('kindPasskey');
    const when = slot.createdAt ? new Date(slot.createdAt * 1000).toLocaleDateString() : '';
    const isMine = slot.type === 'passkey' && myDeviceId && slot.deviceId === myDeviceId;
    const label = (slot.deviceLabel ?? '') + (isMine ? ` — ${t('thisDevice')}` : '');
    tr.innerHTML = `<td>${esc(kind)}</td><td>${esc(label)}</td><td class="muted">${esc(when)}</td>`;
    const td = document.createElement('td');
    if (slot.type === 'passkey') {
      const b = document.createElement('button');
      b.className = 'danger';
      b.textContent = t('revoke');
      b.addEventListener('click', () =>
        guard(t('rotating'), async () => {
          const passkeys = s.keyset.slots.filter((x) => x.type === 'passkey');
          if (passkeys.length <= 1) throw new Error(t('lastPasskey'));
          const match = (x) => x.type === 'passkey' && x.credId === slot.credId && x.deviceId === slot.deviceId;

          // ★ レコード数（上の passkeys.length）は「開ける経路の数」ではない。
          //   死んだレコードが残っていると「2つある」と表示したまま
          //   唯一生きたパスキーを失効できるので、実績で追加確認する。
          const pre = await vc.revokePreflight(match);
          if (pre.losingAllOpened && !confirm(t('confirmRevokeLastLive'))) return;

          if (!confirm(isMine ? t('confirmRevokeSelf') : t('confirmRevoke'))) return;
          // ★ 失効は「鍵を作り直す」操作だが、既に保管庫の鍵を握られていた場合は
          //   追い出せない（ローテーションが、保存されている宛先をそのまま信じるため）。
          //   ここで一度だけ問い、該当するなら完全復旧へ誘導する。
          //   ★ 以前は confirm の OK が「中止」を意味していて（極性が逆）、
          //     しかも中止しても何も表示されなかった。Enter 連打で黙って何も起きない。
          if (confirm(t('confirmRevokeCompromised'))) {
            banner(t('revokeAbortedUseRecovery'), 'warn');
            return;
          }
          const rv = await vc.revokeSlot(match);
          if (rv.seq !== null) loadedSeq = rv.seq;
          banner(t('revokedOk'));
          await renderSlots();
          await renderBackupWarning();
        }),
      );
      td.append(b);
    }
    tr.append(td);
    tb.append(tr);
  }
}

// ---------------------------------------------------------------------------
// 項目の編集
// ---------------------------------------------------------------------------

function openItem(id) {
  editingId = id;
  const it = id ? items.find((x) => x.id === id) : newItem({});
  $('it-name').value = it.name ?? '';
  $('it-type').value = it.type ?? 'login';
  $('it-user').value = it.username ?? '';
  $('it-pass').value = it.password ?? '';
  $('it-origins').value = (it.origins ?? []).join('\n');
  $('it-totp').value = it.totp ?? '';
  $('it-notes').value = it.notes ?? '';
  $('it-del').style.display = id ? '' : 'none';
  $('dlg-item').showModal();
}

$('it-cancel').addEventListener('click', () => $('dlg-item').close());

$('it-save').addEventListener('click', () =>
  guard(t('saving'), async () => {
    const origins = $('it-origins').value.split('\n').map((s) => s.trim()).filter(Boolean);
    for (const o of origins) {
      let u;
      try { u = new URL(o); } catch { throw new Error(t('badOrigin', o)); }
      if (u.origin !== o) throw new Error(t('badOriginForm', u.origin, o));
    }
    const ts = Math.floor(Date.now() / 1000);
    const draft = {
      type: $('it-type').value,
      name: $('it-name').value,
      username: $('it-user').value,
      password: $('it-pass').value,
      totp: $('it-totp').value,
      notes: $('it-notes').value,
      origins,
    };
    if (editingId) {
      const i = items.findIndex((x) => x.id === editingId);
      // ver を上げる＝AAD が変わる＝古い暗号文を差し戻せなくなる
      items[i] = { ...items[i], ...draft, ver: (items[i].ver ?? 1) + 1, updatedAt: ts };
    } else {
      items.push(newItem({ ...draft, createdAt: ts, updatedAt: ts }));
    }
    loadedSeq = await vc.save(items, meta, loadedSeq);
    $('dlg-item').close();
    render();
    await renderBackupWarning();
    banner(t('savedOk'));
  }),
);

$('it-del').addEventListener('click', () =>
  guard(t('deleting'), async () => {
    if (!confirm(t('confirmDeleteItem'))) return;
    items = items.filter((x) => x.id !== editingId);
    loadedSeq = await vc.save(items, meta, loadedSeq);
    $('dlg-item').close();
    render();
    await renderBackupWarning();
    banner(t('deletedOk'));
  }),
);

// ---------------------------------------------------------------------------
// 復旧キットの表示（バックアップ保存とセット）
// ---------------------------------------------------------------------------

/**
 * 解錠結果を画面に反映する共通経路。
 *
 * ★ 描く直前に**もう一度ロック状態を確かめる**。
 *   wipeLocalState() は storage の変化イベントで動くので、「イベントが走った後に
 *   代入される」ものは消せない。復旧キットの表示は数分ブロックするため、
 *   その間にロックされると、閉じた後で復号済みの一覧を描いて緑の成功バナーまで
 *   出してしまう（ロック中なのに中身が画面に出る）。await のたびに前提が
 *   古くなるので、最後に一度だけ確かめてから描く（監査で検出）。
 */
async function applyOpened(r) {
  if (!(await session.isUnlocked())) throw new Error('locked');
  items = r.items;
  meta = r.meta;
  loadedSeq = r.seq;
  show('s-open');
  render();
  await renderSlots();
  await renderBackupWarning();
  await renderSettings();
}

// ---------------------------------------------------------------------------
// 設定（自動ロック時間・この端末から消す）
// ---------------------------------------------------------------------------

async function renderSettings() {
  const sel = $('set-lockmin');
  if (!sel) return;
  sel.value = String(await session.lockMinutes());
}

$('set-lockmin')?.addEventListener('change', () =>
  guard(t('saving'), async () => {
    await session.setLockMinutes($('set-lockmin').value);
    await session.touch();
    banner(t('lockMinutesSaved', $('set-lockmin').value));
  }),
);

$('btn-wipe')?.addEventListener('click', () =>
  guard(t('working'), async () => {
    // ★ 不可逆。バックアップファイルと復旧キーが無ければ二度と戻らない。
    if (!confirm(t('confirmWipe1'))) return;
    if (!confirm(t('confirmWipe2'))) return;
    await vc.wipeThisDevice();
    items = [];
    meta = {};
    loadedSeq = null;
    show('s-locked');
    banner(t('wipedOk'));
  }),
);

function showKit(kitText, archive) {
  return new Promise((resolve) => {
    const dlg = $('dlg-kit');
    $('kit-text').textContent = kitText;
    $('kit-ack').checked = false;
    $('kit-close').disabled = true;
    $('kit-backup').textContent = t('kitSaveBackup');

    kitOpen = true;
    // 表示中は自動ロックさせない。紙に書き写す時間は5分を普通に超える。
    // ★ ただし**無期限にはしない**。開きっぱなしで席を離れると、唯一の復旧キーを
    //   画面に出したまま保管庫が解錠され続ける。書き写すのに要る時間だけ延ばす。
    const KIT_KEEPALIVE_LIMIT_MS = 30 * 60_000;
    const keepAliveUntil = Date.now() + KIT_KEEPALIVE_LIMIT_MS;
    // ★ 刻みは自動ロック時間の半分（最大30秒）。60秒固定にすると、
    //   自動ロックを1分にしている人は **最初の1回目でロックしてしまう**
    //   （touch は「期限を過ぎていたら延ばさずに消す」ため。監査で検出）。
    session.lockMinutes().then((min) => {
      const tick = Math.max(5_000, Math.min(30_000, (min * 60_000) / 2));
      kitKeepAlive = setInterval(() => {
        if (Date.now() > keepAliveUntil) {
          clearInterval(kitKeepAlive);
          kitKeepAlive = null;
          banner(t('kitKeepAliveExpired'), 'warn');
          return;
        }
        session.touch().catch(() => {});
      }, tick);
    });
    session.touch().catch(() => {});

    // ★ Escape で閉じさせない。
    //   <dialog> は既定で Escape に反応するので、「両方保管した」の確認を
    //   素通りして唯一の復旧キーを消せてしまう。
    const onCancel = (e) => e.preventDefault();
    dlg.addEventListener('cancel', onCancel);

    let printWin = null;
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      kitOpen = false;
      if (kitKeepAlive) { clearInterval(kitKeepAlive); kitKeepAlive = null; }
      dlg.removeEventListener('cancel', onCancel);
      $('kit-text').textContent = '';
      kitText = '';
      if (printWin && !printWin.closed) { try { printWin.close(); } catch { /* 手で閉じた場合 */ } }
      resolve();
    };
    // ★ どんな理由で閉じても必ず promise を解決する。
    //   解決しないと guard() の await が戻らず、finally の busy(false) が走らないので
    //   画面のボタンが全部無効のまま固まる（実際にそうなっていた）。
    dlg.addEventListener('close', finish, { once: true });
    // ★ タブごと閉じられた場合、finish() は走らない。
    //   別窓に印刷用の復旧キーが出たまま、誰も片付けない状態になるので、
    //   ここで確実に閉じる。
    addEventListener('pagehide', () => {
      if (printWin && !printWin.closed) { try { printWin.close(); } catch { /* 手で閉じた場合 */ } }
    }, { once: true });

    dlg.showModal();
    $('kit-ack').onchange = () => { $('kit-close').disabled = !$('kit-ack').checked; };

    $('kit-print').onclick = () => {
      printWin = window.open('', '_blank', 'width=700,height=800');
      if (!printWin) { alert(t('kitPopupBlocked')); return; }
      printWin.document.write(`<pre style="font:13px/1.7 ui-monospace,monospace">${esc(kitText)}</pre>`);
      printWin.document.close();
      printWin.print();
    };

    $('kit-backup').onclick = async () => {
      $('kit-backup').disabled = true;
      try {
        if (archive) {
          await download(archive.filename, archive.text);
          await vc.noteBackupSaved(archive.seq ?? null);
          await renderBackupWarning();
        } else {
          await doBackup();
        }
        $('kit-backup').textContent = t('kitSavedBackup');
      } catch (e) {
        // ★ 保存できていないのに「保存した」と出さない
        alert(t('backupFailed', String(e?.message ?? e)));
        $('kit-backup').textContent = t('kitSaveBackup');
      } finally {
        $('kit-backup').disabled = false;
      }
    };

    $('kit-close').onclick = () => dlg.close(); // close ハンドラが後始末する
  });
}

// ---------------------------------------------------------------------------
// 主要な操作
// ---------------------------------------------------------------------------

$('btn-selftest').addEventListener('click', () =>
  guard(t('selfTestRunning'), async () => {
    const r = await vc.selfTest();
    const detail = r.ok ? (r.prfOnCreate ? t('selfTestOne') : t('selfTestTwo')) : r.detail;
    $('selftest-out').innerHTML = r.ok
      ? `<div class="ok">${t('selfTestOk')}${esc(detail)}<br>` +
        `<span class="muted">${esc(t('selfTestRpid', vc.rpId()))}</span></div>` +
        `<div class="muted">${esc(t('selfTestCleanup'))}</div>`
      : `<div class="err">${t('selfTestNg')}<br>${esc(detail)}</div>`;
  }),
);

$('btn-unlock').addEventListener('click', () =>
  guard(t('btnUnlock'), async () => {
    const r = await vc.unlock();
    if (r.needsEnrollment) {
      banner(t('needsEnrollment'), 'warn');
      return;
    }
    await applyOpened(r);
    restoreEditorDraft(); // 自動ロックで預かった書きかけを戻す
  }),
);

$('btn-register').addEventListener('click', async () => {
  // ★ 既に保管庫がある端末で「新しく作る」を押させない。
  //   押せた場合、パスキー（＝消せない常駐 credential）を1つ作ってから
  //   保存の直前で止まり、開発者向けの内部メッセージがそのまま画面に出ていた
  //   （既存の保管庫は無事だが、押した人には何が起きたか分からない。監査で検出）。
  if (await vc.hasAccount()) {
    banner(t('alreadyHasVault'), 'warn');
    return;
  }
  show('s-register');
});
$('reg-back').addEventListener('click', () => show('s-locked'));
$('btn-restore').addEventListener('click', async () => {
  show('s-recover');
  await refreshRestoreOptions();
});
$('rec-back').addEventListener('click', () => show('s-locked'));

$('rec-mode-local').addEventListener('click', () => setRestoreMode('local'));
$('rec-mode-enroll').addEventListener('click', () => setRestoreMode('enroll'));
$('rec-mode-full').addEventListener('click', () => setRestoreMode('full'));

function setRestoreMode(m) {
  restoreMode = m;
  $('rec-mode-local').className = m === 'local' ? 'primary danger' : '';
  $('rec-mode-enroll').className = m === 'enroll' ? 'primary' : '';
  $('rec-mode-full').className = m === 'full' ? 'primary danger' : '';
  // ローカル復旧はファイル不要なので、ファイル欄の必要性を見た目でも示す
  $('rec-file').closest('section').querySelector('label').style.opacity = m === 'local' ? '.4' : '';
}

/**
 * この端末に保管庫が残っていれば「ファイル不要の復旧」を出す。
 * パスキーだけ失った場合にわざわざ古いバックアップを使わせると、
 * 最近の変更を捨てさせることになるため。
 */
async function refreshRestoreOptions() {
  const canLocal = await vc.canRecoverLocally();
  $('rec-mode-local').style.display = canLocal ? '' : 'none';
  $('local-note').style.display = canLocal ? '' : 'none';
  if (!canLocal && restoreMode === 'local') setRestoreMode('enroll');
}

$('rec-file').addEventListener('change', async () => {
  const f = $('rec-file').files?.[0];
  $('rec-info').textContent = '';
  restoreArchiveText = null;
  if (!f) return;
  if (f.size > 64 * 1024 * 1024) { $('rec-info').textContent = t('fileTooBig'); return; }
  restoreArchiveText = await f.text();
  try {
    const a = parseArchive(restoreArchiveText);
    const when = a.createdAt ? new Date(a.createdAt * 1000).toLocaleString() : '-';
    $('rec-info').innerHTML =
      `<div class="ok">${esc(
        t('archiveRead', when, a.vault ? a.vault.seq : '-', a.vault ? a.vault.keyEpoch : '-', a.accountId.slice(0, 12)),
      )}</div>`;
  } catch (e) {
    restoreArchiveText = null;
    $('rec-info').innerHTML = `<div class="err">${esc(e.message)}</div>`;
  }
});

$('reg-go').addEventListener('click', () =>
  guard(t('creating'), async () => {
    const r = await vc.register($('reg-label').value.trim() || 'vault', getLang());
    await showKit(r.kitText, { text: r.archive, filename: r.filename, seq: r.seq });
    await applyOpened({ items: [], meta: {}, seq: r.seq });
    banner(t('createdOk'));
  }),
);

$('rec-go').addEventListener('click', () =>
  guard(t('restoreWorking'), async () => {
    const key = $('rec-key').value.trim();
    if (!key) throw new Error(t('enterRecoveryKey'));
    // ★ 打ち込まれた復旧キーを画面に残さない。
    //   復旧が終わると領域は display:none で隠れるだけなので、以前は次のロックまで
    //   58文字がそのまま textarea に居座っていた（textarea の値はセッション復元の対象）。
    //   復号済みの key はこの関数のローカル変数として持ち回る。
    $('rec-key').value = '';

    // ① この端末のデータで復旧（ファイル不要）
    if (restoreMode === 'local') {
      if (!confirm(t('localRecoverConfirm'))) return;
      const r = await vc.recoverLocal(key, 'recovered', getLang());
      await showKit(r.kitText, { text: r.archive, filename: r.filename, seq: r.seq });
      await applyOpened(r);
      banner(t('recoveredOk'));
      return;
    }

    if (!restoreArchiveText) throw new Error(t('pickBackupFirst'));

    // ② この端末を追加する（保管庫はそのまま）
    if (restoreMode === 'enroll') {
      const doEnroll = async () => {
        const r = await vc.enrollThisDevice(key, $('reg-label').value.trim() || 'this device', {
          // ★ WebAuthn は「取り消した」と「パスキーが無い」を区別できない
          //   （どちらも NotAllowedError）。黙って新しい常駐パスキーを作ると、
          //   Escape の押し間違いでハードウェアキーの有限なスロットを1つ潰す。
          confirmCreateNew: async () => confirm(t('createNewPasskeyConfirm')),
        });
        await applyOpened(r);
        banner(t('enrolledOk'));
      };

      const res = await vc.importBackup(restoreArchiveText, false);
      if (!res.applied) {
        if (res.older && !confirm(t('olderConfirm', res.incoming.seq, res.current.seq))) return;
        // 同じ版番号の別系統。どちらかの変更が必ず消えるので、必ず人に聞く。
        if (res.forked && !confirm(t('forkedConfirm', res.incoming.seq))) return;
        const slotList = (arr) =>
          arr
            .map((s) => '- ' + (s.type === 'recovery' ? t('slotRecovery') : (s.label || t('slotPasskey'))))
            .join('\n');
        if (res.lostSlots?.length) {
          if (!confirm(t('slotsLostConfirm', res.lostSlots.length, slotList(res.lostSlots)))) return;
        }
        // ★ 増える解錠経路は、消える経路より危ない。必ず人間に見せる。
        if (res.gainedSlots?.length) {
          if (!confirm(t('slotsGainedConfirm', res.gainedSlots.length, slotList(res.gainedSlots)))) return;
        }
        // 同じ経路なのに中身が違う（端末を登録し直した後の自分のバックアップなら正常）
        if (res.changedSlots?.length) {
          if (!confirm(t('slotsChangedConfirm', res.changedSlots.length, slotList(res.changedSlots)))) return;
        }
        // ★ 上書きする前に、いまの状態を丸ごと控える。
        //   取り込みは破壊的なのに、それを正当化する「端末の追加」はこの後で、
        //   復旧キーの打ち間違い・パスキーの取り消し・PRF 非対応で普通に失敗する。
        //   控えが無いと、成立しなかった取引の代金だけ払わされる（監査で検出）。
        const snapshot = await vc.makeBackup().catch(() => null);
        await vc.importBackup(restoreArchiveText, true);
        try {
          await doEnroll();
        } catch (e) {
          if (snapshot) {
            await vc.importBackup(snapshot.text, true).catch(() => {});
            e.message = `${e.message}\n\n${t('enrollRolledBack')}`;
          }
          throw e;
        }
        return;
      }
      await doEnroll();
      return;
    }

    // ③ 完全復旧（バックアップファイルから鍵を作り直す）
    if (!confirm(t('fullRecoverConfirm'))) return;
    let r;
    try {
      r = await vc.recover(restoreArchiveText, key, 'recovered', getLang());
    } catch (e) {
      // この端末の記録より古いファイルだった場合、確認を取ってから進む。
      // ここで「巻き戻しです」と突き放すと、正当な復旧が詰んでしまう。
      if (!(e instanceof vc.RollbackError)) throw e;
      const seen = await vc.lastSeenOf();
      const a = parseArchive(restoreArchiveText);
      if (!confirm(t('olderRecoverConfirm', a.vault ? a.vault.seq : 0, seen ? seen.seq : 0))) return;
      r = await vc.recover(restoreArchiveText, key, 'recovered', getLang(), true);
    }
    await showKit(r.kitText, { text: r.archive, filename: r.filename, seq: r.seq });
    await applyOpened(r);
    banner(t('recoveredOk'));
  }),
);

$('btn-lock').addEventListener('click', async () => {
  await session.lock();
  wipeLocalState();
  show('s-locked');
  banner(t('lockedOk'));
});

$('btn-backup').addEventListener('click', () =>
  guard(t('backupCreating'), async () => {
    const f = await doBackup();
    banner(t('backupSaved', esc(f)));
  }),
);

$('btn-new').addEventListener('click', () => openItem(null));
$('filter').addEventListener('input', render);

$('btn-addkey').addEventListener('click', () =>
  guard(t('addKeyRunning'), async () => {
    const label = prompt(t('addKeyPrompt'), 'passkey');
    if (label === null) return;
    const r = await vc.addPasskey(label || 'passkey');
    banner(t('addedKey', r.slots));
    await renderSlots();
    await renderBackupWarning();
  }),
);

$('btn-reissue').addEventListener('click', () =>
  guard(t('reissuing'), async () => {
    if (!confirm(t('confirmReissue'))) return;
    const r = await vc.reissueRecoveryKit('vault', getLang());
    if (r.seq !== null) loadedSeq = r.seq;
    await showKit(r.kitText, null);
    banner(t('reissuedOk'));
    await renderSlots();
    await renderBackupWarning();
  }),
);

$('btn-plainexport').addEventListener('click', () =>
  guard(t('exporting'), async () => {
    if (!confirm(t('confirmPlainExport'))) return;
    const ts = Math.floor(Date.now() / 1000);
    const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, '');
    await download(`yourvault-PLAINTEXT-${stamp}.json`, buildPlaintextExport(items, meta, ts));
    await download(`yourvault-PLAINTEXT-${stamp}.csv`, buildPlaintextCsv(items), 'text/csv');
    banner(t('plainExported'), 'err');
  }),
);

// ---------------------------------------------------------------------------
// 取り込み（Bitwarden / その他の CSV）
// ---------------------------------------------------------------------------

$('btn-import').addEventListener('click', () => {
  $('imp-report').innerHTML = '';
  $('imp-pass').value = '';
  $('dlg-import').showModal();
});
$('imp-close').addEventListener('click', () => $('dlg-import').close());

$('imp-go').addEventListener('click', () =>
  guard(t('importing'), async () => {
    const file = $('imp-file').files?.[0];
    if (!file) throw new Error(t('pickFile'));
    if (file.size > 64 * 1024 * 1024) throw new Error(t('fileTooBig'));
    const raw = await file.text();

    const ts = Math.floor(Date.now() / 1000);
    const { items: imported, warnings, stats, source, encrypted } = importAny(raw, $('imp-pass').value, ts);

    const key = (it) => `${it.name} ${it.username} ${(it.origins ?? []).join(',')}`;
    const seen = new Set(items.map(key));
    const fresh = imported.filter((it) => !seen.has(key(it)));

    items = items.concat(fresh);
    loadedSeq = await vc.save(items, meta, loadedSeq);
    render();
    await renderBackupWarning();

    const byType = Object.entries(stats.byType).map(([k, v]) => `${k} ${v}`).join(' / ');
    $('imp-report').innerHTML =
      `<div class="ok">${esc(t('importResult', fresh.length, imported.length - fresh.length))}<br>` +
      `<span class="muted">${esc(t('importDetected', source))}｜${esc(byType)}</span></div>` +
      warnings.map((w) => `<div class="warn">${esc(w)}</div>`).join('') +
      `<div class="warn">${t('importDeleteSource')}` +
      (encrypted ? t('importDeleteSourceEnc') : t('importDeleteSourcePlain')) +
      '</div>';
  }),
);

// ---------------------------------------------------------------------------
// 起動時
// ---------------------------------------------------------------------------

(async () => {
  await initLang();
  applyDom();
  setRestoreMode('enroll');

  const s = await session.getUnlocked();
  if (s) {
    try {
      const r = await vc.unlockFromSession();
      await applyOpened(r);
      return;
    } catch {
      await session.lock();
    }
  }
  show('s-locked');
  await refreshRestoreOptions();
  if (!(await vc.hasAccount())) banner(t('noVaultYet'), 'warn');
})();
