/**
 * popup.js — ツールバーのポップアップ
 *
 * ここは「選ぶだけ」の画面。値は持たない・表示しない・クリップボードに置かない。
 * 選択結果を Service Worker に伝え、SW がページへ直接注入する。
 *
 * ★ ここで WebAuthn を呼ばない。
 *   Chrome は認証ダイアログをポップアップの WebContents 内に描画するため
 *   見切れる。さらに OS ダイアログにフォーカスを奪われてポップアップが閉じると
 *   RenderFrameHost ごと破棄され、promise が永久に解決しない（catch すらできない）。
 *   解錠は必ずタブ（ui/vault.html）で行う。
 */

import { t, applyDom, initLang } from '../i18n.js';

const $ = (id) => document.getElementById(id);

function send(msg) {
  return chrome.runtime.sendMessage(msg);
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

async function main() {
  await initLang();
  applyDom();

  const tab = (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
  let origin = null;
  try {
    if (tab?.url) origin = new URL(tab.url).origin;
  } catch { /* chrome:// などは対象外 */ }

  $('origin').textContent = origin ?? t('popNoPage');

  const status = await send({ type: 'status' });
  if (!status?.unlocked) {
    $('state').textContent = t('popLocked');
    $('list').innerHTML = '';
    return;
  }
  $('state').textContent = t('popUnlocked', status.minutes);

  if (!origin || !/^https?:$/.test(new URL(origin).protocol)) {
    $('list').innerHTML = `<li class="empty">${esc(t('popNotUsable'))}</li>`;
    return;
  }

  const res = await send({ type: 'matches', origin });
  const list = $('list');
  list.innerHTML = '';
  if (!res?.matches?.length) {
    // 「近いもの」を出さない＝誤フィルを誘発しない
    list.innerHTML = `<li class="empty">${esc(t('popNoMatch', origin))}</li>`;
    return;
  }
  for (const m of res.matches) {
    const li = document.createElement('li');
    const left = document.createElement('div');
    const name = document.createElement('div');
    name.className = 'name';
    name.textContent = m.name || t('unnamed');
    const user = document.createElement('div');
    user.className = 'user';
    user.textContent = m.username || '';
    left.append(name, user);

    const btn = document.createElement('button');
    btn.textContent = t('popFill');
    btn.addEventListener('click', async () => {
      btn.disabled = true;
      const r = await send({ type: 'fill', itemId: m.id });
      const msg = $('msg');
      if (r?.ok) {
        msg.className = 'msg';
        msg.textContent = r.filled ? t('popFilled', r.filled) : t('popNoField');
        setTimeout(() => window.close(), 700);
      } else {
        msg.className = 'msg err';
        msg.textContent = r?.error ?? t('popFillFailed');
        btn.disabled = false;
      }
    });

    li.append(left, btn);
    list.append(li);
  }
}

$('open').addEventListener('click', () => {
  chrome.tabs.create({ url: chrome.runtime.getURL('ui/vault.html') });
  window.close();
});

$('lock').addEventListener('click', async () => {
  await send({ type: 'lock' });
  window.close();
});

main().catch((e) => {
  $('state').textContent = 'Error';
  $('msg').className = 'msg err';
  $('msg').textContent = String(e?.message ?? e);
});
