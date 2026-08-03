/**
 * sw.js — バックグラウンド（Service Worker）
 *
 * 責務:
 *   1. 自動ロック（chrome.alarms）
 *   2. ポップアップからの「この画面に入力して」要求の処理
 *
 * ★ ここで WebAuthn は絶対に呼ばない。
 *   navigator.credentials は [Exposed=Window] なので SW には存在しない。
 *   セレモニーは必ずタブ（ui/vault.html）で行う。
 *
 * ★ パスワードをポップアップに渡さない。
 *   ポップアップは「どれを入れるか」を選ぶだけ。値は SW が
 *   chrome.scripting.executeScript で直接ページへ注入する。
 *   経由する場所が1つ減れば、漏れる場所も1つ減る。
 */

import { openVault, signPublicKeyFromSeed } from '../../core/src/vault.js';
import * as session from './session.js';
import * as store from './localstore.js';

const ALARM = 'laxdvault-lockcheck';

chrome.runtime.onInstalled.addListener(() => {
  chrome.alarms.create(ALARM, { periodInMinutes: 1 });
});
chrome.runtime.onStartup.addListener(() => {
  chrome.alarms.create(ALARM, { periodInMinutes: 1 });
  // ブラウザ起動時は必ずロック状態から始める（storage.session は消えているはずだが念のため）
  session.lock();
});

chrome.alarms.onAlarm.addListener(async (a) => {
  if (a.name !== ALARM) return;
  const s = await session.getUnlocked();
  if (!s) return;
  const minutes = await session.lockMinutes();
  if (Date.now() - s.at > minutes * 60_000) {
    await session.lock();
    chrome.action.setBadgeText({ text: '' });
  }
});

/** 解錠中の保管庫を復号して返す。平文は呼び出しの中だけで生きる。 */
async function decryptItems() {
  const s = await session.getUnlocked();
  if (!s || !s.vaultRecord) return null;
  const opened = openVault({
    accountId: s.accountId,
    vrk: s.vrk,
    // ★ 保存されている公開鍵ではなく、VRK で開いたシードから導出したものを使う
    signPublicKey: signPublicKeyFromSeed(s.signSeed),
    record: s.vaultRecord,
    lastSeen: await store.getLastSeen(),
  });
  return opened.items;
}

/**
 * ページに値を入れる関数。executeScript でページ側の隔離ワールドで実行される。
 *
 * ★ ページ内に選択 UI を描画しない。
 *   2025年の DOM ベース clickjacking 研究で、テストされた11製品すべてが
 *   何らかの変種に脆弱だった（opacity:0 / pointer-events:none / Popover の top layer 等）。
 *   手法は iframe ではなく素の DOM/CSS なので frame-ancestors では防げない。
 *   研究者自身の結論は「単純な防御は存在しない。安全なのは本物のポップアップだけ」。
 *   → 選択は拡張のポップアップ（＝ページの管轄外）で行い、ここでは値を入れるだけにする。
 */
function injectCredentials(expectedOrigin, username, password) {
  // ★ ページ側で自分のオリジンを確かめる。
  //   呼び出し側の tab.url 判定と、この関数が実際に走る瞬間の間にページは遷移しうる。
  //   ここで確認すれば、遷移先が別サイトだった場合に何も入力せずに終われる。
  if (location.origin !== expectedOrigin) return 0;

  const setValue = (el, value) => {
    if (!el) return false;
    const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
    const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
    if (setter) setter.call(el, value);
    else el.value = value;
    // React/Vue 等の制御コンポーネントに変更を認識させる
    el.dispatchEvent(new Event('input', { bubbles: true }));
    el.dispatchEvent(new Event('change', { bubbles: true }));
    return true;
  };

  // ★ 「見えている」を CSS の display/visibility だけで判断しない。
  //   opacity:0 / transform:scale(0) / clip-path / 画面外へ飛ばした 1px の欄は
  //   どれもこの3条件を通ってしまう。隠し欄に入力させるのは典型的な収集手口。
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    if (r.width < 8 || r.height < 8) return false;
    const st = getComputedStyle(el);
    if (st.visibility === 'hidden' || st.display === 'none') return false;
    if (Number(st.opacity) < 0.1) return false;
    if (st.clipPath && st.clipPath !== 'none') return false;
    // 画面の外に追いやられているもの（スクロール範囲も考慮して大きめに見る）
    if (r.bottom < 0 || r.right < 0) return false;
    if (r.left > (document.documentElement.scrollWidth || innerWidth)) return false;
    return true;
  };

  const pw = [...document.querySelectorAll('input[type="password"]')].filter(visible)[0] ?? null;
  let user = null;

  if (pw) {
    // ★ パスワード欄が <form> の外にある場合、以前は document 全体から候補を拾っていた。
    //   その結果、ヘッダーの検索窓にユーザー名を書き込みうる——下の else 節で
    //   わざわざ防いでいる事故と同じもの。form が無い時は同じ厳しさを適用する。
    if (pw.form) {
      const cands = [...pw.form.querySelectorAll('input')].filter(
        (el) => visible(el) && ['text', 'email', 'tel'].includes(el.type),
      );
      // パスワード欄より前にあるもののうち、一番近いもの
      user =
        cands.filter((el) => el.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING).pop() ??
        cands[0] ??
        null;
    } else {
      user =
        [...document.querySelectorAll('input')].filter((el) => {
          if (!visible(el) || !['text', 'email', 'tel'].includes(el.type)) return false;
          const ac = (el.autocomplete || '').toLowerCase();
          return ac === 'username' || ac === 'email';
        })[0] ?? null;
    }
  } else {
    // ★ パスワード欄が無いページで「最初のテキスト入力欄」に打ち込まない。
    //   検索窓・コメント欄・チャット入力にユーザー名を書き込む事故になる。
    //   ユーザー名は秘密ではないが、意図しない場所に入力されるのは
    //   「勝手に入力する製品」であって、この設計方針の逆。
    //   autocomplete のヒントが明示されている欄だけを対象にする。
    user =
      [...document.querySelectorAll('input')].filter((el) => {
        if (!visible(el) || !['text', 'email', 'tel'].includes(el.type)) return false;
        const ac = (el.autocomplete || '').toLowerCase();
        return ac === 'username' || ac === 'email';
      })[0] ?? null;
  }

  let filled = 0;
  if (user && username) filled += setValue(user, username) ? 1 : 0;
  if (pw && password) filled += setValue(pw, password) ? 1 : 0;
  return filled;
}

/**
 * 送信元を検証する。
 * この拡張にコンテンツスクリプトは無いので、正規の送信元は拡張自身のページだけ。
 * executeScript で注入した関数も同じ拡張IDを名乗れるため、URL が
 * chrome-extension://<自分のID>/ で始まることまで確認する。
 */
function senderIsOurPage(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return false;
  if (sender.tab) {
    // タブの中から来たもの＝ページに注入されたコード。UI ページは options ページなので
    // sender.url が拡張のオリジンで始まっていれば正規。
    return typeof sender.url === 'string' && sender.url.startsWith(`chrome-extension://${chrome.runtime.id}/`);
  }
  return typeof sender.url === 'string' && sender.url.startsWith(`chrome-extension://${chrome.runtime.id}/`);
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!senderIsOurPage(sender)) {
    sendResponse({ ok: false, error: 'forbidden' });
    return false;
  }
  (async () => {
    try {
      if (msg.type === 'status') {
        const s = await session.getUnlocked();
        sendResponse({ unlocked: !!s, minutes: await session.lockMinutes() });
        return;
      }

      if (msg.type === 'lock') {
        await session.lock();
        sendResponse({ ok: true });
        return;
      }

      if (msg.type === 'matches') {
        // ★ オリジン完全一致のみ。サブドメインのワイルドカードを認めない。
        //   2025年の調査で、全製品が apex の資格情報を全サブドメインに入れていた。
        //   忘れられた1つのサブドメインの XSS で全部漏れる、という増幅装置になる。
        const items = await decryptItems();
        if (!items) { sendResponse({ unlocked: false, matches: [] }); return; }
        await session.touch();
        const matches = items
          .filter((it) => Array.isArray(it.origins) && it.origins.includes(msg.origin))
          .map((it) => ({ id: it.id, name: it.name, username: it.username }));
        // 一致が無い時に「近いもの」を出さない（誤フィルの誘発を避ける）
        sendResponse({ unlocked: true, matches });
        return;
      }

      if (msg.type === 'fill') {
        const items = await decryptItems();
        if (!items) { sendResponse({ ok: false, error: 'locked' }); return; }
        const item = items.find((it) => it.id === msg.itemId);
        if (!item) { sendResponse({ ok: false, error: 'not found' }); return; }

        const tab = (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
        if (!tab?.id || !tab.url) { sendResponse({ ok: false, error: 'no active tab' }); return; }

        // 注入直前にもう一度オリジンを確認する（ポップアップを開いた後に
        // ページが遷移している可能性があるため）
        let origin;
        try {
          origin = new URL(tab.url).origin;
        } catch {
          sendResponse({ ok: false, error: 'bad tab url' });
          return;
        }
        if (!item.origins.includes(origin)) {
          sendResponse({ ok: false, error: 'このページのオリジンは、この項目に登録されていません' });
          return;
        }

        const res = await chrome.scripting.executeScript({
          // ★ allFrames: false。cross-origin iframe には絶対に入れない。
          target: { tabId: tab.id, allFrames: false },
          func: injectCredentials,
          // ★ 期待するオリジンをページ側にも渡して、注入された関数が **自分で**確かめる。
          //   ここでの tab.url 判定と実際の注入の間にページが遷移しうる（TOCTOU）。
          //   いまは activeTab の権限が遷移で失効することに助けられているだけで、
          //   コードはそれを一度も確認していない。将来 host_permissions を足した瞬間、
          //   この検査は黙って無意味になる（監査で検出）。
          args: [origin, item.username ?? '', item.password ?? ''],
        });
        await session.touch();
        sendResponse({ ok: true, filled: res?.[0]?.result ?? 0 });
        return;
      }

      sendResponse({ ok: false, error: 'unknown message' });
    } catch (e) {
      sendResponse({ ok: false, error: String(e?.message ?? e) });
    }
  })();
  return true; // 非同期応答
});
