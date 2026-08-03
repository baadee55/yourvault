/**
 * _fakeenv.js — 拡張のコードを Node で動かすための最小の疑似環境。
 *
 * （ファイル名が *.test.js ではないので、テストランナーには拾われない）
 *
 * ★ なぜ必要か
 *   これまでテストは core/ だけを見ており、extension/ のロジック
 *   （保存の競合検出・バックアップの取り込み・ロック）は一度も実行されていなかった。
 *   実際そこに「別タブの変更を黙って消す」バグが残っていた。
 *   ブラウザを立ち上げずに、その層を実際に動かして確かめられるようにする。
 *
 * ★ 何を模擬しないか
 *   navigator.credentials（WebAuthn）は模擬しない。
 *   PRF は認証器の中の秘密であり、偽物で通したテストは何も保証しないため。
 *   パスキーが要る経路は core の関数で状態を組み立ててから検証する。
 */

/** ごく小さい IndexedDB。get / put / delete と、トランザクションの完了通知だけ。 */
class FakeIDB {
  constructor() {
    this.stores = new Map();
  }

  _store(name) {
    if (!this.stores.has(name)) this.stores.set(name, new Map());
    return this.stores.get(name);
  }

  open(_name, _version) {
    const req = { result: null, onsuccess: null, onerror: null, onupgradeneeded: null };
    const db = {
      objectStoreNames: { contains: (n) => this.stores.has(n) },
      createObjectStore: (n) => this._store(n),
      close: () => {},
      transaction: (name, _mode) => {
        const tx = { oncomplete: null, onerror: null, onabort: null, error: null };
        const store = this._store(name);
        const finish = () => queueMicrotask(() => tx.oncomplete?.());
        tx.objectStore = () => ({
          get: (k) => {
            const r = { result: store.get(k), onsuccess: null, onerror: null };
            queueMicrotask(() => {
              r.onsuccess?.();
              finish();
            });
            return r;
          },
          put: (v, k) => {
            store.set(k, v);
            const r = { onsuccess: null, onerror: null };
            queueMicrotask(() => {
              r.onsuccess?.();
              finish();
            });
            return r;
          },
          delete: (k) => {
            store.delete(k);
            const r = { onsuccess: null, onerror: null };
            queueMicrotask(() => {
              r.onsuccess?.();
              finish();
            });
            return r;
          },
        });
        return tx;
      },
    };
    req.result = db;
    queueMicrotask(() => {
      this._store('state');
      this._store('keys');
      req.onupgradeneeded?.();
      req.onsuccess?.();
    });
    return req;
  }
}

function fakeArea() {
  const data = new Map();
  const listeners = [];
  return {
    _data: data,
    _listeners: listeners,
    async get(keys) {
      const out = {};
      const list = typeof keys === 'string' ? [keys] : Array.isArray(keys) ? keys : Object.keys(keys ?? {});
      for (const k of list) if (data.has(k)) out[k] = data.get(k);
      return out;
    },
    async set(obj) {
      const changes = {};
      for (const [k, v] of Object.entries(obj)) {
        changes[k] = { oldValue: data.get(k), newValue: v };
        data.set(k, v);
      }
      for (const fn of listeners) fn(changes);
    },
    async remove(keys) {
      const list = typeof keys === 'string' ? [keys] : keys;
      const changes = {};
      for (const k of list) {
        changes[k] = { oldValue: data.get(k), newValue: undefined };
        data.delete(k);
      }
      for (const fn of listeners) fn(changes);
    },
    onChanged: { addListener: (fn) => listeners.push(fn) },
  };
}

/**
 * 疑似環境を入れる。**拡張モジュールを import する前に呼ぶこと**
 * （import は巻き上げられるので、テスト側は動的 import を使う）。
 */
export function installFakeEnv() {
  globalThis.indexedDB = new FakeIDB();
  const session = fakeArea();
  const local = fakeArea();
  globalThis.chrome = {
    runtime: { id: 'faketestextensionidfaketestextid' },
    storage: { session, local },
    i18n: { getUILanguage: () => 'en-US' },
  };
  return { session, local };
}

/** 端末を丸ごと入れ替えた状況（別PC）を作る */
export function resetDevice() {
  globalThis.indexedDB = new FakeIDB();
  const session = fakeArea();
  const local = fakeArea();
  globalThis.chrome.storage.session = session;
  globalThis.chrome.storage.local = local;
  return { session, local };
}
