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

/**
 * 小さい IndexedDB。
 *
 * ★ 実物に寄せてある性質（**ここに頼って壊れないようにしている**ので手を抜かない）
 *   1. 同じストアに対する readwrite トランザクションは **直列に**動く。
 *      重なると「読んだ時と同じ版か」を確かめてから書く意味が消え、
 *      2つのタブが同時に保存して片方の中身だけが残る。
 *   2. 書き込みは **コミットまで見えない**（同じ tx の中からだけ見える）。
 *   3. `abort()` があり、そのトランザクションの書き込みは**捨てられる**。
 *
 *   以前はどれも模擬しておらず、`put` が即座に本体へ書き込んでいた。
 *   その状態で「同時保存を防いだ」と主張するテストを書いても、何も確かめていない。
 */
const DELETED = Symbol('deleted');

class FakeIDB {
  constructor() {
    this.stores = new Map();
    this.tails = new Map(); // ストアごとの直列化キュー
  }

  _store(name) {
    if (!this.stores.has(name)) this.stores.set(name, new Map());
    return this.stores.get(name);
  }

  /** そのストアの readwrite を1つずつにするためのロック */
  _lock(name) {
    const prev = this.tails.get(name) ?? Promise.resolve();
    let release;
    const mine = new Promise((r) => (release = r));
    this.tails.set(name, prev.then(() => mine));
    return { acquired: prev, release };
  }

  open(_name, _version) {
    const req = { result: null, onsuccess: null, onerror: null, onupgradeneeded: null };
    const db = {
      objectStoreNames: { contains: (n) => this.stores.has(n) },
      createObjectStore: (n) => this._store(n),
      close: () => {},
      transaction: (name, mode = 'readonly') => {
        const store = this._store(name);
        const rw = mode === 'readwrite';
        const lock = rw ? this._lock(name) : { acquired: Promise.resolve(), release: () => {} };
        const buffer = new Map(); // コミットまで本体へ書かない
        let pending = 0;
        let aborted = false;
        let settled = false;

        const tx = { oncomplete: null, onerror: null, onabort: null, error: null };

        const settle = () => {
          if (settled || pending > 0) return;
          settled = true;
          if (aborted) {
            lock.release();
            queueMicrotask(() => tx.onabort?.());
            return;
          }
          for (const [k, v] of buffer) {
            if (v === DELETED) store.delete(k);
            else store.set(k, v);
          }
          lock.release();
          queueMicrotask(() => tx.oncomplete?.());
        };

        // 要求はロックを取ってから実行する。exec の中で更に要求が積まれても拾えるよう、
        // pending を減らすのは exec を呼んだ後にする。
        const run = (exec) => {
          pending++;
          lock.acquired.then(() => {
            if (aborted) {
              pending--;
              queueMicrotask(settle);
              return;
            }
            exec();
            pending--;
            queueMicrotask(settle);
          });
        };

        const view = (k) => (buffer.has(k) ? (buffer.get(k) === DELETED ? undefined : buffer.get(k)) : store.get(k));

        tx.abort = () => {
          aborted = true;
          buffer.clear();
          queueMicrotask(settle);
        };
        tx.objectStore = () => ({
          get: (k) => {
            const r = { result: undefined, onsuccess: null, onerror: null };
            run(() => {
              r.result = view(k);
              r.onsuccess?.();
            });
            return r;
          },
          put: (v, k) => {
            const r = { onsuccess: null, onerror: null };
            run(() => {
              buffer.set(k, v);
              r.onsuccess?.();
            });
            return r;
          },
          delete: (k) => {
            const r = { onsuccess: null, onerror: null };
            run(() => {
              buffer.set(k, DELETED);
              r.onsuccess?.();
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
