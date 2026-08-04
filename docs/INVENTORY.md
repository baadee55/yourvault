# 構成インベントリ（自動生成 — 手で編集しない）

`node scripts/inventory.mjs --write` で作り直す。
内容はすべてコードから導出しているので、コードを変えればここも変わる。

- ソースファイル: 26 本
- テスト: 158 件（うち退行防止 ★ が 25 件）
- 宣言されている不変条件: 11 件

## サブシステムと正典ファイル

各サブシステムの仕様は、正典ファイル**冒頭のコメント**が唯一の定義。
ここを読まずに触らないこと。

| サブシステム | 正典ファイル |
|---|---|
| バックアップファイル形式 | `core/src/archive.js` |
| 鍵階層・解錠スロット | `core/src/envelope.js` |
| 暗号ワイヤ形式・AAD | `core/src/format.js` |
| 保管庫の中身・署名・巻き戻し検出 | `core/src/vault.js` |
| ローカル保管・巻き戻し検出の基準線 | `extension/src/localstore.js` |
| WebAuthn・PRF セレモニー | `extension/src/passkey.js` |
| 登録/解錠/復旧/保存の手順 | `extension/src/vaultclient.js` |

## ファイル一覧

| ファイル | 行 | エクスポート |
|---|---:|---|
| `core/src/aead.js` | 124 | DecryptError, seal, open, tryOpen, sealPadded, openPadded |
| `core/src/archive.js` | 287 | ARCHIVE_MAGIC, ARCHIVE_VERSION, ARCHIVE_EXT, FILENAME_PREFIX, ArchiveError, buildArchive, parseArchive, arc… |
| `core/src/bytes.js` | 198 | u8, bytesToUtf8, timingSafeEqual, u32be, readU32be, u64be, toB64url, fromB64url, fromB64, toB64, toCrockfor… |
| `core/src/envelope.js` | 594 | SLOT_PASSKEY, SLOT_RECOVERY, slotObjectId, subKeys, createSlot, checkSlot, SlotTamperError, openSlot, kekFo… |
| `core/src/format.js` | 248 | MAGIC, FORMAT_VERSION, SUITE_XCHACHA20POLY1305, NONCE_LEN, KEY_LEN, TAG_LEN, HEADER_LEN, KIND, VAULT_NONE, … |
| `core/src/import/bitwarden.js` | 645 | BitwardenImportError, KDF_PBKDF2, KDF_ARGON2ID, deriveExportKey, decryptEncString, detectFormat, parseExpor… |
| `core/src/import/generic.js` | 215 | mapColumns, guessSource, importGenericCsv |
| `core/src/import/index.js` | 76 | importAny |
| `core/src/kdf.js` | 120 | derive, deriveSub, deriveKekPasskey, deriveKekRecovery, ARGON2_PARAMS, deriveRecoveryAuth |
| `core/src/pq.js` | 198 | KEM, KEM_SEED_LEN, KEM_PUBKEY_LEN, KEM_CIPHERTEXT_LEN, KEM_SHARED_LEN, SIGN_SEED_LEN, ED25519_SIG_LEN, MLDS… |
| `core/src/recovery.js` | 195 | RECOVERY_PREFIX, RECOVERY_KEY_LEN, RecoveryKeyError, generateRecoveryKey, encodeRecoveryKey, decodeRecovery… |
| `core/src/vault.js` | 378 | ITEM_TYPES, newItem, sealItem, openItem, sealVault, RollbackError, SignatureError, openVault, vaultTag, ver… |
| `extension/src/device.js` | 187 | DeviceSecretLostError, getDeviceSecret, getDeviceId, resetDeviceSecret, forgetDevice |
| `extension/src/i18n.js` | 685 | LANGS, setLang, getLang, initLang, saveLang, t, applyDom |
| `extension/src/localstore.js` | 268 | CasMismatchError, putAllIfSeq, loadState, hasAccount, saveState, markBackedUp, getBackupState, getLastSeen,… |
| `extension/src/passkey.js` | 417 | PasskeyError, rpId, selfTest, normalizePrf, createPasskeyWithPrf, assertWithPrf, signalRemoved |
| `extension/src/session.js` | 149 | DEFAULT_LOCK_MINUTES, setUnlocked, getUnlocked, touch, lock, isUnlocked, lockMinutes, setLockMinutes |
| `extension/src/sw.js` | 243 | — |
| `extension/src/ui/popup.js` | 107 | — |
| `extension/src/ui/vault.js` | 891 | — |
| `extension/src/vaultclient.js` | 1025 | slotKeyOf, hasAccount, register, unlock, unlockFromSession, ConflictError, save, VaultTooLargeError, makeBa… |
| `scripts/build-extension.mjs` | 117 | — |
| `scripts/extension-key.mjs` | 63 | parseExtensionKey, extensionIdFromKey |
| `scripts/fix-extension-id.mjs` | 121 | extensionIdFromDer |
| `scripts/inventory.mjs` | 173 | — |
| `scripts/verify-guards.mjs` | 452 | — |

## 不変条件 → それを守るテスト

「破ると壊れる約束」と、それを機械で守っているテストの対応。
テストの無い不変条件は約束していないのと同じなので、`--check` で落ちる。

### `core/src/envelope.js`

- **checkSlot を通す前に、KEK で何かを包んだり開いたりしない**（core/src/envelope.js:247）
  - ✅ `スロットの入れ替え攻撃: 別スロットのレコードを混ぜても開かない`
- **checkSlot が通ったのに封筒が開けない場合は「鍵違い」ではなく改竄として扱う**（core/src/envelope.js:250）
  - ✅ `★ 宛先を差し替えられたスロットは、解錠時に専用エラーで止まる`
- **保存されている KEM 公開鍵が、自分のシードから作れる公開鍵と一致すること**（core/src/envelope.js:254）
  - ✅ `★ 宛先を差し替えられたスロットは、解錠時に専用エラーで止まる`

### `extension/src/localstore.js`

- **lastSeen（巻き戻し検出の基準線）を resetSeen 無しで後退させない**（extension/src/localstore.js:160）
  - ✅ `★ saveState は lastSeen を後退させない（巻き戻し検出の基準線を守る）`
- **基準線より下のレコードは、resetSeen が無ければ**保存自体を断る****（extension/src/localstore.js:163）
  - ✅ `★ 復旧は巻き戻し検出の基準線を張り直す（自分で書いたレコードを開けなくしない）`

### `extension/src/vaultclient.js`

- **手元の状態を書き換える前に、鍵無しでできる検証を全部通す**（extension/src/vaultclient.js:382）
  - ✅ `★ 署名が合わないバックアップは取り込まない（保存する前に弾く）`
- **アカウントの同一性（signPublicKey）が違うファイルは取り込まない**（extension/src/vaultclient.js:386）
  - ✅ `★ 別のアカウントの署名鍵を持つファイルは取り込まない`
- **手元にもあるスロットの KEK 層（kdfSalt/encKemSeed/check）は byte 一致すること**（extension/src/vaultclient.js:389）
  - ✅ `★ 封筒だけ差し替えたバックアップは取り込まない（署名は本物のまま）`
- **keyset と vault の世代が食い違うファイルは取り込まない**（extension/src/vaultclient.js:393）
  - ✅ `★ 鍵の世代と保管庫の世代が食い違うバックアップは取り込まない`
- **解錠経路が**増える**場合も、消える場合と同様に人間の確認を要求する**（extension/src/vaultclient.js:396）
  - ✅ `★ 知らない解錠経路が増えるバックアップは、確認なしに取り込まない`
- **取り込んだ直後は「未バックアップ」にする（どのファイルとも一致しないため）**（extension/src/vaultclient.js:400）
  - ✅ `★ 取り込んだ直後は「未バックアップ」になる（緑のまま嘘をつかない）`

