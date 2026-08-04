/**
 * ============================================================================
 * i18n.js — 日本語 / English の文言カタログ【正典】
 * ============================================================================
 * 画面に出る文字列はここにしか書かない。UI 側で日本語を直書きしないこと。
 *
 * ★ ここに置いてはいけないもの
 *   暗号の識別子（HKDF の info 文字列・PRF salt・MAGIC・復旧キーの接頭辞など）は
 *   **翻訳対象ではない**。それらは core/src/format.js に固定値として在り、
 *   1バイトでも変えると既存の保管庫が開かなくなる。
 *   「YOURVAULT に改名したから "laxdvault/v1/..." も変えよう」は破滅的な誤り。
 *
 * ── 言語の決め方 ─────────────────────────────────────────────────────────
 *   1. ユーザーが明示的に選んだ言語（chrome.storage.local の "lang"）
 *   2. 無ければ chrome.i18n.getUILanguage() が ja で始まるかどうか
 *   3. それも無ければ英語
 * ============================================================================
 */

export const LANGS = ['ja', 'en'];

const M = {
  // --- 共通 ---
  appName: { ja: 'YOURVAULT', en: 'YOURVAULT' },
  tagline: {
    ja: 'パスキーのみ・量子耐性・エンドツーエンド暗号',
    en: 'Passkey-only · post-quantum · end-to-end encrypted',
  },
  langLabel: { ja: 'English', en: '日本語' },
  cancel: { ja: 'キャンセル', en: 'Cancel' },
  close: { ja: '閉じる', en: 'Close' },
  back: { ja: '戻る', en: 'Back' },
  save: { ja: '保存', en: 'Save' },
  delete: { ja: '削除', en: 'Delete' },
  edit: { ja: '編集', en: 'Edit' },
  revoke: { ja: '失効', en: 'Revoke' },
  unnamed: { ja: '(名称なし)', en: '(no name)' },
  items_n: { ja: (n) => `${n} 件`, en: (n) => `${n} item${n === 1 ? '' : 's'}` },

  // --- 未解錠画面 ---
  btnUnlock: { ja: 'パスキーで解錠', en: 'Unlock with passkey' },
  btnCreate: { ja: '新しい保管庫を作る', en: 'Create a new vault' },
  btnRestore: { ja: 'バックアップから復元', en: 'Restore from backup' },
  btnSelfTest: { ja: 'この端末で使えるか診断', en: 'Check if this device works' },
  lockedNote: {
    ja:
      'この保管庫は<b>サーバを使いません</b>。データはこの端末の中と、あなたが保存した' +
      'バックアップファイルにしかありません。<br>' +
      '開けられるのは <b>登録したパスキー</b> か <b>バックアップファイル＋復旧キー（紙）</b> だけです。',
    en:
      'This vault uses <b>no server</b>. Your data exists only on this device and in the ' +
      'backup files you save.<br>' +
      'It can be opened only by <b>a registered passkey</b> or <b>a backup file plus your printed recovery key</b>.',
  },
  noVaultYet: {
    ja:
      'この端末にはまだ保管庫がありません。<br>' +
      '初めてなら「この端末で使えるか診断」→「新しい保管庫を作る」。<br>' +
      '別の端末で作ったものを使うなら「バックアップから復元」。',
    en:
      'There is no vault on this device yet.<br>' +
      'First time? Run "Check if this device works", then "Create a new vault".<br>' +
      'Coming from another device? Use "Restore from backup".',
  },

  // --- 診断 ---
  selfTestRunning: {
    ja: '認証器を確認しています…（画面の指示に従ってください）',
    en: 'Checking your authenticator… (follow the prompts)',
  },
  selfTestOk: { ja: '<b>使えます。</b>', en: '<b>This device works.</b>' },
  selfTestNg: { ja: '<b>この認証器では使えません。</b>', en: '<b>This authenticator cannot be used.</b>' },
  selfTestOne: {
    ja: '対応しています（登録が1回のセレモニーで完了します）',
    en: 'Supported (registration completes in a single ceremony)',
  },
  selfTestTwo: {
    ja: '対応しています（登録時に2回タップが必要な認証器です）',
    en: 'Supported (this authenticator needs two taps at registration)',
  },
  selfTestRpid: {
    ja: (id) => `RP ID: ${id}（この拡張のID。変わると全パスキーが無効になります）`,
    en: (id) => `RP ID: ${id} (this extension's ID — if it changes, every passkey becomes useless)`,
  },
  selfTestCleanup: {
    ja:
      '※ 診断で作ったパスキーは使い捨てです。OS のパスキー一覧に ' +
      '「YOURVAULT self-test」が残るので、手で削除してください。',
    en:
      'Note: the passkey created by this check is disposable. Delete "YOURVAULT self-test" ' +
      'from your OS passkey list by hand.',
  },

  // --- 新規作成 ---
  createTitle: { ja: '新しい保管庫を作る', en: 'Create a new vault' },
  deviceNameLabel: { ja: 'この端末の名前（表示用・任意）', en: 'Name for this device (display only, optional)' },
  createWarn: {
    ja:
      '作成すると <b>復旧キット</b>が一度だけ表示されます。' +
      '<b>紙への印刷</b>と<b>バックアップファイルの保存</b>を両方してください。',
    en:
      'On creation your <b>recovery kit</b> is shown exactly once. ' +
      'You must both <b>print it</b> and <b>save the backup file</b>.',
  },
  createGo: { ja: 'パスキーを作成して開始', en: 'Create passkey and start' },
  creating: { ja: 'パスキーを作成しています…', en: 'Creating your passkey…' },
  createdOk: {
    ja: '保管庫を作成しました。紙の復旧キーとバックアップファイルを<b>別々の場所</b>に保管してください。',
    en: 'Vault created. Keep the printed recovery key and the backup file in <b>separate places</b>.',
  },

  // --- 復元 ---
  restoreTitle: { ja: 'バックアップから復元', en: 'Restore from backup' },
  restoreLead: {
    ja: '別の端末で使う場合も、パスキーを全部失った場合も、ここから始めます。',
    en: 'Start here both to use another device and to recover after losing every passkey.',
  },
  backupFileLabel: { ja: 'バックアップファイル（.lvault）', en: 'Backup file (.lvault)' },
  restoreModeTitle: { ja: 'この後どうするか', en: 'What do you want to do?' },
  modeEnroll: { ja: 'この端末を追加する（保管庫はそのまま）', en: 'Add this device (vault unchanged)' },
  modeFull: { ja: '完全復旧する（鍵を作り直す）', en: 'Full recovery (rebuild all keys)' },
  restoreModeNote: {
    ja:
      '<b>この端末を追加</b>: 他の端末のパスキーは今まで通り使えます。普段の「PCを増やす」はこちら。<br>' +
      '<b>完全復旧</b>: パスキーを全部失った／盗まれたとき。<b>既存のパスキーは全部無効になります</b>。',
    en:
      '<b>Add this device</b>: passkeys on your other devices keep working. Use this to add a PC.<br>' +
      '<b>Full recovery</b>: for when every passkey is lost or stolen. <b>All existing passkeys stop working.</b>',
  },
  recoveryKeyLabel: { ja: '復旧キー', en: 'Recovery key' },
  recoveryKeyHint: {
    ja: '大文字小文字とハイフンは無視されます。I と 1、O と 0 は自動で読み替えます。',
    en: 'Case and hyphens are ignored. I/1 and O/0 are corrected automatically.',
  },
  restoreGo: { ja: '実行する', en: 'Run' },
  restoreWorking: {
    ja: '処理しています…（鍵の再構築に数秒かかります）',
    en: 'Working… (rebuilding keys takes a few seconds)',
  },
  archiveRead: {
    ja: (when, seq, epoch, acct) => `読み込めました。作成: ${when} / seq ${seq} / 世代 ${epoch} / アカウント ${acct}…`,
    en: (when, seq, epoch, acct) => `Loaded. Created ${when} · seq ${seq} · epoch ${epoch} · account ${acct}…`,
  },
  pickBackupFirst: { ja: 'バックアップファイルを選んでください', en: 'Choose a backup file first' },
  enterRecoveryKey: { ja: '復旧キーを入れてください', en: 'Enter your recovery key' },
  olderConfirm: {
    ja: (a, b) =>
      `このバックアップは今より古いです（seq ${a} → 現在 ${b}）。\n取り込むと最近の変更が失われます。続けますか？`,
    en: (a, b) =>
      `This backup is older than what you have (seq ${a} → current ${b}).\nImporting it will lose recent changes. Continue?`,
  },
  enrolledOk: {
    ja: 'この端末を追加しました。次回からパスキーだけで開けます。',
    en: 'This device has been added. From now on your passkey alone will open the vault.',
  },
  fullRecoverConfirm: {
    ja: '完全復旧を実行します。既存のパスキーはすべて無効になります。よろしいですか？',
    en: 'Run full recovery? Every existing passkey will stop working.',
  },
  recoveredOk: {
    ja: '復元しました。古い復旧キットとパスキーはすべて無効になりました。',
    en: 'Recovered. The old recovery kit and all old passkeys are now useless.',
  },
  needsEnrollment: {
    ja:
      'このパスキーは登録されていますが、<b>この端末の鍵素材がありません</b>。<br>' +
      '「バックアップから復元」→「この端末を追加する」を実行してください（復旧キーが必要です）。<br>' +
      '<span class="muted">※ 同期パスキーを別端末で初めて使うと必ずこの状態になります。異常ではありません。</span>',
    en:
      'This passkey is registered, but <b>this device has no key material for it</b>.<br>' +
      'Use "Restore from backup" → "Add this device" (you will need your recovery key).<br>' +
      '<span class="muted">This always happens the first time you use a synced passkey on a new device. It is not an error.</span>',
  },

  // --- 保管庫 ---
  vaultTitle: { ja: '保管庫', en: 'Vault' },
  btnAdd: { ja: '＋ 追加', en: '+ Add' },
  btnBackup: { ja: 'バックアップを保存', en: 'Save backup' },
  btnImport: { ja: '他のアプリから取り込む', en: 'Import from another app' },
  btnLock: { ja: 'ロック', en: 'Lock' },
  filter: { ja: '絞り込み', en: 'Filter' },
  colName: { ja: '名前', en: 'Name' },
  colUser: { ja: 'ユーザー名', en: 'Username' },
  colOrigins: { ja: 'オリジン', en: 'Origins' },
  saving: { ja: '保存しています…', en: 'Saving…' },
  savedOk: { ja: '保存しました', en: 'Saved' },
  deleting: { ja: '削除しています…', en: 'Deleting…' },
  deletedOk: { ja: '削除しました', en: 'Deleted' },
  confirmDeleteItem: { ja: 'この項目を削除します。よろしいですか？', en: 'Delete this item?' },
  lockedOk: { ja: 'ロックしました', en: 'Locked' },
  autoLocked: { ja: '自動ロックしました', en: 'Auto-locked' },

  // --- 項目編集 ---
  itemTitle: { ja: '項目', en: 'Item' },
  fName: { ja: '名前', en: 'Name' },
  fType: { ja: '種類', en: 'Type' },
  fUser: { ja: 'ユーザー名', en: 'Username' },
  fPass: { ja: 'パスワード', en: 'Password' },
  fOrigins: { ja: 'オリジン（1行に1つ・完全一致のみ）', en: 'Origins (one per line, exact match only)' },
  fOriginsHint: {
    ja: 'サブドメインのワイルドカードは使えません。login.example.com は別行に書いてください。',
    en: 'No subdomain wildcards. Put login.example.com on its own line.',
  },
  fTotp: { ja: 'TOTP シークレット', en: 'TOTP secret' },
  fNotes: { ja: 'メモ', en: 'Notes' },
  tLogin: { ja: 'ログイン', en: 'Login' },
  tNote: { ja: 'メモ', en: 'Note' },
  tCard: { ja: 'カード', en: 'Card' },
  tIdentity: { ja: '個人情報', en: 'Identity' },
  tSsh: { ja: 'SSH鍵', en: 'SSH key' },
  tOther: { ja: 'その他', en: 'Other' },
  badOrigin: { ja: (o) => `オリジンとして解釈できません: ${o}`, en: (o) => `Not a valid origin: ${o}` },
  badOriginForm: {
    ja: (want, got) => `オリジンは "${want}" の形で書いてください（パスやクエリは不可）: ${got}`,
    en: (want, got) => `Write the origin as "${want}" (no path or query): ${got}`,
  },

  // --- バックアップ ---
  backupDirty: {
    ja:
      '<b>⚠ バックアップが最新ではありません。</b><br>' +
      'この保管庫はサーバに保存されていません。' +
      '<b>この端末のデータが消えたら、復旧キーがあっても中身は戻りません。</b><br>' +
      '「バックアップを保存」を押して、紙の復旧キーとは<b>別の場所</b>に置いてください。',
    en:
      '<b>⚠ Your backup is out of date.</b><br>' +
      'This vault is not stored on any server. ' +
      '<b>If this device loses its data, your recovery key alone will not bring the contents back.</b><br>' +
      'Press "Save backup" and keep it somewhere <b>separate</b> from your printed recovery key.',
  },
  backupClean: {
    ja: (when, seq) => `バックアップ済み（${when} / seq ${seq}）`,
    en: (when, seq) => `Backed up (${when} · seq ${seq})`,
  },
  backupCreating: { ja: 'バックアップを作成しています…', en: 'Creating backup…' },
  backupSaved: {
    ja: (f) => `保存しました: ${f}<br><span class="muted">紙の復旧キーとは<b>別の場所</b>に、できれば2箇所に置いてください。</span>`,
    en: (f) => `Saved: ${f}<br><span class="muted">Keep it <b>apart</b> from the printed key, ideally in two places.</span>`,
  },

  // --- 鍵の管理 ---
  keysTitle: { ja: '鍵の管理', en: 'Keys' },
  btnAddKey: { ja: 'パスキー／端末を追加', en: 'Add a passkey / device' },
  btnReissue: { ja: '復旧キットを作り直す', en: 'Reissue recovery kit' },
  btnPlainExport: { ja: '平文で書き出す（引っ越し用）', en: 'Export in cleartext (to migrate away)' },
  colKind: { ja: '種類', en: 'Kind' },
  colDevice: { ja: '端末', en: 'Device' },
  colCreated: { ja: '作成', en: 'Created' },
  kindPasskey: { ja: '🔑 パスキー', en: '🔑 Passkey' },
  kindRecovery: { ja: '📄 復旧キット', en: '📄 Recovery kit' },
  revokeNote: {
    ja: '失効させると保管庫の鍵が作り直され、全アイテムが新しい鍵で暗号化し直されます（レコードを消すだけでは失効になりません）。',
    en: 'Revoking rebuilds the vault key and re-encrypts every item (deleting a record alone would not revoke anything).',
  },
  lastPasskey: {
    ja: '最後のパスキーは失効させられません（先に別のパスキーを追加してください）',
    en: 'You cannot revoke your last passkey. Add another one first.',
  },
  confirmRevoke: {
    ja: 'このパスキーを失効させ、保管庫の鍵を作り直します。よろしいですか？',
    en: 'Revoke this passkey and rebuild the vault key. Continue?',
  },
  rotating: { ja: '鍵を作り直しています…', en: 'Rebuilding keys…' },
  revokedOk: {
    ja: '失効しました。保管庫は新しい鍵で暗号化し直されました。<b>バックアップを取り直してください。</b>',
    en: 'Revoked. The vault was re-encrypted with a new key. <b>Save a fresh backup.</b>',
  },
  addKeyPrompt: { ja: 'この鍵の名前（例: YubiKey / ノートPC）', en: 'Name for this key (e.g. YubiKey / laptop)' },
  addKeyRunning: { ja: '新しいパスキーを作成してください…', en: 'Create the new passkey…' },
  addedKey: {
    ja: (n) => `追加しました（解錠経路は ${n} 個になりました）。<b>バックアップを取り直してください。</b>`,
    en: (n) => `Added (${n} unlock paths now). <b>Save a fresh backup.</b>`,
  },
  confirmReissue: {
    ja: '新しい復旧キットを発行します。古い紙は使えなくなります。よろしいですか？',
    en: 'Issue a new recovery kit? The old printout will stop working.',
  },
  reissuing: { ja: '復旧キットを作り直しています…', en: 'Reissuing recovery kit…' },
  reissuedOk: {
    ja: '復旧キットを作り直しました。古い紙は破棄し、<b>バックアップも取り直してください。</b>',
    en: 'Recovery kit reissued. Destroy the old printout and <b>save a fresh backup</b>.',
  },

  // --- 復旧キット ---
  kitTitle: { ja: '復旧キット', en: 'Recovery kit' },
  kitWarn: {
    ja:
      'これは<b>いま一度だけ</b>表示されます。閉じると二度と表示できません。' +
      '印刷するか紙に書き写してください。写真・クラウド・他のパスワードマネージャに入れないこと。',
    en:
      'This is shown <b>exactly once</b> and can never be shown again. ' +
      'Print it or copy it onto paper. Do not photograph it, put it in the cloud, or store it in another password manager.',
  },
  kitBackupNote: {
    ja:
      '<b>復旧キーだけでは復元できません。</b>サーバを使わない設計のため、' +
      '封筒（鍵の入れ物）もあなたが持つ必要があります。' +
      '下のボタンで<b>バックアップファイルも必ず保存</b>し、紙とは別の場所に置いてください。',
    en:
      '<b>The recovery key alone is not enough.</b> Because there is no server, you also hold ' +
      'the envelopes that contain the keys. Use the button below to <b>save the backup file too</b>, ' +
      'and keep it somewhere separate from the paper.',
  },
  kitSaveBackup: { ja: 'バックアップファイルを保存', en: 'Save backup file' },
  kitSavedBackup: { ja: 'バックアップを保存しました（もう一度押せば再保存）', en: 'Backup saved (press again to re-save)' },
  kitPrint: { ja: '紙に印刷する', en: 'Print' },
  kitAck: { ja: '紙とファイルの両方を保管した', en: 'I have stored both the paper and the file' },
  kitPopupBlocked: {
    ja: 'ポップアップがブロックされました。テキストを手で控えてください。',
    en: 'The popup was blocked. Copy the text down by hand.',
  },

  // --- 取り込み ---
  importTitle: { ja: '他のパスワードマネージャから取り込む', en: 'Import from another password manager' },
  importLead: {
    ja:
      'Bitwarden の <b>パスワード保護つき JSON</b> が最も安全です（平文ファイルをディスクに置かずに移行できます）。<br>' +
      'その他 1Password / LastPass / KeePass / Chrome / Firefox / Dashlane / NordPass / Proton Pass などの ' +
      'CSV も列を自動判別して取り込みます。',
    en:
      'Bitwarden\'s <b>password-protected JSON</b> is safest (nothing is written to disk in cleartext).<br>' +
      'CSV exports from 1Password, LastPass, KeePass, Chrome, Firefox, Dashlane, NordPass, Proton Pass and ' +
      'others are also accepted — columns are detected automatically.',
  },
  importFile: { ja: 'エクスポートファイル', en: 'Export file' },
  importPass: { ja: 'ファイルパスワード（Bitwarden の暗号化エクスポートの場合）', en: 'File password (for Bitwarden encrypted exports)' },
  importGo: { ja: '取り込む', en: 'Import' },
  importing: { ja: '取り込んでいます…', en: 'Importing…' },
  importResult: {
    ja: (n, dup) => `${n} 件を取り込みました（重複除外 ${dup} 件）`,
    en: (n, dup) => `Imported ${n} item${n === 1 ? '' : 's'} (${dup} duplicate${dup === 1 ? '' : 's'} skipped)`,
  },
  importDetected: { ja: (src) => `形式: ${src}`, en: (src) => `Detected format: ${src}` },
  importDeleteSource: {
    ja: '元のエクスポートファイルは<b>すぐに削除</b>してください。',
    en: '<b>Delete the export file now.</b>',
  },
  importDeleteSourceEnc: {
    ja: '（暗号化ファイルですが、パスワードごと残すと意味がありません）',
    en: '(It is encrypted, but keeping it together with its password defeats the point.)',
  },
  importDeleteSourcePlain: { ja: '<b>平文で秘密が入っています。</b>', en: '<b>It contains your secrets in cleartext.</b>' },
  pickFile: { ja: 'ファイルを選んでください', en: 'Choose a file' },
  fileTooBig: { ja: 'ファイルが大きすぎます', en: 'That file is too large' },

  // --- 平文書き出し ---
  confirmPlainExport: {
    ja:
      '平文でパスワードを書き出します。\n' +
      'このファイルには秘密がそのまま入ります。他製品への引っ越し以外では使わないでください。\n' +
      '続けますか？',
    en:
      'Export your passwords in cleartext.\n' +
      'The file will contain your secrets as-is. Only use this to migrate to another product.\n' +
      'Continue?',
  },
  exporting: { ja: '書き出しています…', en: 'Exporting…' },
  plainExported: {
    ja: '平文ファイルを2つ書き出しました（JSON / CSV）。<b>使い終わったら確実に削除してください。</b>',
    en: 'Wrote two cleartext files (JSON and CSV). <b>Delete them as soon as you are done.</b>',
  },

  // --- エラー ---
  errRollback: {
    ja: '<b>取り込もうとしたデータが現在より古いです。</b>中止しました。',
    en: '<b>The data you tried to load is older than what you have.</b> Aborted.',
  },
  errSignature: {
    ja: '<b>保管庫の署名が検証できませんでした。</b>改竄されている可能性があります。中止しました。',
    en: '<b>The vault signature did not verify.</b> It may have been tampered with. Aborted.',
  },
  errLocked: { ja: 'ロックされています', en: 'The vault is locked' },
  errNoVault: {
    ja: 'この端末に保管庫がありません。新規作成するか、バックアップから復元してください。',
    en: 'There is no vault on this device. Create one, or restore from a backup.',
  },
  errWrongRecoveryKey: {
    ja: '復旧キーが違います（バックアップと紙の組み合わせが合っていない可能性もあります）',
    en: 'Wrong recovery key (the backup and the printout may not be a matching pair)',
  },
  backupFailed: {
    ja: (m) => `バックアップを保存できませんでした（保存されていません）: ${m}`,
    en: (m) => `The backup was NOT saved: ${m}`,
  },
  kitKeepAliveExpired: {
    ja: '⚠️ 復旧キットを長時間開いたままです。まもなく自動ロックします。先に印刷か書き写しを終えてください。',
    en: '⚠️ The recovery kit has been open a long time. Auto-lock will resume shortly — finish printing or copying it now.',
  },
  alreadyHasVault: {
    ja:
      'この端末には既に保管庫があります。新しく作ると別の保管庫になります。' +
      'いまの保管庫を開くには「パスキーで解錠」を、' +
      '別の端末の保管庫を持ってくるには「バックアップから復元」を使ってください。',
    en:
      'This device already has a vault. Creating one would make a different vault. ' +
      'Use "Unlock with passkey" to open this one, or "Restore from backup" to bring in another device’s vault.',
  },
  draftDiscarded: {
    ja:
      '自動ロック前に編集していた項目を開き直しました。' +
      '**書きかけの変更は残っていません**（ロック中に平文を持ち続けないため）。',
    en:
      'Reopened the item you were editing. **Unsaved changes were not kept** — ' +
      'holding your plaintext through a lock would defeat the lock.',
  },
  confirmRevokeLastLive: {
    ja:
      '⚠️ これを失効させると、**この端末で実際に開けたパスキーが1本も残りません**。\n\n' +
      '一覧に他のパスキーが並んでいても、その端末のデータを消していたり、\n' +
      'OS からパスキーを削除していると、記録が残っているだけで実際には開けません。\n\n' +
      '他の端末で今も開けることを確認してから進めてください。続けますか？',
    en:
      '⚠️ Revoking this leaves **no passkey that has ever opened the vault on this device**.\n\n' +
      'Other passkeys may be listed, but a record is not proof: a device whose data was cleared, ' +
      'or a passkey deleted from the OS, still appears here and cannot open anything.\n\n' +
      'Confirm another device can still open the vault first. Continue?',
  },
  revokeAbortedUseRecovery: {
    ja:
      '失効を中止しました。解錠中に侵害された端末は失効では追い出せません。' +
      '「バックアップから復元」→「完全復旧」で鍵一式を作り直してください。',
    en:
      'Revoke cancelled. Revoking cannot evict an attacker who had the vault key. ' +
      'Use "Restore from backup" → "Full recovery" to mint an entirely new key set.',
  },
  slotsChangedConfirm: {
    ja: (n, list) =>
      `このバックアップの解錠経路 ${n} 個が、この端末にあるものと中身が違います:\n${list}\n\n` +
      '心当たりがあるなら正常です（その端末を登録し直した後に取ったバックアップなど）。\n' +
      '心当たりが無い場合、そのファイルは壊れているか改変されています。続けますか？',
    en: (n, list) =>
      `${n} unlock path(s) in this backup differ from what this device has:\n${list}\n\n` +
      'This is normal if you re-enrolled that device after taking it. If you do not recognise it, ' +
      'the file is damaged or has been altered. Continue?',
  },
  forkedConfirm: {
    ja: (seq) =>
      `⚠️ このバックアップは、この端末と**同じ版番号（${seq}）なのに中身が違います**。\n\n` +
      '2台が同じ版から別々に編集を続けた状態です。どちらか一方の変更が必ず消えます。\n\n' +
      '取り込むと、この端末側の変更が失われます。続けますか？\n' +
      '（先にこの端末のバックアップを保存しておくことを強くおすすめします）',
    en: (seq) =>
      `⚠️ This backup has the **same version number (${seq}) but different contents** than this device.\n\n` +
      'Two devices continued editing from the same version. One side’s changes will be lost.\n\n' +
      "Importing this discards this device's changes. Continue?\n" +
      '(Strongly consider saving a backup of this device first.)',
  },
  settingsTitle: { ja: '設定', en: 'Settings' },
  lockMinutesLabel: { ja: '自動ロックまで（分）', en: 'Auto-lock after (minutes)' },
  lockMinutesSaved: {
    ja: (n) => `自動ロックを ${n} 分に変更しました。`,
    en: (n) => `Auto-lock is now ${n} minute${Number(n) === 1 ? '' : 's'}.`,
  },
  working: { ja: '処理中…', en: 'Working…' },
  btnWipeDevice: { ja: 'この端末から保管庫を消す', en: 'Remove this vault from this device' },
  wipeNote: {
    ja:
      'この端末のデータだけを消します。バックアップファイルと復旧キーの両方があれば戻せますが、' +
      '片方でも欠けていると二度と戻りません。',
    en:
      'Erases this device\'s copy only. You can come back with your backup file AND your recovery key — ' +
      'without both, the data is gone for good.',
  },
  confirmWipe1: {
    ja:
      'この端末から保管庫を消します。\n\n' +
      '戻すには「バックアップファイル」と「復旧キー」の**両方**が要ります。\n' +
      '両方が手元にあることを確認しましたか？',
    en:
      'This removes the vault from this device.\n\n' +
      'Getting back in requires BOTH your backup file and your recovery key.\n' +
      'Have you confirmed you have both?',
  },
  confirmWipe2: {
    ja: '最終確認です。本当に消しますか？ この操作は取り消せません。',
    en: 'Last check. Really erase it? This cannot be undone.',
  },
  wipedOk: { ja: 'この端末から消しました。', en: 'Removed from this device.' },
  slotsGainedConfirm: {
    ja: (n, list) =>
      `⚠️ このバックアップには、いまこの端末が知らない解錠経路が ${n} 個入っています:\n${list}\n\n` +
      '身に覚えがなければ取り込まないでください。' +
      '保管庫の鍵を知った第三者が自分用の経路を足したファイルだと、' +
      '取り込んだ後にパスキーを失効させても相手を追い出せません。\n\n' +
      '（自分で別の端末を登録した後のバックアップなら正常です）\n\n続けますか？',
    en: (n, list) =>
      `⚠️ This backup contains ${n} unlock path(s) this device does not know about:\n${list}\n\n` +
      'Do not import it if you do not recognise them. If someone who learned your vault key ' +
      'added a path of their own, revoking your passkeys afterwards will not evict them.\n\n' +
      '(This is normal for a backup taken after you enrolled another device.)\n\nContinue?',
  },
  errSlotTampered: {
    ja:
      '<b>この解錠経路は改変されている可能性があります</b>。<br>' +
      '鍵は正しいのに中身が開けない、または保存されている宛先があなたの鍵と一致しません。<br>' +
      '別のバックアップファイルを試してください。開けたら、パスキーの失効ではなく' +
      '<b>「完全復旧」</b>で鍵一式を作り直してください。',
    en:
      '<b>This unlock path may have been tampered with.</b><br>' +
      'Your key is correct but the envelope will not open, or the stored public key does not ' +
      'match yours.<br>Try another backup file. If one opens, use <b>Full recovery</b> to mint an ' +
      'entirely new key set — revoking the passkey is not enough.',
  },
  confirmRevokeCompromised: {
    ja:
      'この端末が「解錠したまま」の状態で乗っ取られた可能性はありますか？\n\n' +
      '【はい（OK）】の場合、失効では追い出せません。この操作を中止して、' +
      '「バックアップから復元」→「完全復旧」を行ってください。\n\n' +
      '【いいえ（キャンセル）】なら、このまま失効を続けます。',
    en:
      'Could this device have been compromised while the vault was unlocked?\n\n' +
      'If YES (OK): revoking will not evict the attacker. Stop here and use ' +
      '"Restore from backup" → "Full recovery" instead.\n\n' +
      'If NO (Cancel): the revoke will continue.',
  },
  thisDevice: { ja: 'いま使っている端末', en: 'the device you are using now' },
  deviceNamePlaceholder: {
    ja: '例: 自宅PC / 仕事用ノート / YubiKey（個人情報は書かない）',
    en: 'e.g. Home PC / work laptop / YubiKey (no personal details)',
  },
  confirmRevokeSelf: {
    ja:
      '⚠️ これは **いまあなたが使っている端末** のパスキーです。\n\n' +
      '失効させると、この端末からは開けなくなります。\n' +
      '元に戻すにはバックアップファイルと復旧キーの両方が要ります。\n\n' +
      '本当に失効させますか？',
    en:
      '⚠️ This is the passkey for **the device you are using right now**.\n\n' +
      'Revoking it means this device can no longer open the vault.\n' +
      'Getting back in requires both your backup file and your recovery key.\n\n' +
      'Revoke it anyway?',
  },
  enrollRolledBack: {
    ja: '※ 取り込みは取り消して、元の状態に戻しました。',
    en: 'The import was rolled back; your previous state has been restored.',
  },
  createNewPasskeyConfirm: {
    ja:
      'この端末では既存のパスキーを出せませんでした。\n\n' +
      '新しいパスキーを作りますか？\n' +
      '（取り消したつもりなら「キャンセル」。セキュリティキーは作れる数に上限があり、' +
      'WebAuthn には削除する方法がありません）',
    en:
      'No existing passkey could be presented on this device.\n\n' +
      'Create a new passkey?\n' +
      '(If you meant to cancel, choose Cancel. Security keys hold a limited number of ' +
      'passkeys and WebAuthn provides no way to delete one.)',
  },
  slotRecovery: { ja: '復旧キー', en: 'recovery key' },
  slotPasskey: { ja: '名称のないパスキー', en: 'unnamed passkey' },
  slotsLostConfirm: {
    ja: (n, list) =>
      `このバックアップには、いまこの端末が持っている解錠経路 ${n} 個が入っていません:\n${list}\n\n` +
      '取り込むとその鍵は使えなくなります（予備のハードウェアキー等）。続けますか？',
    en: (n, list) =>
      `This backup is missing ${n} unlock path(s) you currently have:\n${list}\n\n` +
      'Importing it will make those keys useless (e.g. a spare hardware key). Continue?',
  },
  errDeviceSecretLost: {
    ja:
      '<b>この端末の鍵素材が失われています</b>（ブラウザのデータ削除などが原因）。<br>' +
      'いまのパスキーではこの保管庫を開けません。' +
      '「バックアップから復元」→「この端末を追加する」または「完全復旧」を実行してください（復旧キーが必要です）。',
    en:
      "<b>This device's key material is gone</b> (browser data was likely cleared).<br>" +
      'Your current passkey cannot open this vault. Use "Restore from backup" → ' +
      '"Add this device" or "Full recovery" (you will need your recovery key).',
  },
  errConflict: {
    ja: (a, b) =>
      `<b>別の画面がこの保管庫を更新しました</b>（読み込んだ版 ${a} / 現在 ${b}）。` +
      '上書きすると相手の変更が消えるので保存しませんでした。<br>' +
      'この画面を再読み込み（F5）してから、もう一度編集してください。',
    en: (a, b) =>
      `<b>Another window updated this vault</b> (you loaded seq ${a}, stored is ${b}). ` +
      'Saving would have discarded those changes, so nothing was written.<br>' +
      'Reload this page (F5) and make your edit again.',
  },

  // --- ローカル復旧 ---
  modeLocal: { ja: 'この端末のデータで復旧（ファイル不要）', en: 'Recover using this device (no file)' },
  localRecoverNote: {
    ja:
      '<b>この端末のデータで復旧</b>: パスキーだけを失った場合はこれ。' +
      'この端末に保管庫が残っているので、<b>バックアップファイルは要りません</b>。' +
      '古いファイルを使って最近の変更を失う心配もありません。',
    en:
      '<b>Recover using this device</b>: use this if you only lost your passkeys. ' +
      'The vault is still on this device, so <b>no backup file is needed</b> — ' +
      'and you cannot lose recent changes to an older file.',
  },
  localRecoverConfirm: {
    ja: 'この端末のデータから復旧します。既存のパスキーはすべて無効になります。よろしいですか？',
    en: 'Recover from the data on this device? Every existing passkey will stop working.',
  },
  olderRecoverConfirm: {
    ja: (a, b) =>
      `このバックアップは、この端末の記録より古いです（seq ${a} → 記録 ${b}）。\n` +
      'このまま復旧すると、最近の変更が失われます。\n' +
      'パスキーを失っただけなら「この端末のデータで復旧」を選んでください。\n続けますか？',
    en: (a, b) =>
      `This backup is older than what this device has recorded (seq ${a} → recorded ${b}).\n` +
      'Recovering from it will lose recent changes.\n' +
      'If you only lost your passkeys, choose "Recover using this device" instead.\n Continue?',
  },

  // --- ポップアップ ---
  popLocked: { ja: '🔒 ロック中', en: '🔒 Locked' },
  popUnlocked: { ja: (m) => `🔓 解錠中（${m} 分で自動ロック）`, en: (m) => `🔓 Unlocked (auto-lock in ${m} min)` },
  popOpen: { ja: '保管庫を開く', en: 'Open vault' },
  popFill: { ja: '入力', en: 'Fill' },
  popNoMatch: { ja: (o) => `${o} に登録された項目はありません`, en: (o) => `No items registered for ${o}` },
  popNotUsable: { ja: 'このページには入力できません', en: 'Cannot fill on this page' },
  popNoPage: { ja: '(このページでは使えません)', en: '(not available on this page)' },
  popFilled: { ja: (n) => `${n} 箇所に入力しました`, en: (n) => `Filled ${n} field${n === 1 ? '' : 's'}` },
  popNoField: { ja: '入力できる欄が見つかりませんでした', en: 'No fillable field was found' },
  popFillFailed: { ja: '入力に失敗しました', en: 'Fill failed' },
};

let current = 'ja';

export function setLang(l) {
  current = LANGS.includes(l) ? l : 'en';
}

export function getLang() {
  return current;
}

/** 保存された選択、無ければ UI 言語から決める。 */
export async function initLang() {
  try {
    const saved = (await chrome.storage.local.get('lang')).lang;
    if (LANGS.includes(saved)) {
      current = saved;
      return current;
    }
  } catch {
    /* storage が使えない文脈（テスト等）では既定に落とす */
  }
  let ui = 'en';
  try {
    ui = chrome.i18n?.getUILanguage?.() ?? navigator.language ?? 'en';
  } catch {
    ui = navigator.language ?? 'en';
  }
  current = String(ui).toLowerCase().startsWith('ja') ? 'ja' : 'en';
  return current;
}

export async function saveLang(l) {
  setLang(l);
  try {
    await chrome.storage.local.set({ lang: current });
  } catch {
    /* 保存できなくても表示は切り替わる */
  }
}

/**
 * 文言を引く。値が関数なら引数を渡して呼ぶ。
 * 未定義キーは開発時に気付けるよう、キー名をそのまま返す（画面が空にならない）。
 */
export function t(key, ...args) {
  const e = M[key];
  if (!e) return key;
  const v = e[current] ?? e.en ?? e.ja;
  return typeof v === 'function' ? v(...args) : v;
}

/**
 * HTML 内の data-i18n / data-i18n-html / data-i18n-ph を一括で埋める。
 *  - data-i18n      … textContent（HTMLを解釈しない＝安全側）
 *  - data-i18n-html … innerHTML（カタログ内の <b> 等を効かせたい所だけ）
 *  - data-i18n-ph   … placeholder
 * ★ カタログの文字列は**すべて自分で書いたもの**で、ユーザー入力を含まない。
 *   ユーザー入力を i18n-html に流し込まないこと。
 */
export function applyDom(root = document) {
  for (const el of root.querySelectorAll('[data-i18n]')) el.textContent = t(el.dataset.i18n);
  for (const el of root.querySelectorAll('[data-i18n-html]')) el.innerHTML = t(el.dataset.i18nHtml);
  for (const el of root.querySelectorAll('[data-i18n-ph]')) el.placeholder = t(el.dataset.i18nPh);
  document.documentElement.lang = current;
}
