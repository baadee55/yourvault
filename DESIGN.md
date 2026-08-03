# YOURVAULT — 設計書（正典）

> このファイルは「なぜこの形なのか」の唯一の根拠。実装の細部は各正典ファイルの冒頭コメントにある。
> 暗号形式の正典 = `core/src/format.js` / 鍵階層の正典 = `core/src/envelope.js`
>
> ⚠️ 以下に出てくる `laxdvault/v1/...` `LAXDVAULT-CHECKVALUE-v1` 等の識別子は
> **製品名を YOURVAULT に変えた後も凍結**している。1バイトでも変えると既存の保管庫が
> 開かなくなる。名前の統一のために書き換えないこと。

最終更新: 2026-07-31

---

## 0. これは何か

パスキーのみ（マスターパスワード無し）で開く、量子耐性のエンドツーエンド暗号パスワード保管庫。
Bitwarden を参考にし、**Bitwarden が構造的に持っている弱点を最初から持たない**ことを目標にする。

対象環境は **Chrome / Edge（Chromium）＋ Chrome拡張のみ**。古い環境・非対応環境は切り捨てる（互換モードを作らない＝互換モードこそが既存製品の攻撃経路だったため）。

### ★ サーバを持たない（2026-08-01 に方針変更）

**サーバも独自ドメインも使わない。** 根拠は Chromium のこの実装:

```
// Extensions are always allowed to assert their own extension identifier.
// This has special handling in MaybeGetRelyingPartyIdOverride, the RP ID
// will be prefixed with the extension scheme to isolate it from web origins.
if (extension.id() == rp_id) { return true; }
```
（`chrome/browser/webauthn/chrome_web_authentication_delegate.cc`）

つまり **拡張は自分の拡張IDをそのまま RP ID にできる**。`host_permissions` も `/.well-known/webauthn` も不要で、RP ID は `chrome-extension://<id>` に書き換えられて Web オリジンから隔離される。

これでサーバレスにできて、しかも**硬くなる**:

- **自前 WebAuthn 検証（PHP 約450行）が不要になる** — 認証する相手が存在しないため。
  最大の自作暗号面が丸ごと消える
- **「悪意あるサーバ」という脅威クラスが存在しなくなる**
- セッション・stepup・CAS・CSRF・レート制限がすべて不要

代償は §1.1 に正直に書く。

---

## 1. 脅威モデル（先に宣言する）

「ゼロ知識」という語は使わない（USENIX Security '26 で学術的に否定された marketing 用語）。

| 攻撃者 | できること | できないこと |
|---|---|---|
| バックアップファイルを手に入れた者 | それが YOURVAULT のバックアップだと分かる／accountId(乱数)・seq・世代番号・blobのバケット長・**パスキーの本数と登録日時・credId/deviceId・利用者が入力した端末名**を知る | 中身を読む・改竄して気付かれない・正確な件数を知る（約100件までは同一サイズ） |
| ネットワーク傍受者（将来の量子計算機込み） | — （そもそも通信しない） | — |
| パスキー提供者の侵害（iCloud/Google 奪取、CXF でのシード持ち出し） | PRF値を再現できる | **保管庫は開かない**（Device Secret が必要） |
| 端末のマルウェア（解錠中） | 解錠中の平文を読む | — （これは防げない。ロック中は鍵を wipe する） |
| 拡張の配布経路侵害（Chrome Web Store 等） | 全部 | — （だから Web Store を経由せず自己ビルドを読み込む） |
| 同じプロファイルで動く任意コード | Device Secret を使える（読めはしない） | — （ブラウザ拡張という実行環境では原理的に防げない） |

**防げないものは防げないと書く。** これが既存製品との一番大きな差。

### 既知の設計上の穴（2026-08-03・監査で発見・再現済み）

**保管庫の鍵（VRK）を一度でも握った相手は、パスキーの失効では追い出せない。**

根本原因は「**スロット一覧に、VRK 保持者には作れない真正性の証拠が無い**」こと。
変種が2つあり、両方ともテストで再現済み:

1. **差し替え**: `createSlot` は KEM のシードを KEK 層に、公開鍵を VRK 層に置くが、
   両者を結び付ける値が無い（`envelope.js` の `createSlot`）。`rotateVrk` は
   `encKemPub` を無検証で信じて encapsulate するので、生き残るスロットの
   `encKemPub` を自分の公開鍵に差し替えられる。
2. **追加**: そもそも差し替えなくてよい。VRK があれば `createSlot` を正規の手順どおり
   呼んで自分用のスロットを1個足せる。中身の辻褄は完全に合うので暗号では検出できない。

どちらでも次のローテーションで新しい VRK がその相手に渡る。
原理的に完全な防御は無い: VRK を知る相手は正規クライアントにできることを全部できるし、
`rotateVrk` は「認証器を触らずに回す」ために KEK を持たない＝回転時点で検証できない。

**いま入れてある検出（防止ではない）**:
- `openSlot` が「保存されている KEM 公開鍵＝自分のシードから作れる公開鍵」を確かめ、
  食い違えば `SlotTamperError` で止める。`kemKeygen(seed)` は決定的なので**形式変更は不要**。
  差し替えはローテーションが走る前に持ち主が解錠した時点で捕まる。
- `importBackup` が「この端末が知らない解錠経路」を報告し、確認なしに適用しない。
  ファイル経由で**追加**を持ち込む経路をここで止める。
  （同時に「失効させたパスキーが古いバックアップの復元で復活する」問題も塞がる）
- 失効ボタンで「解錠中に侵害された可能性はあるか」を一度問い、あるなら完全復旧へ誘導する。

**運用上の手当て**: 解錠中の端末が侵害されたら、失効ではなく**完全復旧**（鍵一式と
復旧キットの作り直し）を行う。`recoverFrom` は `keepSlot: () => false` なので、
攻撃者が仕込んだ `encKemPub` を一度も読まない＝確実に追い出せる（実測で確認済み）。

### 1.1 サーバレスにしたことで背負ったもの（最重要）

サーバ版では keyset（封筒の束）をサーバが持っていた。サーバが無い以上、**ユーザーが持つ**。

> **バックアップファイルを失うと、復旧キーがあっても保管庫は開かない。**

復旧キーは「封筒を開ける道具」であって「中身」ではないため。したがって:

- **バックアップファイルこそが本体**として扱う
- 保存のたびに dirty フラグを立て、UI に**常時警告**を出す
- 紙の復旧キーとファイルは**別々の場所**に、ファイルは**2箇所以上**に置く

また、**古いバックアップファイルは古い鍵で開き続ける**。復旧キットを作り直しても、
既に書き出したファイルの中には古い復旧封筒がそのまま残っている。
これは暗号で防げないので「作り直したら古いファイルも破棄する」と運用で担保する。

---

## 2. 「量子耐性」の正直な範囲

| 層 | 使う暗号 | 量子耐性 |
|---|---|---|
| 保管庫の中身（at rest） | XChaCha20-Poly1305（256bit鍵） | ✅ Grover考慮で実効128bit。**PQ移行不要** |
| 鍵導出（PRF → KEK） | HMAC-SHA-256（authenticator内）→ HKDF-SHA-512 | ✅ 対称のみ。**PQ移行不要** |
| 復旧キット | 256bit CSPRNG 乱数を直接鍵に | ✅ 対称のみ |
| 端末間の鍵受け渡し・共有（将来） | **X25519 + ML-KEM-768 ハイブリッド**（FIPS 203） | ✅ 実装する |
| マニフェスト署名・リリース署名 | **Ed25519 + ML-DSA-65 ハイブリッド**（FIPS 204） | ✅ 実装する |
| **パスキーの署名（ログイン）** | ES256 / EdDSA | ❌ **量子耐性なし** |

### ❌ の扱い
WebAuthn の署名アルゴリズムは 2026年7月現在 ES256(P-256) / EdDSA しか実機が無い。ML-DSA の COSE ID（-48/-49/-50）は IANA 登録済み・CTAP 2.3 の server requirements にも載っているが、**出荷している authenticator は無い**（Yubico の試作のみ）。

これが許容できる理由:
- 署名は**秘密を運ばない**。「今盗んで将来解読」の対象外。
- 量子計算機で assertion を偽造できても、得られるのは**暗号化blob**だけ。PRF値（＝HMAC-SHA-256 の出力）は導出できない。
- つまり**機密性は完全にPQ安全、認証だけが古典**。

→ 対外的にはこう書く: 「保管庫の中身は量子耐性。ログイン署名は業界全体がまだ古典（我々の選択ではない）。ML-DSA passkey が出荷され次第 `pubKeyCredParams` に追加するだけで移行できるよう、ID は既に受け入れる」

**「全部量子耐性」とは絶対に書かない。**

---

## 3. 鍵階層（確定）

### 3.1 中心にあるもの

```
VRK  Vault Root Key   32B CSPRNG。 何からも導出しない。 サーバに一度も送らない。
 │
 ├─ MK  = HKDF(VRK, info="laxdvault/v1/manifest-mac")   マニフェストMAC鍵
 ├─ IK  = HKDF(VRK, info="laxdvault/v1/index")          索引暗号化鍵
 └─ 各アイテム: CEK 32B CSPRNG → AEAD-wrap by VRK
        item body = XChaCha20-Poly1305(CEK, cbor(item), AAD)
```

VRK は「**封筒（envelope）**」で N 通りに包まれる。どれか1つを開ければ VRK が出る。
これが多パスキー対応・失効・復旧の全部を1つの仕組みで賄う。

### 3.2 封筒A: パスキー ＋ 端末秘密（通常の解錠）

```
prf_i   = WebAuthn PRF(cred_i, salt = SHA-256("laxdvault/prf/v1"))     32B
          ※ userVerification:'required' 必須、uv=0 のレスポンスは即エラー
ds_d    = Device Secret 32B CSPRNG   この端末で生成し、この端末から出さない
          （chrome.storage.local。サーバへは送らない。バックアップにも入れない）

KEK  = HKDF-SHA-512(
          ikm  = prf_i || ds_d,
          salt = env_salt (32B 乱数, サーバ保管),
          info = "laxdvault/v1/kek|" || accountId || "|" || credentialId,
          len  = 32 )

envelope = XChaCha20-Poly1305(KEK, VRK, aad = 封筒ヘッダ正規形)
check    = XChaCha20-Poly1305(KEK, "LAXDVAULT-CHECKVALUE-v1", aad = 同上)
```

**なぜ Device Secret を混ぜるか（これが Bitwarden/1Password より硬い点）**

FIDO CXF（Credential Exchange Format, Proposed Standard 2025-08）は
`credWithUV` / `credWithoutUV` の **hmac-secret シードを平文で書き出す**仕様で、
Apple は iOS 26 / macOS 26 で実装済み。しかも仕様は
「importing provider は追加の導出をしてはならない（MUST NOT）」と明記している。

つまり **PRF値はハードウェアに束縛されていない**。iCloud / Google アカウントを取られたら
PRF は再現される。Device Secret を AND 条件にすることで、
「パスキー提供者の侵害」を単独では保管庫の突破に使えなくする。

代償: **端末が変わったら封筒は使えない**。→ 新端末の登録は復旧キットで行う（3.3）。
自分用なら妥当なトレードオフ。

### 3.3 封筒B: 復旧キット（オフライン・唯一の根）

```
RK  = 32B CSPRNG（クライアント生成・一度だけ画面に出す・サーバへ送らない）
      表記 = "LV1-" + Crockford Base32(RK || CRC32) を5文字ずつハイフン区切り
KEK_r = HKDF-SHA-512(ikm = RK, salt = env_salt_r, info = "laxdvault/v1/kek-recovery|"||accountId)
envelope_r = XChaCha20-Poly1305(KEK_r, VRK, aad = ...)
```

RK は 256bit あるので **Argon2id による伸長は不要**（伸ばす対象の低エントロピー秘密が無い）。
→ WASM 依存（hash-wasm 等）をゼロにできる＝供給網が減る。これは意図的な設計判断。

**復旧キットが真の根、パスキーは高速な入口**、という位置づけにする。逆ではない。

### 3.4 不変条件（UIで強制する）

1. **封筒が2つ未満のとき、保管庫にデータを書けない。** 内訳は「パスキー1つ以上 ＋ 復旧キット1つ」を必須とする。
2. 封筒を作る前に必ず **check value を復号して検証**してから VRK を包む
   （iOS 18.0–18.3 の PRF 破損バグ、Safari の hybrid/QR で別値が返る既知問題への防御）。
3. 封筒の削除は **VRK のローテーション＋全封筒の再作成**とセット。
   単にサーバのレコードを消すだけでは、既に blob を持っている相手には無意味。

---

## 4. データ形式（`core/src/format.js` が正典）

### 4.1 1つの暗号スイートしか存在させない

Bitwarden の失敗の中心は **EncString の type prefix が MAC の外にあり、型が8種類ある**こと。
サーバが `2.` を `0.`（MAC無しAES-CBC）に書き換えるだけで downgrade できる。
ETH Zurich の Bitwarden 12件のうち3件はこの "backwards compatibility" 由来。

→ v1 は **XChaCha20-Poly1305 のみ**。他の識別子は**復号を試みずに即拒否**。
互換モードは作らない。移行は「全部再暗号化」であって「両方受け入れる」ではない。

### 4.2 AAD で位置を縛る（cut-and-paste / field swap を殺す）

```
AAD = CBOR canonical([
   "laxdvault", 1,          // magic, format_version
   kind,                    // "item" | "envelope" | "manifest" | "index"
   accountId,               // 32B
   vaultId,                 // 16B
   objectId,                // 16B  (item id など)
   objectVersion,           // uint64 単調増加
   keyEpoch                 // uint32  VRKローテーション世代
])
```

これにより、サーバがアイテムAの暗号文をアイテムBの位置に移動しても**復号が失敗**する。
Bitwarden のアイテム毎 Cipher Key だけでは移動を防げない（束縛が無いため）。

### 4.3 平文で残るものを限界まで削る

blob 内で平文なのは **これだけ**:
- `v` フォーマットバージョン
- `id` ランダムUUID（内容から導出しない）
- `ver` 単調増加カウンタ（競合解決用）
- `n` AEAD nonce (24B)

URL・タイトル・ユーザー名・フォルダ・タグ・TOTPの有無・種別・作成/更新日時は**全部暗号文の中**。

> LastPass 2022 の被害が拡大した唯一最大の理由は **URLが平文だった**こと。
> 暗号資産取引所の利用者だけを狙い撃ちでオフライン解析され、$150M 級の被害につながった。
> URL は「ルーティング用のヒント」ではなく**最も機微なフィールド**として扱う。

### 4.4 長さ・件数の秘匿

- アイテム暗号文は **256 / 1024 / 4096 / 16384 / 65536 B のバケットにパディング**（PURB風）
- 同期は**アイテム単位の差分ではなく、保管庫全体を1つの blob** として置き換える
- blob 全体も **64KiB 単位に切り上げ**る
  → サーバは「何件あるか」「どれが更新されたか」を知れない

### 4.5 巻き戻し検出（Bitwarden に無い）

```
manifest = { accountId, keyEpoch, seq (単調増加), itemDigest[], ts }
tag      = HMAC-SHA-512(MK, cbor(manifest))            ← 単一ユーザーはこれで十分（PQ安全）
sig      = Ed25519(sk_ed, m) || ML-DSA-65(sk_mldsa, m) ← 共有/バックアップ検証用（PQ）
```

クライアントは **前回見た seq をローカルに保持**し、サーバが小さい seq を返したら
**復号せずに警告して停止**する。これでサーバによる「削除したはずの漏洩パスワードの復活」を防ぐ。

---

## 5. パスキー運用の確定事項（変更禁止の定数）

| 項目 | 値 | 理由 |
|---|---|---|
| RP ID | **この拡張の ID**（`chrome.runtime.id`） | **永久に不変**。変えると全パスキーと全導出鍵が同時に無効化される。`manifest.json` の `key` で固定すること |
| PRF salt (eval.first) | `SHA-256("laxdvault/prf/v1")` | 変更＝ロックアウト |
| PRF salt (eval.second) | `SHA-256("laxdvault/prf/v2")` | ローテーション用に予約。Bitwarden は second を使っていない |
| userVerification | `required` （create/get 両方） | CTAP2 は uv 有無で **CredRandom が別物**。混ざると静かに復号失敗 |
| residentKey | `required` | usernameless 解錠のため |
| pubKeyCredParams | **-7 (ES256), -257 (RS256), -8 (EdDSA)** | **署名を誰も検証しない**設計なので基準は互換性だけ。RS256 は Windows Hello に必須（Chromium `pub_key_cred_params.md`）。ML-DSA は入れない（得るものが無く、未知の挙動を踏むだけ） |
| attestation | `none` | 追跡可能性を増やさない |

### `evalByCredential` は使わない
discoverable credential（usernameless）ではどの credential が返るか事前に分からないため
`evalByCredential` は原理的に使えない（NotSupportedError）。
静的 salt ＋ **credential 毎の CredRandom（authenticator 側の32B乱数）**でエントロピーは足りている。

---

## 6. 拡張のみで配る（Web版を作らない）

E2EE を謳う Web アプリの構造的欠陥: **暗号処理をするJSをサーバが配っている**。
サーバが乗っ取られた瞬間、標的だけに鍵を抜くJSを配れる。痕跡も残らない。SRI も CSP も
「既に汚染された HTML が何を pin するか」を書くだけなので効かない。

→ **Chrome拡張（MV3）のみをクライアントとする。**
- MV3 は remote code を禁止（`script-src 'self'` 固定・`unsafe-eval` 不可）
- 自己ビルドを unpacked で読み込む＝Chrome Web Store の publish API すら信頼しない
  （2024-12 に約36拡張/260万ユーザーが Web Store 経由で backdoor 化、2025-12 に漏洩した
   Web Store API キーで Trust Wallet の悪性版が公開された実例がある）
- そもそもサーバが無いので、「暗号処理をするJSを配るホスト」自体が存在しない（§0 参照）

---

## 7. オートフィルは「自動」にしない

DEF CON 33 (2025-08) の DOM-based Extension Clickjacking で、テストされた
**11製品すべてが少なくとも1つの変種に脆弱**だった（約4000万インストール）。
手法は iframe ではなく純粋な DOM/CSS（`opacity:0`、`pointer-events:none`、Popover API の top layer 等）
なので `X-Frame-Options` も `frame-ancestors` も無関係。研究者自身の結論は
「単純な防御は存在しない。安全なのは本物のポップアップウィンドウだけ」。

→ 本製品の方針:
1. **ページ内にフィルUIを一切描画しない。** 選択は拡張のポップアップ（拡張所有のchrome）でのみ行う
2. **自動フィルをしない。** ユーザーがポップアップで明示的に選んだ時だけ注入
3. **オリジン完全一致のみ。** サブドメインのワイルドカードを認めない
   （全製品がapexの資格情報を全サブドメインに入れていた＝忘れられた1つのサブドメインのXSSで全部漏れる）
4. **cross-origin iframe には絶対に入れない**
5. **クリップボード経由を既定にしない**（Windowsのクリップボード履歴/クラウド同期、Android の
   クリップボード監視は塞げない）

---

## 8. 保管場所（サーバは無い）

### 8.1 端末内（作業用コピー）

IndexedDB（拡張オリジン）に `keyset` と `vault` を置く（`extension/src/localstore.js`）。
`keyset` と `vault` は**必ず1トランザクションで同時に書く**。世代が食い違うと保管庫が開かなくなるため。

**ここは消える前提で扱う**: 拡張の削除・再インストール、Chrome の「閲覧履歴データの削除」、
プロファイル初期化。だから作業用コピーであって本体ではない。

### 8.2 バックアップファイル（＝本体）

`laxdvault-YYYYMMDD-seqN-xxxxxxxx.lvault`（`core/src/archive.js` が正典）

```
{ magic, v, createdAt, accountId, keyset, vault{seq,keyEpoch,blob,sig}, digest }
```

- **平文の秘密は1バイトも入っていない**（テストで機械的に確認している）
- したがって Dropbox / Drive / R2 / USB、どこに置いてもよい
- `digest` は**転送事故の検出用**であって暗号強度ではない。改竄の検出は
  中身の AEAD の AAD 束縛とハイブリッド署名が担う

### 8.3 ★ 追加のパスワードを付けない理由

このファイルにパスワードを掛けると、**総当たり可能な低エントロピー秘密**が系に戻ってくる。
それはこの製品が構造的に消したはずのもので、足した瞬間そこが最弱点になる
（パスキーの32バイト乱数より弱いものを AND ではなく OR で並べることになる）。

よって「暗号化されたものを、そのまま持ち歩く」のが正しい。

### 8.4 平文エクスポート

囲い込みをしないために用意する（JSON と CSV）。生の秘密が入るので:
- 実行前に明示的な確認を取る
- ファイル自体の先頭に警告文を埋め込む（後で見つけた人が何か分かるように）

### 8.5 認証の粒度

サーバが無いので**認証という概念自体が無い**。あるのは「PRF が取れるか」だけ。

| 操作 | 必要なもの |
|---|---|
| 解錠 | パスキー（uv 必須）＋この端末の Device Secret |
| 保存・編集 | 解錠済みセッション（既定5分で自動ロック） |
| 鍵の追加・失効・復旧キット再発行 | 解錠済み ＋ 新しいパスキーのセレモニー |
| 別端末の追加 | バックアップファイル ＋ 復旧キー |
| 完全復旧 | バックアップファイル ＋ 復旧キー |

**数字OTP経路は一切存在しない**（2026-06 に Dashlane が2FA数字コードの総当たりで
暗号化保管庫を約20件抜かれている）。

---

## 9. Bitwarden からの移行

3形式すべてを取り込む。優先は **暗号化エクスポート**。

| 形式 | 対応 | 備考 |
|---|---|---|
| password-protected JSON（暗号化） | ✅ **推奨** | 平文ファイルをディスクに一度も置かない |
| plain JSON | ✅ | 取り込み後に元ファイルの削除を促す |
| CSV | ✅ | 取り込み後に元ファイルの削除を促す |

暗号化エクスポートは拡張の中で復号する（サーバに送らない）。
取り込んだ内容は即座に VRK 配下で再暗号化され、中間の平文はメモリからのみ扱う。

---

## 10. Bitwarden を超える点（実装で担保するもの）

| # | 差分 | 根拠 |
|---|---|---|
| 1 | **オフライン解析の的が存在しない** | Bitwarden は PBKDF2-600k のマスターパスワード＝blob を盗まれれば永久に総当たり可能。PRF由来の鍵は人間が選んでいないので総当たり不能 |
| 2 | **サーバがKDFパラメータを指示できない** | Bitwarden の prelogin は認証前にサーバがKDFを指示する＝downgrade 可能（ETH Zurich が指摘） |
| 3 | **AAD による位置束縛** | Bitwarden の EncString は AAD を持たない＝field swap / cut-and-paste が成立する |
| 4 | **暗号スイートが1つだけ** | Bitwarden は type 0（MAC無しAES-CBC）と RSA-OAEP-SHA1 が型空間に残る |
| 5 | **RSA-2048 を一切使わない** | Bitwarden の唯一の公開鍵暗号は RSA-2048-OAEP-**SHA1**。Shor で破れる＝共有鍵は全部 harvest-now-decrypt-later の的 |
| 6 | **URL・件数・更新タイミングを漏らさない** | Bitwarden はアイテム数・暗号文長・更新時刻・フォルダ構造がサーバから見える |
| 7 | **巻き戻し検出** | Bitwarden に対応機構が無い |
| 8 | **Device Secret による二要素** | Bitwarden は PRF単独。CXF でシードが持ち出せる以上、PRF単独は提供者依存 |
| 9 | **マスターパスワードが本当に無い** | Bitwarden の passkey unlock は**下にマスターパスワードが必ず残る**（公式ドキュメント明記）。パスキー上限5個 |
| 10 | **オートフィル自動実行なし・完全一致のみ** | Bitwarden の clickjacking 修正は部分的（2025.8.0）。全製品が全サブドメインに入れていた |
| 11 | **Web版を出さない** | Bitwarden の web vault はサーバが暗号JSを配る構造的欠陥を持つ |
| 12 | **サーバが存在しない** | 「悪意あるサーバ」で ETH Zurich が 27件の攻撃を出した領域が、丸ごと存在しない。自前 WebAuthn 検証も不要になり自作暗号面が減る |

### 12 の代償（隠さない）

サーバが無いので **同期は手動**（バックアップファイルを運ぶ）で、
**バックアップの責任は全部ユーザー**にある。§1.1 のとおり、ファイルを失えば
復旧キーがあっても中身は戻らない。
「破られる」より「消える」の方が桁違いに多いのがこの分野なので、
ここは機能ではなく**運用設計の中心**として扱う。

---

## 11. やらないこと（意図的）

- マスターパスワードのフォールバック（＝オフライン解析の的を復活させる）
- メール/SMS/TOTP によるリセット（＝サーバ側復旧経路＝ETH Zurich が4件の攻撃を見つけた領域）
- サーバ側エスクロー（HSM/SGX）。Signal SVR3 級の多クラウド分散でなければ実質サーバ復旧可能
- Argon2id / WASM（256bit の復旧キーを伸ばす必要が無い。依存を減らす方が価値が高い）
- largeBlob（約1KB・対応が PRF より悪い）
- 旧バージョン形式の受け入れ

---

## 12. 未検証・実機確認が必要な事項

実装は進めるが、**本番投入前にユーザーの実機で必ず確認する**:

1. **同期パスキーの PRF 値が端末間で同一か**（iCloud Keychain / Google Password Manager）。
   Apple Developer Forums に端末ごとに違う値が返るという報告がある。
   → 本設計は Device Secret を混ぜるので**どちらでも壊れない**（端末ごとに封筒を作るため）が、
     「別端末で開ける」体験の可否が変わる
2. **各認証器が `chrome-extension://` の RP ID を受け入れ、PRF を返すか**
   （拡張が自分のIDを RP ID にできることは Chromium ソースで確認済み。§0 参照。
     ただし「各社の passkey provider がそれを受けるか」は実機でしか分からない）
   → 拡張内の「この端末で使えるか診断」が、使い捨てパスキーで実測する
3. **Windows Hello の PRF**（KB5077181 / build 26200.7840+ 必須）
4. **復旧経路の実機テスト**: パスキー全削除 → バックアップ＋復旧キーだけで復元。
   **これを通すまで本番データを入れない。**

---

## 13. 実装スタック

| 層 | 選択 | 理由 |
|---|---|---|
| 暗号 | `@noble/ciphers`(XChaCha20-Poly1305) / `@noble/hashes`(HKDF,SHA-2) / `@noble/curves`(X25519,Ed25519) / `@noble/post-quantum`(ML-KEM-768, ML-DSA-65) | 純JS・監査済み・WASM不要＝MV3 CSP をそのまま通せる |
| クライアント | Chrome MV3 拡張（TypeScript） | remote code 禁止・自己ビルド可能 |
| サーバ | PHP 8.3 + SQLite | 既存VPSに載る・依存ゼロ・DBが1ファイル＝バックアップが単純 |
| WebAuthn検証 | 自前実装（`server/lib/webauthn.php`） | 供給網の削減。仕様のチェックリストを冒頭コメントに全部書く |

---

## 14. 参考にした一次情報

- ETH Zurich / USI, "Zero Knowledge (About) Encryption" (USENIX Security '26, eprint 2026/058) — Bitwarden 12件 / LastPass 7件 / Dashlane 6件の攻撃
- Marek Tóth, DOM-based Extension Clickjacking (DEF CON 33, 2025-08) — CERT/CC VU#516608
- NIST FIPS 203 / 204 / 205、SP 800-227（KEM の hybrid combiner）、IR 8547
- W3C WebAuthn Level 3 §10.1.4 (prf) / CTAP 2.1・2.2 §12.7 hmac-secret, §12.8 hmac-secret-mc
- FIDO Credential Exchange Format (CXF, Proposed Standard 2025-08) — hmac シードの平文書き出し
- Bitwarden Security Whitepaper / bitwarden/clients / bitwarden/sdk-internal
