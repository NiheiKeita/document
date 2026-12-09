# 第17章 ブラウザセキュリティ：補足用語の個別初稿

防御の役割と信頼境界を区別する。関連用語で図を共有。出典の逐条照合・対応環境・描画検証は未完了。

## 17-001 オリジン

**仕組み：** オリジンは通常、URLのスキーム、ホスト、ポートの組で識別するセキュリティ上の単位。特定の文書には不透明なオリジンが割り当てられる。

**実務上の注意：** 同じドメイン名でもポートやスキームが異なれば別オリジンになりうる。Cookieのサイト判定とは別。

## 17-002 サイト

**仕組み：** サイトはCookieのSameSite等で使われる単位で、schemeful same-siteでは通常スキームと登録可能ドメインなどを基に判定する。

**実務上の注意：** a.example.comとb.example.comは別オリジンでも同じサイトになりうる。公開サフィックスやIP等の例外を考慮する。

## 17-006 Access-Control-Allow-Origin

**仕組み：** Access-Control-Allow-Originはブラウザに応答のクロスオリジン共有を許可するオリジンを伝える。

**実務上の注意：** 複数オリジンをカンマ区切りで列挙するのではなく、許可リストに照合して一つの値を返すなどの設計が必要。動的な応答にはVary: Originを検討する。

## 17-007 Access-Control-Allow-Credentials

**仕組み：** Access-Control-Allow-Credentialsは資格情報を含むCORS要求の応答共有を許可するかをtrueで示す。

**実務上の注意：** 資格情報付きの共有ではAllow-Originのワイルドカードを使えない。Cookie自体の送信条件や認可も別途成立する必要がある。

## 17-008 Access-Control-Allow-Methods

**仕組み：** Access-Control-Allow-Methodsはプリフライト応答で許可するHTTPメソッドを伝える。

**実務上の注意：** 通常のAllowヘッダーや利用者の権限とは別。対象メソッドの業務認可をサーバーで行う。

## 17-009 Access-Control-Allow-Headers

**仕組み：** Access-Control-Allow-Headersはプリフライト応答で許可する要求ヘッダー名等を通知する。

**実務上の注意：** カスタム認証ヘッダーの追加でプリフライトが発生する場合がある。不要なヘッダーまで広く許可しない。

## 17-010 Access-Control-Expose-Headers

**仕組み：** Access-Control-Expose-HeadersはCORS応答でスクリプトに参照させる追加の応答ヘッダーを指定する。

**実務上の注意：** すべてのヘッダーが通常読めるわけではない。Set-Cookieなど禁止されている応答ヘッダーは公開対象にできない。

## 17-011 Access-Control-Max-Age

**仕組み：** Access-Control-Max-Ageは成功したCORSプリフライトの結果を再利用できる期間を秒で指定する。

**実務上の注意：** ブラウザによる上限がある。設定変更後に古い許可結果が残る場合を考慮する。

## 17-013 CSP Nonce

**仕組み：** CSP Nonceはレスポンスごとに生成した予測困難な値をCSPと許可対象のscriptなどへ対応付ける仕組み。

**実務上の注意：** 固定値や複数応答への安易な使い回しを避ける。テンプレートに安全に挿入し、未検証の入力に付与しない。

## 17-014 CSP Hash

**仕組み：** CSP Hashは対象となるスクリプト等の内容のハッシュをポリシーに指定し、一致する内容を許可する方式。

**実務上の注意：** 空白等の内容変更でハッシュが変わる。対象の種類ごとの許可規則を確認し、ビルド成果物と一緒に管理する。

## 17-015 strict-dynamic

**仕組み：** strict-dynamicはnonceやhashで信頼されたスクリプトから動的に読み込むスクリプトの信頼伝播などを扱うCSPの指定。

**実務上の注意：** 信頼の起点となるスクリプトが安全であることが重要。対応ブラウザによる他のソース式の解釈差も確認する。

## 17-016 CSP Report-Only

**仕組み：** CSP Report-Onlyはポリシー違反を報告対象にしつつ、そのポリシーによるブロックを行わない運用方式。

**実務上の注意：** 検知だけでは攻撃を防止できない。報告の欠落や個人情報、段階的な強制適用を考慮する。

## 17-017 SRI

**仕組み：** SRIはSubresource Integrity。integrity属性等で外部スクリプトやスタイルシートなどの取得内容が期待するハッシュと一致するか確認する。

**実務上の注意：** 更新時にハッシュを更新する。クロスオリジン取得にはCORS等の条件も関係する。

## 17-018 CORP

**仕組み：** CORPはCross-Origin-Resource-Policy。対象リソースへの一定のクロスオリジンまたはクロスサイトのno-cors取得を制限できる応答ポリシー。

**実務上の注意：** CORSと同じ制御ではない。外部サイトへの正当な埋め込み用途がある資源も考慮する。

## 17-019 COOP

**仕組み：** COOPはCross-Origin-Opener-Policy。トップレベル文書間の閲覧コンテキストグループなどの分離を制御するポリシー。

**実務上の注意：** ポップアップを利用する認証や決済フローでopenerとの連携に影響する場合がある。

## 17-020 COEP

**仕組み：** COEPはCross-Origin-Embedder-Policy。文書が取り込むクロスオリジン資源に対しCORSやCORP等の条件を要求するポリシー。credentiallessという方式もある。

**実務上の注意：** 外部画像やスクリプトの取得が失敗する可能性がある。必要な依存先の応答設定を確認する。

## 17-021 Cross-Origin Isolation

**仕組み：** Cross-Origin IsolationはCOOPとCOEP等の条件を満たすことで文書の実行環境を分離する仕組み。SharedArrayBuffer等の利用条件に関わる。

**実務上の注意：** crossOriginIsolatedを確認する。TLSやCORSの代替ではなく、埋め込み資源やポップアップとの互換性に注意する。

## 17-022 Permissions Policy

**仕組み：** Permissions Policyは文書や埋め込みフレームで利用できる一部のブラウザ機能を制限する仕組み。

**実務上の注意：** 機能の利用許可と利用者による権限許可は別。allow属性や親文書の制限との関係を確認する。

## 17-023 Referrer Policy

**仕組み：** Referrer Policyは要求先へReferer情報をどの範囲で送信するか決めるポリシー。

**実務上の注意：** URLのクエリに秘密情報を置いてよいことにはならない。遷移や資源取得に対する方針を確認する。

## 17-024 Trusted Types

**仕組み：** Trusted TypesはDOMの危険な挿入先などに渡す値を信頼済み型やポリシーで制約する仕組み。CSPによる強制と組み合わせられる。

**実務上の注意：** ポリシー自体が危険な入力を通すと防御にならない。対応環境で段階的に導入し、適切なサニタイザーを使う。

## 17-025 Mixed Content

**仕組み：** Mixed ContentはHTTPSなどで保護された文書が安全でないHTTP等の資源を取り込む問題。ブラウザは資源の種類に応じて遮断やアップグレードを行う。

**実務上の注意：** 外部資源、API、画像、リダイレクト、TLS終端後のURL生成を確認する。

## 17-026 iframe Sandbox

**仕組み：** iframe Sandboxは埋め込み文書のスクリプト実行、フォーム、ナビゲーション、オリジン等に制限を設ける属性。

**実務上の注意：** allowトークンの組み合わせで制限が緩和される。信頼できない同一オリジン文書に過剰な権限を与えない。

## 17-027 HSTS

**仕組み：** HSTSはHTTPSで取得したポリシー等に基づき、対象ホストへの以後のHTTP接続をHTTPSへ変更する仕組み。

**実務上の注意：** 初回アクセスの保護には事前登録など別の条件が関係する。includeSubDomainsや長いmax-ageを設定する前に全対象のHTTPS対応を確認する。

## 17-028 X-Content-Type-Options

**仕組み：** X-Content-Type-Options: nosniffは特定の要求先で宣言されたMIMEタイプに反する内容を実行等しないようブラウザへ指示する。

**実務上の注意：** ファイルの安全性を自動検査する機能ではない。Content-Typeの正確な設定とアップロード配信の隔離も必要。

## 17-029 X-Frame-Options

**仕組み：** X-Frame-Optionsは文書のフレームへの埋め込みをDENYやSAMEORIGINなどで制限する従来の応答ヘッダー。

**実務上の注意：** より柔軟な制御にはCSP frame-ancestorsを検討する。正当な埋め込み先との互換性を確認する。

## 17-030 Fetch Metadata

**仕組み：** Fetch MetadataはSec-Fetch-Site等によりブラウザが要求の発生元や用途などの文脈をサーバーへ伝える仕組み。

**実務上の注意：** クロスサイト要求の制限等に活用できる。非対応クライアントや正当なクロスサイト連携を考慮し、認可の代わりにしない。

## 17-031 Sec-Fetch-Site

**仕組み：** Sec-Fetch-Siteは要求元と要求先の関係をsame-origin、same-site、cross-site、none等で示す。

**実務上の注意：** 同一サイトでも信頼できないサブドメインが存在しうる。Cookie認証の更新操作などはCSRF対策と組み合わせる。

## 17-032 Secure Context

**仕組み：** Secure Contextは機密性・完全性などの観点から一定条件を満たす実行環境を示す概念。多くの権限付きWeb APIの利用条件になる。

**実務上の注意：** HTTPS以外にlocalhost等が例外として扱われる場合がある。祖先文書等の条件も確認する。

## 17-033 ブラウザの権限モデル

**仕組み：** ブラウザの権限モデルはカメラ、位置情報、通知等へのアクセスを利用者の許可や文書の条件に基づいて制御する。

**実務上の注意：** 許可は撤回されうる。権限要求は用途を説明できる適切な操作時に行い、拒否された場合の代替を用意する。

## 17-034 CORS Simple Request

**仕組み：** CORS Simple Requestは一定のメソッド、ヘッダー等の条件を満たすため、通常プリフライトを必要としない要求の通称。

**実務上の注意：** プリフライトがないことは送信や業務更新が安全という意味ではない。CSRF防御が別途必要。

## 17-035 CORS Safelisted Request Header

**仕組み：** CORS Safelisted Request Headerは値等の条件を満たす場合にプリフライト要否の判定で安全リストに含まれる要求ヘッダー。

**実務上の注意：** Content-Typeも任意の値が許されるわけではない。application/jsonなどではプリフライトが発生しうる。

## 17-036 CORS Preflight Cache

**仕組み：** CORS Preflight Cacheは成功したプリフライトの許可結果をブラウザが保持する専用の仕組み。

**実務上の注意：** 通常のHTTPキャッシュとは別。キャッシュキーの条件や有効期間、実装上の上限を考慮する。

## 17-037 CORSとcredentialsの関係

**仕組み：** CORSとcredentialsの関係では、要求の資格情報モードとサーバーの応答共有許可の双方が関係する。

**実務上の注意：** 資格情報の送信可否はCookie属性等にも左右される。CORS失敗だけで要求がサーバーに届かなかったとは判断しない。

## 17-038 Originヘッダー

**仕組み：** Originヘッダーは要求元のオリジンを通知するためのフィールド。要求の種類や不透明なオリジン等によってnullになる場合や付かない場合がある。

**実務上の注意：** ブラウザからの要求制限に活用できるが、非ブラウザクライアントの本人性を証明するものではない。

## 17-039 Refererヘッダー

**仕組み：** Refererヘッダーは要求の発生元となるURL等をReferrer Policyに従って伝える。

**実務上の注意：** 常に存在するわけではなく、フラグメント等は通常含まれない。認証の根拠や秘密情報の搬送手段にしない。

## 17-040 Opaque Response

**仕組み：** Opaque Responseは一定のno-cors取得などでスクリプトから状態コード、ヘッダー、本文などを参照できない形式の応答。

**実務上の注意：** ネットワーク通信が起きていないという意味ではない。Cache APIでの扱いや保存容量にも注意する。

## 17-041 CSP frame-ancestors

**仕組み：** CSP frame-ancestorsは対象文書を埋め込める祖先オリジン等を制限するディレクティブ。

**実務上の注意：** frame-srcはその文書が取り込むフレームの制御で別物。HTTP応答ヘッダーで設定し、正当な埋め込みを試験する。

## 17-042 CSP connect-src

**仕組み：** CSP connect-srcはfetch、WebSocket、EventSource等の接続先を制限するディレクティブ。

**実務上の注意：** サーバー側の外部通信制限ではない。必要なAPIや監視サービスを許可し、不要な接続先を減らす。

## 17-043 CSP object-src

**仕組み：** CSP object-srcはobjectやembed等による資源の取得先を制限するディレクティブ。

**実務上の注意：** 不要な場合はnoneを検討する。script-srcやframe-ancestorsなど他の制御も目的に応じて設定する。

## 17-044 Cross-Origin Resource Sharingと認可の違い

**仕組み：** CORSはブラウザが応答の共有を制御する仕組みで、認可は主体が資源を操作できるか判断する仕組み。

**実務上の注意：** 許可されたオリジンから来た要求でも利用者が操作権限を持つとは限らない。すべての保護対象APIで認可を行う。

## 関連図解

### オリジンとサイト

```mermaid
flowchart TD
A[https://a.example.com] --> O1[オリジンA]
B[https://b.example.com] --> O2[オリジンB]
O1 --> S[同じschemeful siteの例]
O2 --> S
```

### CORSと業務認可

```mermaid
sequenceDiagram
participant B as Browser
participant A as API
B->>A: 必要に応じプリフライト
A-->>B: CORS許可情報
B->>A: 実要求と資格情報等
Note over A: 認証・認可・入力検証
A-->>B: 応答とCORS情報
Note over B: 応答の共有可否を判定
```

### CSPの信頼の起点

```mermaid
flowchart TD
H[応答ごとのnonce等] --> C[CSPポリシー]
H --> S[許可するscript]
C --> V[ブラウザが実行条件を確認]
S --> V
```

### 分離ポリシー

```mermaid
flowchart TD
A[COOP: opener等の分離] --> I[Cross-Origin Isolationの条件]
B[COEP: 埋め込み資源の条件] --> I
C[その他の実行環境条件] --> I
I --> R[対応機能を利用可能にする場合]
```

### 埋め込み制御の向き

```mermaid
flowchart LR
P[親文書] -->|frame-srcなどで取り込みを制御| F[子文書]
F -.->|frame-ancestorsで祖先を制限| P
```

## 参考資料（確認候補）

- https://fetch.spec.whatwg.org/
- https://html.spec.whatwg.org/
- https://w3c.github.io/webappsec-csp/
- https://w3c.github.io/webappsec-subresource-integrity/
- https://w3c.github.io/webappsec-permissions-policy/
- https://w3c.github.io/webappsec-referrer-policy/
- https://w3c.github.io/webappsec-trusted-types/dist/spec/
- https://w3c.github.io/webappsec-mixed-content/
- https://www.rfc-editor.org/rfc/rfc6797.html
- https://www.w3.org/TR/secure-contexts/
- https://w3c.github.io/webappsec-fetch-metadata/
