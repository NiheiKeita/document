# 必須用語の個別原稿：Webセキュリティ

レビュー前の初稿。防御と設計に重点を置く。図は概念モデル。一次資料との逐条照合、図の描画検証は未完了。

## 17-003 Same-Origin Policy

### 一言でいうと
ブラウザが別オリジンの文書やデータへのアクセスを制限する基本的なセキュリティ機構。

### 仕組み
オリジンはスキーム、ホスト、ポートの組で識別する。別オリジンへのリンクや一部の埋め込み、リクエスト送信まで一律禁止するものではなく、主にデータの読み取りや文書操作などに制約を課す。

```mermaid
flowchart TD
A[https app.example.com] -->|同一オリジン| B[同じホスト・スキーム・ポート]
A -.->|読み取り制約| C[https api.example.com]
```

### 具体例で理解する
お気に入り一覧を表示するページが、開いている別サービスの明細画面へリンクすることはできる。一方、その明細の本文を現在のページのJavaScriptで読み出すことは、通常ブラウザが止める。

### 実務での注意
サブドメインが違えば通常は別オリジン。サイトという概念とは区別する。別オリジン間の文書通信には送信先と受信元を検証したpostMessageなどを使う。

### 参考仕様
- https://developer.mozilla.org/en-US/docs/Web/Security/Same-origin_policy

## 17-004 CORS

### 一言でいうと
Cross-Origin Resource Sharing。サーバーがブラウザに別オリジンの応答を共有してよい条件を伝える仕組み。

### 仕組み
ブラウザがOriginなどの情報を送信し、サーバーがAccess-Control-Allow-Originなどを応答する。条件によっては事前にプリフライトを行う。ブラウザは応答の共有を許可できるかを判定する。

```mermaid
sequenceDiagram
participant B as Browser
participant A as API
B->>A: GET と Origin
A-->>B: 応答と Access-Control-Allow-Origin
alt CORS検証に成功
Note over B: JSに応答を公開
else 検証に失敗
Note over B: JSへの公開を拒否
end
```

### 具体例で理解する
画面のJavaScriptが別ホストの商品APIへ、Cookieなしで普通のGETを送る。APIが200とJSONを返しても、画面のオリジンを許す応答になっていなければ、ブラウザはJSONをJavaScriptに渡さない。一方、事前確認が必要な種類の要求なら、許可がなければ本要求も送られない。「送信されたか」と「応答を読めたか」を別々に見る。

### 実務での注意
APIそのものへのアクセス制御ではない。CORSを無効化して解決しない。認証情報を伴う要求には具体的な許可オリジンなどが必要で、ワイルドカードとの併用には制約がある。動的に許可オリジンを返す場合はVary: Originも検討する。

### 参考仕様
- https://fetch.spec.whatwg.org/#http-cors-protocol

## 17-005 Preflight Request

### 一言でいうと
クロスオリジン要求を送る前に、ブラウザがサーバーの許可を確認するOPTIONS要求。

### 仕組み
一定のメソッド、ヘッダーなどを使う要求では、ブラウザがOriginとAccess-Control-Request-Method、必要ならAccess-Control-Request-Headersを送る。サーバーが許可条件を返し、ブラウザが確認して実要求を送る。結果は条件に応じ専用キャッシュへ保存される。

```mermaid
sequenceDiagram
participant B as Browser
participant S as API
B->>S: OPTIONS: Origin / Request-Method
S-->>B: Allow-Origin / Allow-Methods
alt 許可
B->>S: 実際の要求
S-->>B: CORSヘッダー付き応答
else 拒否
Note over B: 実要求を送らない
end
```

### 具体例で理解する
別オリジンのAPIへ項目を更新するPUT要求を出すと、ブラウザはまずOPTIONSでメソッドなどを確認する。APIが許可しなければ、実際のPUTは送られず、更新も起きない。

### 実務での注意
すべてのクロスオリジン要求で発生するわけではない。OPTIONS自体に実要求と同じ認証情報が付く前提にしない。プリフライト成功後も実応答に適切なCORSヘッダーが必要。

### 参考仕様
- https://fetch.spec.whatwg.org/#cors-preflight-fetch

## 17-012 CSP

### 一言でいうと
Content Security Policy。文書が実行・読み込みできるリソースなどに制約を設定する仕組み。

### 仕組み
HTTP応答などでポリシーを配信し、ブラウザがscript-src、connect-src、frame-ancestorsなどの指示を適用する。スクリプト実行の許可にnonceやhashを使う方法がある。Report-Onlyは違反の報告を行うが、原則ブロックしない。

```mermaid
flowchart TD
P[CSPポリシー] --> B[ブラウザ]
S[リソース読み込み・実行] --> B
B --> D{許可条件を満たすか}
D -->|はい| A[許可]
D -->|いいえ| R[ブロック・必要に応じ報告]
```

### 具体例で理解する
出欠ページが同じサイトのJavaScriptだけを必要とするなら、CSPで外部のコードを読み込まないようにできる。更新時は必要な別ホストまで誤って禁止していないかを報告から確認する。

### 実務での注意
XSS対策の追加防御であり安全な出力処理を置き換えない。nonceは応答ごとに予測困難な値を生成する。ポリシーの適用範囲、ブラウザ互換性、レポートの機密情報に注意する。

### 参考仕様
- https://www.w3.org/TR/CSP3/

## 18-001 HttpOnly

### 一言でいうと
JavaScriptなどの非HTTP APIからCookieの値を取得することを制限する属性。

### 仕組み
Set-CookieでHttpOnlyを指定すると、通常のdocument.cookieには当該Cookieが公開されない。条件を満たすHTTP通信にはブラウザがCookieを付加する。

```mermaid
flowchart LR
J[document.cookie] -.->|値の取得不可| C[HttpOnly Cookie]
C -->|送信条件を満たすHTTP要求| S[サーバー]
```

### 具体例で理解する
ログインIDを識別するCookieにHttpOnlyを付けると、画面のJavaScriptは値を直接取得できない。それでもブラウザは条件を満たす要求に自動で付ける。

### 実務での注意
XSSが発生してもCookie値の直接取得を抑えられるが、認証済みのリクエストを送ることまでは防げない。SecureやSameSite、出力処理などを組み合わせる。

### 参考仕様
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie

## 18-002 Secure

### 一言でいうと
Cookieの送信先を原則として安全な通信に制限する属性。

### 仕組み
通常、ブラウザはSecure属性のCookieをHTTPSなどの安全とみなす通信にのみ付加する。localhostなどには実装や仕様に基づく例外がある。

```mermaid
flowchart TD
C[Secure Cookie] -->|HTTPS: 他条件も確認| S[送信可能]
C -.->|通常のHTTP| B[送信しない]
```

### 具体例で理解する
予約サイトがHTTPのURLも受けているとき、Secure付きのCookieは通常のHTTP要求には付かない。ブラウザのCookie設定と、HTTPSへそろえる設定は別々に確認する。

### 実務での注意
SecureはCookie値を暗号化して保存する指定ではない。HTTPSとHSTS、HttpOnly、適切なセッション管理を組み合わせる。

### 参考仕様
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie

## 18-003 SameSite

### 一言でいうと
サイトをまたぐ通信にCookieを付加する条件を制御する属性。

### 仕組み
Strictはクロスサイト要求への付加を強く制限し、Laxは通常、一部のトップレベルナビゲーションなどを許可する。Noneはクロスサイトでも利用可能にする指定で、対応ブラウザではSecureが必要となる。サイトはオリジンと同じ単位ではない。

```mermaid
flowchart TD
R[Cookie送信条件を確認] --> S{同一サイトか}
S -->|はい| A[他の属性も確認]
S -->|いいえ| M[Strict / Lax / None の条件を適用]
M --> A
```

### 具体例で理解する
外部の案内ページから予約画面を開く場合と、外部ページに予約画面を埋め込む場合では、Cookieの送信条件が変わりうる。SameSiteの違いをこの二通りで確かめる。

### 実務での注意
既定のLaxの挙動や例外はブラウザによって注意が必要。外部認証・決済からの復帰をテストする。SameSiteだけをすべてのCSRF対策としない。

### 参考仕様
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie

## 19-006 SSRF

### 一言でいうと
Server-Side Request Forgery。利用者の入力などによりサーバーが意図しない送信先へ通信する問題。

### 仕組み
URL取得、画像変換、Webhook検証などでサーバーが外部入力をもとに通信する場合、送信先が信頼境界の内側を含むとアクセス制御が崩れることがある。

```mermaid
flowchart LR
U[利用者入力] --> V[送信先とプロトコル検証]
V --> A[外向き通信の許可境界]
A --> P[許可されたサービス]
A -.->|拒否| I[保護対象ネットワーク]
```

### 具体例で理解する
サーバーで画像を取り込む機能は、利用者に任意の通信先を選ばせる必要があるかを先に考える。自社の保存済み画像IDだけを受け取れば、通信先の範囲を狭められる。

### 実務での注意
必要な送信先・プロトコルに限定し、リダイレクト後の送信先、名前解決結果、ネットワークの外向き通信制御も検討する。入力文字列の単純な部分一致のみを安全性の根拠にしない。

### 参考仕様
- https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html

## 21-004 OAuth 2.0

### 一言でいうと
利用者などの権限をクライアントアプリへ委任するための認可フレームワーク。

### 仕組み
カレンダーの例なら、予定表アプリがクライアント、許可を発行する窓口が認可サーバー、データを返すカレンダーAPIがリソースサーバー。予定表アプリは、発行されたアクセストークンをカレンダーAPIに提示する。認可コードフローでは、ブラウザ経由で受け取った短命のコードを、まず認可サーバーでトークンと交換する。コードをそのままカレンダーAPIへ渡すわけではない。

```mermaid
sequenceDiagram
participant U as 利用者
participant C as Client
participant A as 認可サーバー
participant R as API
C->>A: 認可要求
U->>A: 認証・同意
A-->>C: 認可コード
C->>A: コード交換
A-->>C: アクセストークン
C->>R: トークンでAPIアクセス
```

### 具体例で理解する
予定表アプリから外部のカレンダーを読む場合、パスワードをアプリへ教えず、必要な読み取り権限だけを渡せる。外部側でこの許可を取り消せるようにする。

### 実務での注意
OAuth単独でログインユーザーの身元を確認する仕組みとみなさない。用途に適したフローとPKCEなどを利用し、トークンの対象・権限・期限を検証する。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc6749.html
- https://www.rfc-editor.org/rfc/rfc9700.html

## 21-005 OIDC

### 一言でいうと
OpenID Connect。OAuth 2.0を基盤とした認証のための仕様。

### 仕組み
アプリは要求に `openid` を含め、外部のIDサービスに本人確認を求める。結果としてIDトークンを受け取り、検証してから、発行者や利用者の識別子などの項目（クレーム）を使う。必要に応じて、プロフィール情報などを提供するUserInfoの窓口にも問い合わせる。

```mermaid
flowchart LR
U[利用者] --> I[OpenID Provider]
I -->|ID Token| C[クライアント: 認証結果を検証]
I -->|Access Token| C
C -->|Access Token| A[対象API]
```

### 具体例で理解する
予約サイトに外部のアカウントでログインするなら、アプリはOIDCの応答を確認して本人を識別する。取得したAPIの利用許可だけで本人だったとは判断しない。

### 実務での注意
ID Tokenとアクセストークンは用途が異なる。署名、iss、aud、exp、必要に応じnonceなどを仕様とフローに従い検証する。

### 参考仕様
- https://openid.net/specs/openid-connect-core-1_0.html

## 21-006 PKCE

### 一言でいうと
Proof Key for Code Exchange。認可コードとその要求を開始したクライアントを検証値で結び付ける仕組み。

### 仕組み
クライアントはcode_verifierを生成し、通常S256で導出したcode_challengeを認可要求に含める。コード交換時にverifierを提示し、認可サーバーが対応関係を確認する。

```mermaid
sequenceDiagram
participant C as Client
participant A as Authorization Server
C->>A: 認可要求と challenge
A-->>C: 認可コード
C->>A: コードと verifier
Note over A: challengeとの対応を検証
A-->>C: 検証成功時にトークン
```

### 具体例で理解する
ログインを始めたブラウザと戻ってきたコードのやり取りを結び付けるため、開始時に用意した値をコード交換時に確かめる。開始との対応が取れなければ完了しない。

### 実務での注意
クライアントに固定の秘密を埋め込む方法とは異なる。PKCEだけで他のすべての認可フロー上の脅威を防げるわけではなく、リダイレクトURIや状態の検証も仕様に従う。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc7636.html

## 21-012 JWT

### 一言でいうと
JSON Web Token。JSONのクレームをコンパクトに表現する形式。

### 仕組み
署名付きJWTでは通常ヘッダー、ペイロード、署名をBase64url形式などで表現し、検証側は信頼できる鍵と許可したアルゴリズムで署名を検証する。暗号化形式のJWTもある。

```mermaid
flowchart LR
H[Header] --> J[JWT]
P[Claims] --> J
S[署名] --> J
J --> V[署名・クレーム検証]
V --> A[用途に応じた認可]
```

### 具体例で理解する
図の署名付き形式なら、たとえば「有効期限は17時」という項目は、文字列を読める形に戻すだけで確認できる。署名を検証すると、その内容が書き換わっていないかを確かめられる。ただし署名が正しくても、期限を過ぎた場合や別のAPI向けに発行された場合は受け付けない。

### 実務での注意
署名付きJWTの中身は通常読み取れる。秘密情報を含めない。署名に加え発行者、対象、期限などを検証する。JWTは認証方式そのものではなく、セッションの失効戦略も別途必要。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc7519.html
- https://www.rfc-editor.org/rfc/rfc8725.html

## 21-035 パスキー

### 一言でいうと
WebAuthnなどの公開鍵資格情報を利用し、パスワードに依存しない認証を行う仕組み。

### 仕組み
登録時に認証器がサービスに対応する鍵ペアを作り、サービスは公開鍵などを保存する。認証時にサービスがchallengeを発行し、認証器が利用者の確認などを経て署名する。サービスが署名と関連する情報を検証する。

```mermaid
sequenceDiagram
participant S as Service
participant B as Browser
participant A as Authenticator
S->>B: 認証challenge
B->>A: WebAuthn要求
A-->>B: 署名付き認証結果
B->>S: 認証結果
Note over S: 公開鍵・challenge等を検証
```

### 具体例で理解する
ログイン用の鍵を作ると、予約サイトには公開鍵が登録される。再訪時は端末の画面ロックなどを使って署名するが、生体データ自体をサイトに渡す操作ではない。

### 実務での注意
生体情報は通常サーバーに送信する認証データではない。利用端末の変更、資格情報の同期・復旧、複数パスキーの登録なども設計する。

### 参考仕様
- https://www.w3.org/TR/webauthn-3/
