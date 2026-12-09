# 第3・4部 Webセキュリティとバックエンド — 初稿

防御・設計を中心に扱う。各章の図は正常系または概念の簡略図。個別用語への展開、全主張の一次資料照合、実機検証は未完了。

## 17 ブラウザセキュリティ

[具体例で理解する](../walkthroughs/17.md)

**中心用語：** Same-Origin Policy、CORS、CSP、CORP・COOP・COEP

### 仕組み

オリジンはスキーム、ホスト、ポートの組で判定される。Same-Origin Policyは別オリジンの情報に対するブラウザ上のアクセスを制約する。CORSはサーバーが許可するオリジンなどを応答ヘッダーで示す仕組みで、条件によって実リクエスト前にOPTIONSによる確認が行われる。CSPは読み込むリソースや実行可能なスクリプトを制限する。CORPはリソースのクロスオリジン利用、COOPはウィンドウの関係、COEPは埋め込むリソースに関わる。

```mermaid
sequenceDiagram
participant B as ブラウザ
participant A as 別オリジンAPI
B->>A: OPTIONS と Origin
A-->>B: 許可オリジン・メソッド・ヘッダー
alt 許可された場合
B->>A: 実際のリクエスト
A-->>B: CORSヘッダー付きレスポンス
else 許可されない場合
Note over B: 実リクエストを中止
end
```

### 実務での注意

CORSはAPI認証の代替ではない。資格情報付きのクロスオリジン要求を許可する場合は明示的なオリジンと適切なcredentials設定が必要で、許可オリジンのワイルドカードは使えない。プリフライト不要な要求もサーバーに届きうるため、CSRFは別に防ぐ。

### 参考資料

- https://fetch.spec.whatwg.org/
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/CORS
- https://www.w3.org/TR/CSP3/

## 18 Cookie・セッション

[具体例で理解する](../walkthroughs/18.md)

**中心用語：** HttpOnly、Secure、SameSite、CSRFトークン

### 仕組み

セッション認証ではクライアントに識別子を渡し、サーバー側でログイン状態に対応付ける方式がある。CookieのDomainやPath、Secure、SameSiteなどは送信条件に影響する。HttpOnlyはJavaScriptによるCookieへの直接アクセスを制限する。SameSiteはオリジンではなくサイトという単位を用いる。

```mermaid
sequenceDiagram
participant B as ブラウザ
participant A as アプリ
participant S as セッションストア
B->>A: ログイン
A->>S: セッション作成
A-->>B: Set-Cookie
B->>A: Cookie付き要求
A->>S: セッション検証
A-->>B: 認証済み応答
```

### 実務での注意

ログインや権限変更時にセッションIDを再生成する。ログアウト時はサーバー側でも失効させる。HttpOnlyがあってもXSSによる認証済み操作が可能なことがある。状態変更要求には適切なCSRF対策を組み合わせる。

### 参考資料

- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie
- https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html

## 19 Webへの攻撃

[具体例で理解する](../walkthroughs/19.md)

**中心用語：** XSS、CSRF、SSRF、SQL Injection、BOLA

### 仕組み

XSSは信頼されていない内容がブラウザ上で実行される問題。CSRFは利用者の意図しない状態変更を認証情報付き要求で引き起こす問題。SSRFはサーバーからの通信を意図しない送信先に向けさせる問題。SQLインジェクションはデータとSQL命令の境界が崩れる問題。BOLAは対象オブジェクトに対する認可が不足している問題である。

```mermaid
flowchart TD
I[外部からの入力・要求] --> A[HTML出力境界: XSS]
I --> B[状態変更境界: CSRF]
I --> C[外部通信境界: SSRF]
I --> D[SQL実行境界: Injection]
I --> E[リソース権限境界: BOLA]
```

### 実務での注意

各攻撃に対応する境界を区別する。出力エスケープ、CSRF防御、送信先制限、パラメータ化クエリ、リソース単位の認可をそれぞれ適用する。WAFやCORSだけに依存しない。

### 参考資料

- https://owasp.org/projects/asvs/
- https://cheatsheetseries.owasp.org/

## 20 セキュリティ対策

[具体例で理解する](../walkthroughs/20.md)

**中心用語：** バリデーション、エスケープ、パラメータ化、最小権限

### 仕組み

入力値が業務上妥当であることと、出力先で安全に解釈されることは別の問題。SQLはパラメータ化クエリ、HTMLは出力コンテキストに応じたエンコーディングなど、データが命令として解釈されない境界を設ける。最小権限では操作に必要な権限だけを付与する。

```mermaid
flowchart LR
I[外部入力] --> V[形式・業務検証]
V --> A[認証・認可]
A --> L[業務処理]
L --> P[安全なDB境界]
L --> O[出力文脈に応じた処理]
```

### 実務での注意

サーバー側の認可・検証を必須とし、入力された値を一律に除去するだけで安全と判断しない。秘密情報をログやGitに残さず、失効や鍵更新の手順も用意する。

### 参考資料

- https://cheatsheetseries.owasp.org/
- https://owasp.org/projects/asvs/

## 21 認証・認可

[具体例で理解する](../walkthroughs/21.md)

**中心用語：** OAuth 2.0、OIDC、PKCE、JWT、パスキー

### 仕組み

認証は利用者などの主体を確認し、認可はその主体が操作を行えるかを判断する。OAuth 2.0は権限の委任の枠組みで、OIDCはその上に認証のための仕組みを追加する。PKCEは認可コードを交換する際に開始時の検証値との対応を確認する。JWTはクレームの表現形式であり、署名済みであっても暗号化されているとは限らない。パスキーは公開鍵資格情報を用いた認証を実現する。

```mermaid
sequenceDiagram
participant U as 利用者
participant C as アプリ
participant I as 認可サーバー
participant A as API
C->>I: 認可要求とPKCE challenge
U->>I: 認証・同意
I-->>C: 認可コード
C->>I: コードとverifier
I-->>C: トークン
C->>A: アクセストークン
A-->>C: 認可済みの応答
```

### 実務での注意

トークンの署名だけでなくissuer、audience、有効期限など用途に適した条件を検証する。認証が済んでも対象リソースの認可は必要。認可コードフローでは現行のセキュリティ推奨に従う。

### 参考資料

- https://www.rfc-editor.org/rfc/rfc9700.html
- https://openid.net/specs/openid-connect-core-1_0.html
- https://www.w3.org/TR/webauthn-3/

## 22 暗号化

[具体例で理解する](../walkthroughs/22.md)

**中心用語：** Salt、Argon2id、HMAC、AEAD、KMS

### 仕組み

パスワード保存では復号可能な暗号化ではなく専用のパスワードハッシュを用いるのが基本。Saltは利用者ごとの値を加えて同一パスワードのハッシュが一様にならないようにする。HMACは共有秘密鍵によるメッセージ認証、AEADは暗号化と完全性検証を組み合わせる。KMSは鍵のアクセス権や使用履歴などを管理する。

```mermaid
flowchart TD
P[パスワード] --> H[専用ハッシュ関数]
S[個別Salt] --> H
H --> D[ハッシュとパラメータを保存]
K[KMSなどの鍵管理] --> E[データの認証付き暗号化]
M[業務データ] --> E
```

### 実務での注意

独自暗号を設計せず、検証済みのライブラリと現行推奨を採用する。Argon2id等の設定は環境に合わせて検証する。同じ鍵でnonceを再利用しないなど方式固有の制約を守る。

### 参考資料

- https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
- https://www.rfc-editor.org/rfc/rfc9106.html

## 23 セキュリティ検査・運用

[具体例で理解する](../walkthroughs/23.md)

**中心用語：** OWASP ASVS、CVE、CVSS、SAST、DAST、SCA

### 仕組み

ASVSはWebアプリケーションの技術的なセキュリティ要件を検証するための基準。CVEは公開された脆弱性の識別に使われ、CVSSは深刻度を評価する枠組み。SASTはソースなどを静的に分析し、DASTは稼働中の対象を外側から検査し、SCAは依存関係の把握と脆弱性などの評価を支える。

```mermaid
flowchart LR
C[コード] --> S[SAST]
D[依存関係] --> A[SCA]
R[検証環境] --> T[DAST]
S --> F[トリアージ]
A --> F
T --> F
F --> X[修正と再検証]
```

### 実務での注意

検知件数を品質そのものとみなさない。実際の利用経路、露出範囲、影響、修正の可否から優先順位を判断し、修正後は回帰テストを行う。検査は権限のある環境に限定する。

### 参考資料

- https://owasp.org/projects/asvs/
- https://www.first.org/cvss/

## 24 プライバシー

[具体例で理解する](../walkthroughs/24.md)

**中心用語：** Storage Partitioning、匿名化、データ最小化

### 仕組み

ブラウザのストレージ分離はトップレベルサイトなどによってストレージを区切り、サイト間追跡を抑える方向に発展している。匿名化と仮名化は同一ではなく、後者は追加情報などによって個人との対応を戻せる場合がある。データ最小化は利用目的に必要な情報だけを扱う考え方。

```mermaid
flowchart LR
U[利用目的と必要性] --> C[収集]
C --> M[最小化・仮名化]
M --> S[保存とアクセス制御]
S --> D[期限・削除要求に応じた処理]
```

### 実務での注意

計測や広告に必要なデータを漫然と収集しない。同意・撤回・保持期間・削除の伝播を設計し、ログやバックアップにも削除方針を適用する。法令の具体的要件は対象地域で別途確認する。

### 参考資料

- https://privacycg.github.io/storage-partitioning/

## 25 Webサーバー

[具体例で理解する](../walkthroughs/25.md)

**中心用語：** Nginx、Apache、PHP-FPM、FastCGI

### 仕組み

Nginxはイベント駆動のワーカーを中心とした実装で、多数のI/O待ちを扱える。Apacheは選択するMPMによってプロセスやスレッド、接続待ちの扱いが異なる。PHP-FPMはFastCGI経由でPHPリクエストを受け取るプロセス群を管理する。WebサーバーのワーカーとPHP-FPMのワーカーは異なる役割である。

```mermaid
flowchart LR
B[ブラウザ] --> W[NginxまたはApache]
W -->|静的ファイル| F[ファイル]
W -->|FastCGI| Q[PHP-FPM待ち受け]
Q --> P1[PHPワーカー1]
Q --> P2[PHPワーカー2]
P1 --> D[DB]
P2 --> D
```

### 実務での注意

Nginxの同時接続能力とPHPの実行可能数を混同しない。FPMの実行枠、待ち行列、DB接続、タイムアウトを合わせて確認する。Apacheを説明するときはMPMを明示する。

### 参考資料

- https://nginx.org/en/docs/
- https://httpd.apache.org/docs/2.4/mpm.html
- https://www.php.net/manual/en/install.fpm.php

## 26 API

[具体例で理解する](../walkthroughs/26.md)

**中心用語：** REST、GraphQL、gRPC、Webhook

### 仕組み

RESTはリソースを中心にした制約群を持つアーキテクチャスタイル。GraphQLはクライアントがスキーマに基づいて必要なフィールドを指定できる。gRPCはサービス定義とRPCを中心としたフレームワークで、Protocol Buffersがよく使われる。Webhookはイベント発生を契機に指定先へHTTP通知を送る方式である。

```mermaid
flowchart TD
C[クライアント] --> R[REST: リソース操作]
C --> G[GraphQL: フィールド指定]
C --> P[gRPC: メソッド呼び出し]
E[イベント発生元] -->|HTTP通知| H[Webhook受信側]
```

### 実務での注意

APIの方式は通信効率だけでなく契約管理、クライアント環境、認可、障害処理、運用性で選ぶ。Webhookは再送や重複を想定し、署名検証とイベントIDで処理を守る。

### 参考資料

- https://www.rfc-editor.org/rfc/rfc9110.html
- https://spec.graphql.org/
- https://grpc.io/docs/

## 27 非同期処理

[具体例と個別用語を読む](../entries/27.md#基礎から順に理解する)

**中心用語：** ジョブキュー、Pub/Sub、冪等性、デッドレターキュー

### 仕組み

キューは要求処理と時間のかかる処理を分離し、ワーカーがメッセージを受け取って実行する。At-Least-Onceの配信では同じメッセージが複数回届く可能性がある。Pub/Subはイベントを複数の購読先へ配信するモデル。デッドレターキューは規定の再試行後も処理できないメッセージを隔離するために使われる。

```mermaid
flowchart LR
P[Producer] --> Q[Queue]
Q --> W[Worker]
W --> D{処理成功か}
D -->|成功| A[ACK]
D -->|失敗| R[再試行]
R --> Q
R -->|上限超過| L[Dead Letter Queue]
```

### 実務での注意

処理完了前にACKすると障害時に失われる可能性がある。処理後にACKしても障害のタイミングによって重複が生じるため、業務上の冪等性を設計する。外部副作用まで一度だけになるとは限らない。

### 参考資料

- https://www.rabbitmq.com/docs/confirms

## 28 ランタイム

[具体例と個別用語を読む](../entries/28.md#基礎から順に理解する)

**中心用語：** Zend Engine、V8、libuv、OPcache

### 仕組み

ランタイムはコードの実行、メモリ管理、入出力との連携などを担う。PHPのOPcacheはコンパイル済みのバイトコードなどを再利用してコンパイル負荷を減らす。Node.jsではJavaScriptの実行と非同期I/Oの仕組みを組み合わせ、libuvがイベントループなどを支える。

```mermaid
flowchart TD
S[ソースコード] --> C[解析・コンパイル]
C --> E[ランタイムで実行]
C --> O[バイトコードキャッシュ]
O --> E
E --> I[OSとI/O]
E --> M[メモリ管理]
```

### 実務での注意

コードが非同期APIを使っていてもCPUを占有する処理は自動で並列化されない。長寿命ワーカーはリクエスト間で状態が残る前提で設計する。OPcacheの更新設定はデプロイ方式と合わせる。

### 参考資料

- https://www.php.net/manual/en/book.opcache.php
- https://docs.libuv.org/en/v1.x/design.html

## 29 並行処理

[具体例と個別用語を読む](../entries/29.md#基礎から順に理解する)

**中心用語：** Mutex、Semaphore、Atomic、Race Condition

### 仕組み

複数の処理が同じ状態を読み書きすると、実行順序に依存した誤りが起こりうる。Mutexは排他的に共有資源へアクセスするための仕組み。Semaphoreは同時利用可能数を制限する仕組み。Atomic操作は対象の操作を不可分なものとして扱う。

```mermaid
flowchart TD
A[処理A] --> M[Mutex取得]
B[処理B] --> M
M --> C[共有状態の更新]
C --> U[Mutex解放]
U --> N[待機中の処理へ]
```

### 実務での注意

アプリケーションプロセス内のロックでは複数サーバー間の競合を防げない場合がある。DB制約や原子的な更新など、共有状態を所有する場所で整合性を守る。ロック順序を揃えてデッドロックを避ける。

### 参考資料

- https://go.dev/ref/mem

## 30 メモリ管理

[具体例と個別用語を読む](../entries/30.md#基礎から順に理解する)

**中心用語：** Stack、Heap、Use-After-Free、メモリリーク

### 仕組み

スタックは関数呼び出しなどの管理、ヒープは動的な割り当てなどに利用されるが、具体的な実装は言語とランタイムによって異なる。Use-After-Freeは解放済みの領域へのアクセスに起因する問題。GC言語でも不要なオブジェクトを参照し続ければメモリリークに似た増加が発生する。

```mermaid
flowchart TD
R[GC Root] --> A[使用中オブジェクト]
A --> B[参照先オブジェクト]
R --> C[不要だが参照が残るオブジェクト]
D[参照されないオブジェクト] --> G[回収対象]
```

### 実務での注意

使用量の増加が一時的なキャッシュ、断片化、リークのどれに由来するかを計測する。RSSとヒープ使用量を混同せず、負荷と時間経過を合わせて観察する。

### 参考資料

- https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Memory_management
- https://cwe.mitre.org/data/definitions/416.html
