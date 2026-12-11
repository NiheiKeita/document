# 第1・2部 Web通信とブラウザ — 初稿

各章は代表技術の説明、実務上の注意、編集可能なMermaid図、参考仕様を備えた初稿。個々の索引語の説明は未完了。図は概念モデルであり、全分岐を表さない。参考URLは精査用で、個別の全主張との照合は今後のレビュー対象。

## 01 ネットワーク

[具体例で理解する](../walkthroughs/01.md)

**中心用語：** TCPの接続と切断、ソケット、RTT、輻輳制御

### 仕組み

TCPでは接続を確立してから信頼性のあるバイトストリームを提供する。TCPのACKは相手のTCPスタックが受け取ったことを示し、アプリケーションが処理した保証ではない。RTTは往復時間であり、遅延や輻輳ウィンドウによって転送速度にも影響する。送信側は受信ウィンドウによるフロー制御と輻輳制御の双方を考慮する。

```mermaid
sequenceDiagram
participant C as クライアント
participant S as サーバー
C->>S: SYN
S->>C: SYN + ACK
C->>S: ACK
C->>S: アプリケーションデータ
S-->>C: ACK
```

### 実務での注意

Web APIのタイムアウト調査ではDNS・TCP接続・TLS・アプリ処理を分けて測る。TIME_WAITの増加だけで障害と断定しない。TCP KeepaliveはHTTP Keep-Aliveとは別。

### 参考資料

- https://www.rfc-editor.org/rfc/rfc9293.html

## 02 DNS

[具体例で理解する](../walkthroughs/02.md)

**中心用語：** DNS名前解決、キャッシュ、TTL

### 仕組み

ブラウザやOSのキャッシュに答えがない場合、一般に再帰リゾルバが名前解決を引き受ける。キャッシュに必要な情報がなければ、ルート、TLD、権威DNSの委任を順にたどる。AとAAAAはIPアドレス、CNAMEは別名への参照を表す。TTLはキャッシュ可能期間であり、変更が全世界に反映される時刻の保証ではない。

```mermaid
sequenceDiagram
participant B as 端末
participant R as 再帰リゾルバ
participant O as ルートDNS
participant T as TLD DNS
participant A as 権威DNS
B->>R: example.com の A
R->>O: 問い合わせ
O-->>R: com の委任
R->>T: 問い合わせ
T-->>R: 権威DNSの委任
R->>A: A レコード
A-->>R: IPアドレスとTTL
R-->>B: 応答
```

### 実務での注意

移行前にTTLを調整しても、以前のTTLで保持されたキャッシュはすぐには消えない。権威サーバーと複数の再帰リゾルバで回答を比較する。NXDOMAINのキャッシュにも注意する。

### 参考資料

- https://www.rfc-editor.org/rfc/rfc1034.html

## 03 HTTP

[具体例で理解する](../walkthroughs/03.md)

**中心用語：** HTTP/1.1・2・3、ストリーム、メソッド

### 仕組み

HTTPはリクエストとレスポンスの意味を定義する。HTTP/1.1の一般的な持続接続では同一接続を再利用する。HTTP/2は一つの接続上に複数ストリームを多重化するがTCPのパケット損失は他ストリームにも影響しうる。HTTP/3はQUICを利用し、ストリーム間のトランスポート層の順序待ちを分離する。安全なメソッドは読み取りを意図し、冪等なメソッドは同じ操作を複数回行ったときの意図した効果が同じである。

```mermaid
flowchart TD
H[HTTPの意味論] --> V1[HTTP 1.1]
H --> V2[HTTP 2]
H --> V3[HTTP 3]
V1 --> T[TCP]
V2 --> T
V3 --> Q[QUIC]
Q --> U[UDP]
```

### 実務での注意

GETに更新処理を持たせない。POSTを再試行する設計では業務上の重複防止を別途考える。HTTP/3でも共有する輻輳制御などの影響は残る。

### 参考資料

- https://www.rfc-editor.org/rfc/rfc9110.html
- https://www.rfc-editor.org/rfc/rfc9114.html

## 04 TLS・証明書

[具体例で理解する](../walkthroughs/04.md)

**中心用語：** TLS 1.3ハンドシェイク、証明書チェーン、SNI、ALPN

### 仕組み

TLSは通信内容の機密性と完全性を提供し、一般的なHTTPSではサーバーを認証する。TLS 1.3の通常の証明書ベースの接続ではClientHelloとServerHelloに続き、サーバーが証明書と署名を示し、双方がFinishedでハンドシェイクを確認する。証明書は信頼済みルートまでのチェーン、有効期限、接続先の名前などを検証する。SNIは接続先の名前、ALPNはHTTP/2などのプロトコル選択に関わる。

```mermaid
sequenceDiagram
participant C as クライアント
participant S as サーバー
C->>S: ClientHello と鍵共有
S-->>C: ServerHello と鍵共有
Note over C,S: ハンドシェイク鍵を導出
S-->>C: 暗号化された証明書・署名・Finished
C->>S: Finished
Note over C,S: アプリケーション通信
```

### 実務での注意

HTTPSだからアプリケーションが安全とは限らない。TLS終端後の区間も保護要件を確認し、証明書の期限切れを監視する。0-RTTは再送攻撃のリスクを考慮する。

### 参考資料

- https://www.rfc-editor.org/rfc/rfc8446.html

## 05 リアルタイム通信

[具体例で理解する](../walkthroughs/05.md)

**中心用語：** WebSocket、SSE、WebRTC、STUN、TURN

### 仕組み

WebSocketは双方向のメッセージ通信を提供する。HTTP/1.1ではUpgradeによるハンドシェイクが代表的。SSEはHTTPレスポンスを開いたままサーバーからブラウザにイベントを流す。WebRTCはICEで接続候補を調べ、STUNで外部から見たアドレスを把握し、直接通信が難しい場合はTURN中継を利用できる。シグナリング方法自体はWebRTCで固定されない。

```mermaid
flowchart LR
B[ブラウザ] <-->|双方向| W[WebSocketサーバー]
S[SSEサーバー] -->|イベント| B
P[相手端末] <-->|WebRTC 直接通信| B
B -.->|直接不可の場合| T[TURN中継]
T -.-> P
```

### 実務での注意

チャットにはWebSocket、通知配信にはSSE、映像通話にはWebRTCが候補になる。接続断や再接続、メッセージの重複、認証、プロキシのタイムアウトを設計する。

### 参考資料

- https://www.rfc-editor.org/rfc/rfc6455.html
- https://www.w3.org/TR/webrtc/
- https://html.spec.whatwg.org/multipage/server-sent-events.html

## 06 HTML

[具体例で理解する](../walkthroughs/06.md)

**中心用語：** HTMLパーサー、フォーム、Web Components

### 仕組み

HTMLは文字列をトークン化し、ツリー構築規則に従ってDOMを構成する。HTMLのエラー回復は仕様で定義され、ソースと生成されるDOMは必ずしも一致しない。フォームは送信対象となるコントロールからデータを構成する。Custom ElementsとShadow DOMは再利用可能な部品とその内部構造のカプセル化を支える。

```mermaid
flowchart LR
H[HTML文字列] --> T[トークン化]
T --> D[ツリー構築]
D --> DOM[DOM]
DOM --> F[フォーム・画面操作]
```

### 実務での注意

disabledなフォーム要素は通常送信されない。Shadow DOMはセキュリティ境界ではない。フォームのクライアント検証はサーバー検証を置き換えない。

### 参考資料

- https://html.spec.whatwg.org/

## 07 CSS

[具体例で理解する](../walkthroughs/07.md)

**中心用語：** カスケード、詳細度、Stacking Context、BFC

### 仕組み

CSSでは宣言の由来、重要度、レイヤー、詳細度などを考慮して値が決まる。詳細度は常に最優先ではない。Stacking Contextは描画順の局所的なまとまりで、子のz-indexが外側の重なり順を自由に超えることはできない。BFCは特定のブロックレイアウトの範囲を形成する。

```mermaid
flowchart TD
R[適用可能なCSS宣言] --> C[カスケードと詳細度]
C --> V[計算値]
V --> L[レイアウト]
L --> P[描画順・重なり]
```

### 実務での注意

z-indexを増やしても直らない場合は祖先のStacking Contextを調べる。コンテナクエリはビューポートでなく指定したコンテナの条件に応じたスタイルを実現する。

### 参考資料

- https://www.w3.org/TR/css-cascade-5/
- https://developer.mozilla.org/en-US/docs/Web/CSS/CSS_positioned_layout/Stacking_context

## 08 ブラウザ内部

[具体例で理解する](../walkthroughs/08.md)

**中心用語：** DOM、CSSOM、レンダリング、イベントループ

### 仕組み

ブラウザはHTMLとCSSを解析してDOMとスタイル情報を構築し、必要に応じてスタイル計算、レイアウト、描画、合成を行う。JavaScriptのタスクが終了するとマイクロタスクチェックポイントがあり、ブラウザは適切なタイミングで描画を更新する。全ての処理が毎回すべての段階を通るわけではない。

```mermaid
flowchart TD
H[HTML] --> D[DOM]
C[CSS] --> O[スタイル情報]
D --> S[スタイル計算]
O --> S
S --> L[Layout]
L --> P[Paint]
P --> M[Composite]
J[JavaScriptのタスク] --> Q[マイクロタスク]
Q -.-> S
```

### 実務での注意

DOM変更と寸法取得を交互に繰り返すと強制レイアウトの原因になることがある。長いタスクや無限に近いマイクロタスク連鎖は画面更新を妨げる。

### 参考資料

- https://html.spec.whatwg.org/multipage/webappapis.html#event-loops
- https://web.dev/articles/critical-rendering-path

## 09 JavaScript内部

[具体例で理解する](../walkthroughs/09.md)

**中心用語：** クロージャ、Promise、マイクロタスク、GC

### 仕組み

クロージャは関数とそれが参照するレキシカル環境の組み合わせ。Promiseは非同期処理の結果を表現し、thenの反応はジョブとして処理される。async関数はPromiseを返す。ガベージコレクタは不要になったオブジェクトを回収するが、参照が残れば実質的に使われていなくても回収できない。

```mermaid
flowchart LR
T[タスク] --> S[Call Stack]
S --> E[スタックが空になる]
E --> M[マイクロタスクを処理]
M --> R[次の描画機会・タスク]
```

### 実務での注意

イベントリスナーや長寿命のキャッシュが不要な参照を保持していないか確認する。Hidden Classなどはエンジン実装の概念で、ECMAScriptの保証ではない。

### 参考資料

- https://tc39.es/ecma262/
- https://developer.mozilla.org/en-US/docs/Web/JavaScript/Guide/Closures

## 10 TypeScript

[具体例で理解する](../walkthroughs/10.md)

**中心用語：** 構造的型付け、型消去、型の絞り込み

### 仕組み

TypeScriptは多くの場面で名前より構造で型の互換性を判断する。型注釈などはJavaScript出力時に消去されるため、ネットワークやファイルから受け取ったデータが型に合う保証にはならない。判別可能なUnionは状態ごとの情報を型で表現できる。

```mermaid
flowchart LR
S[TypeScriptソース] --> C[型チェック]
C --> J[JavaScript出力]
X[外部JSON] --> V[実行時バリデーション]
V --> A[アプリケーション]
```

### 実務での注意

APIレスポンスはunknownとして扱い、実行時スキーマなどで確認する。型アサーションで検証を省略しない。strict設定を使い、例外やnullも設計に含める。

### 参考資料

- https://www.typescriptlang.org/docs/handbook/type-compatibility.html

## 11 ブラウザAPI

[具体例で理解する](../walkthroughs/11.md)

**中心用語：** Fetch API、AbortController、Worker、Streams

### 仕組み

Fetch APIはネットワーク要求とレスポンスを扱う。HTTPの404や500でPromiseが必ずrejectされるわけではなく、statusやokを確認する。AbortControllerは処理をキャンセルする仕組みを提供する。Web Workerはメインスレッドと別の実行環境で処理でき、Streamsはデータを段階的に受け渡す。

```mermaid
flowchart LR
M[メインスレッド] -->|postMessage| W[Web Worker]
W -->|結果| M
N[ネットワーク] --> S[ReadableStream]
S --> P[段階的な処理]
```

### 実務での注意

画面遷移後の不要な要求をキャンセルする。クライアントがキャンセルしてもサーバーで既に実行された更新が取り消されるとは限らない。巨大ファイルを一度にメモリへ載せない。

### 参考資料

- https://fetch.spec.whatwg.org/
- https://streams.spec.whatwg.org/

## 12 ブラウザストレージ

[具体例で理解する](../walkthroughs/12.md)

**中心用語：** Cookie、LocalStorage、SessionStorage、IndexedDB

### 仕組み

Cookieは条件に応じHTTP要求に付与される小さなデータ。LocalStorageは同一オリジンの永続的なキー値領域、SessionStorageはページセッションに関係する領域。IndexedDBは非同期の構造化データ保存を提供する。Cache APIは要求とレスポンスのペアを扱い、通常のHTTPキャッシュとは別に管理される。

```mermaid
flowchart TD
A[Webアプリ] --> C[Cookie: HTTP送信条件]
A --> L[LocalStorage: キー値]
A --> S[SessionStorage: ページセッション]
A --> I[IndexedDB: 構造化データ]
A --> K[Cache API: 要求と応答]
```

### 実務での注意

秘密情報を保存する場合はXSSなどの脅威を検討する。容量や永続性はブラウザの方針に依存し、消去される可能性がある。

### 参考資料

- https://storage.spec.whatwg.org/
- https://developer.mozilla.org/en-US/docs/Web/API/IndexedDB_API

## 13 レンダリング・フロントエンド

[具体例で理解する](../walkthroughs/13.md)

**中心用語：** CSR、SSR、SSG、ISR、ハイドレーション

### 仕組み

CSRは主にブラウザで画面を組み立て、SSRはリクエスト時にサーバーでHTMLを生成する。SSGはビルドなど事前のタイミングでHTMLを生成する。ISRは生成物を段階的に再生成する製品・フレームワークの方式を指すことが多い。ハイドレーションは事前生成HTMLにクライアント側の処理を接続する。

```mermaid
flowchart TD
R[ページ要求] --> C[CSR: JSで画面生成]
R --> S[SSR: 要求時HTML]
R --> G[SSG: 事前生成HTML]
R --> I[ISR: 再生成されたHTML]
S --> H[必要に応じHydration]
G --> H
I --> H
```

### 実務での注意

初期表示だけでなく更新頻度、キャッシュ、認証、JavaScript量を比較する。サーバーとクライアントで初期HTMLの前提が違うとHydration Mismatchが発生しうる。

### 参考資料

- https://web.dev/articles/rendering-on-the-web
- https://react.dev/reference/react-dom/client/hydrateRoot

## 14 状態管理

[具体例で理解する](../walkthroughs/14.md)

**中心用語：** サーバーステート、派生状態、Optimistic UI

### 仕組み

UIの一時的な状態と、サーバーに正本があるデータは更新・失効の性質が異なる。派生状態は既存の値から計算できる情報。Optimistic UIは処理の成功を仮定して表示を先に更新し、失敗時に戻すなど整合性を回復する。

```mermaid
flowchart LR
U[ユーザー操作] --> O[楽観的な表示更新]
U --> A[API要求]
A --> D{成功か}
D -->|成功| C[サーバーの値と同期]
D -->|失敗| R[復元・エラー表示]
```

### 実務での注意

同じデータを複数の状態にコピーすると同期不良を起こしやすい。楽観的更新は並行更新の順序と失敗時の復元を設計する。

### 参考資料

- https://react.dev/learn/choosing-the-state-structure

## 15 UI設計

[具体例で理解する](../walkthroughs/15.md)

**中心用語：** デザインシステム、Headless UI、コンポジション

### 仕組み

デザインシステムは見た目だけでなく、デザイントークン、コンポーネント、利用規則、アクセシビリティ、変更手順を共通化する。Headless UIは見た目と振る舞いの責務を分離する。Controlled Componentは親などから状態を渡される設計を指す。

```mermaid
flowchart TD
T[デザイントークン] --> C[基本コンポーネント]
B[操作・アクセシビリティ規則] --> C
C --> P[画面パターン]
P --> A[アプリケーション画面]
```

### 実務での注意

共通化のために過剰なpropsを増やさない。既存の部品を組み合わせ、キーボード操作と読み上げまで確認する。

### 参考資料

- https://www.w3.org/WAI/ARIA/apg/

## 16 PWA

[具体例で理解する](../walkthroughs/16.md)

**中心用語：** Service Worker、オフライン、Web App Manifest

### 仕組み

PWAはWeb技術でアプリらしい利用体験を提供する考え方。Manifestは名前やアイコンなどのメタデータを提供する。Service Workerは対象範囲のネットワーク要求を扱うことができ、キャッシュ戦略やオフライン対応を実現する。インストール可否やバックグラウンド機能は環境によって異なる。

```mermaid
flowchart LR
B[ブラウザ画面] --> W[Service Worker]
W --> C[Cache API]
W --> N[ネットワーク]
C --> W
N --> W
W --> B
```

### 実務での注意

更新後も古いService Workerが制御している場合がある。認証済みレスポンスを不用意に共有キャッシュへ保存しない。オフラインでの更新は競合と失敗を扱う。

### 参考資料

- https://w3c.github.io/ServiceWorker/
- https://www.w3.org/TR/appmanifest/
