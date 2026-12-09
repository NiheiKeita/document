# 必須用語の個別原稿：ブラウザ・レンダリング

レビュー前の初稿。図は概念モデル。個別の仕様照合と描画検証は未完了。

## 08-006 DOM

### 一言でいうと
HTMLなどの文書をオブジェクトの木構造として操作するためのモデル。

### 仕組み
HTMLパーサーが要素やテキストなどのノードを構成し、JavaScriptはDOM APIを通してそれを読み書きする。イベントはノードを起点に伝播する。DOMはHTMLソースそのものではない。

```mermaid
flowchart LR
H[HTML] --> P[パーサー]
P --> D[DOM]
J[JavaScript] <-->|DOM API| D
```

### 具体例で理解する
「残り3席」の文字を「残り2席」に変えるとき、画面全体のHTMLを再送する必要はない。JavaScriptが該当の文字ノードを更新すれば、ブラウザが必要な範囲を画面に反映する。

### 実務での注意
パーサーの補正やJavaScriptによる変更があるため、開発者ツールのElementsとページソースが異なることがある。信頼できないHTMLを直接挿入しない。

### 参考仕様
- https://dom.spec.whatwg.org/

## 08-007 CSSOM

### 一言でいうと
CSSのスタイル情報をプログラムから参照・操作するためのオブジェクトモデル。

### 仕組み
CSSのルールはCSSStyleSheetなどのインターフェースを通じて参照できる。ブラウザはDOMとスタイル情報を用いてカスケードや値の計算を行い、必要に応じレイアウトと描画を更新する。

```mermaid
flowchart TD
C[CSS] --> O[CSSOM]
D[DOM] --> S[スタイル計算]
O --> S
S --> L[必要に応じLayoutとPaint]
```

### 具体例で理解する
CSSに本文16px、強調表示で1.25emと書かれていると、表示に使う値として20pxが得られる。規則の記述と最終的に効く値を分けて調べると、指定が重なったときも原因を切り分けやすい。

### 実務での注意
getComputedStyleの結果とソース中の宣言値は異なることがある。スタイル変更直後の寸法取得などは同期的なレイアウト処理を誘発することがある。

### 参考仕様
- https://drafts.csswg.org/cssom/

## 08-019 イベントループ

### 一言でいうと
タスクやマイクロタスクを処理し、描画などの機会を調整する実行モデル。

### 仕組み
ブラウザではイベントループが実行可能なタスクを選び、実行後などにマイクロタスクチェックポイントを行う。描画は適切なレンダリング機会に更新される。タイマーの指定時間は最短の待機時間の目安で、実行時刻を保証しない。

```mermaid
flowchart TD
T[タスクを選択して実行] --> M[マイクロタスクを処理]
M --> R{描画機会か}
R -->|はい| P[描画更新]
R -->|いいえ| T
P --> T
```

### 具体例で理解する
利用者がクリックしたときに長い計算が動いていれば、クリック処理はその途中に割り込めない。ブラウザに仕事の区切りを返して初めて、利用者の次の操作や表示更新に進める。

### 実務での注意
JavaScriptがメインスレッドを占有すると入力や描画が遅れる。Node.jsのイベントループには異なる実装上のフェーズがあるため、ブラウザと同じ図だけで説明しない。

### 参考仕様
- https://html.spec.whatwg.org/multipage/webappapis.html#event-loops

## 08-021 マイクロタスク

### 一言でいうと
通常の次のタスクへ進む前などのチェックポイントで処理される小さな仕事。

### 仕組み
Promiseの反応やqueueMicrotaskによる処理が代表例。チェックポイントではキューが空になるまで処理するため、その処理が新たなマイクロタスクを追加すると続けて実行される。

```mermaid
sequenceDiagram
participant J as 同期処理
participant M as Microtask Queue
participant T as Task Queue
J->>M: Promise.thenを登録
J->>T: setTimeoutを登録
Note over J: 同期処理終了
M->>J: Promiseの反応
T->>J: 後続タスク
```

### 具体例で理解する
同じ処理でPromiseの次の処理と0ミリ秒のタイマーを予約すると、一般にPromise側が先に動く。現在の処理が終わった直後に実行する短い仕事、と覚えると順序を追いやすい。

### 実務での注意
Promise.thenは同期処理ではない。マイクロタスクを際限なく追加すると、タイマーや描画が進まない場合がある。

### 参考仕様
- https://html.spec.whatwg.org/multipage/webappapis.html#microtask-queuing

## 11-026 Service Worker

### 一言でいうと
対象範囲のWebページとネットワークなどの間でイベントを処理するバックグラウンド実行環境。

### 仕組み
登録後、installとactivateなどのライフサイクルを経てページを制御する。fetchイベントで応答をキャッシュまたはネットワークから提供でき、pushなどのイベントも処理できる。常時動作するプロセスではない。

```mermaid
flowchart LR
B[制御対象ページ] --> W[Service Worker]
W --> C[Cache API]
W --> N[ネットワーク]
C --> W
N --> W
W --> B
```

### 具体例で理解する
電車で圏外になった時、要求を受けたService Workerが保存済みの時刻表を返せる場合がある。最初に通信できる間に必要な情報を保存していないと、圏外になってからは用意できない。

### 実務での注意
新旧バージョンの切替とキャッシュの互換性を設計する。認証済み応答のキャッシュ漏えいに注意し、メモリ上の変数を永続状態とみなさない。

### 参考仕様
- https://w3c.github.io/ServiceWorker/

## 12-001 Cookie

### 一言でいうと
ブラウザが保存し、条件に合うHTTPリクエストに付加する小さな情報。

### 仕組み
サーバーはSet-Cookieで値や属性を指定できる。ブラウザはドメイン、パス、有効期限、Secure、SameSiteなどに基づきCookieヘッダーへ付加する。HttpOnlyなら通常のJavaScript APIから値を取得できない。

```mermaid
sequenceDiagram
participant B as Browser
participant S as Server
B->>S: ログイン要求
S-->>B: Set-Cookie: session=...
B->>S: Cookie: session=...
S-->>B: 認証済み応答
```

### 具体例で理解する
ログインに成功した応答で `Set-Cookie: session=abc` を受け取ったとする。次に条件に合うページを開くと、ブラウザは要求に `Cookie: session=abc` を付ける。サーバーが「abcは利用者42」と照合する設計なら、ブラウザに利用者の全情報を覚えさせずに済む。例のabcは説明用で、実際のセッションIDは推測できない値を使う。

### 実務での注意
セッションIDは機密として扱う。Cookieの送信条件とCORSによる応答読み取りの許可は別。Cookieに大量のデータを格納しない。

### 参考仕様
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie

## 12-002 LocalStorage

### 一言でいうと
Web Storage APIによる、通常はブラウザセッションを越えて保持されるオリジン単位の文字列キー値領域。

### 仕組み
setItemとgetItemなどの同期APIで文字列を読み書きする。オリジンやブラウザの分離方針に従う。同一領域の別文書で変更が通知される場合もある。

```mermaid
flowchart LR
J[JavaScript] <-->|同期API| L[LocalStorage]
J -->|必要なら明示的に送信| S[APIサーバー]
```

### 具体例で理解する
文字の大きさを端末内に保存すると、翌日同じサイトを開いても設定を取り出せる。自動でサーバーへ送られるわけではなく、同じ利用範囲のスクリプトから扱われる。

### 実務での注意
Cookieと違って自動的にHTTP要求へ付加されない。XSSから読み取られる危険があるため秘密情報の格納には脅威評価が必要。容量や永続性は保証されない。

### 参考仕様
- https://html.spec.whatwg.org/multipage/webstorage.html

## 13-001 SSR

### 一言でいうと
Server-Side Rendering。サーバーがページ要求に応じてHTMLを生成する方式。

### 仕組み
サーバーがデータ取得とテンプレートやコンポーネントの評価を行いHTMLを返す。ブラウザはHTMLを表示し、必要ならクライアントJavaScriptを読み込んで操作を接続する。

```mermaid
sequenceDiagram
participant B as Browser
participant S as Server
participant D as Data source
B->>S: ページ要求
S->>D: データ取得
D-->>S: データ
S-->>B: 生成HTML
```

### 具体例で理解する
商品ページを開くと、そのリクエストを受けてサーバーが商品名を入れたHTMLを返す。最初から文字を見せやすい一方、毎回組み立てるならサーバーの負荷が増える。

### 実務での注意
SSRだけでJavaScript量が減るわけではない。サーバーの処理時間、キャッシュ、認証済みデータの分離を考える。

### 参考仕様
- https://web.dev/articles/rendering-on-the-web

## 13-002 SSG

### 一言でいうと
Static Site Generation。ページ要求より前にHTMLなどの配信成果物を生成する方式。

### 仕組み
ビルド時などにデータを読み取り、HTMLファイルを生成して静的ホスティングやCDNへ配置する。利用者の要求時には生成済みの成果物を配信する。

```mermaid
flowchart LR
D[コンテンツ] --> B[ビルド時にHTML生成]
B --> C[静的ホスティング・CDN]
U[利用者] --> C
C --> U
```

### 具体例で理解する
開催案内のように内容がめったに変わらなければ、公開作業の時点でHTMLを作って配信できる。読み手が来るたびにデータを集めないので速いが、変更時は作り直す。

### 実務での注意
更新頻度が高い情報や利用者ごとに異なる情報は別途取得する設計が必要。全ページ再生成の時間も考える。

### 参考仕様
- https://web.dev/articles/rendering-on-the-web

## 13-003 ISR

### 一言でいうと
Incremental Static Regeneration。静的生成されたページを再生成して更新するフレームワークの方式。

### 仕組み
生成済みページをキャッシュして配信し、時間経過や明示的な無効化などを契機として再生成する。古いページの配信や同時再生成の扱いは製品・設定によって異なる。

```mermaid
flowchart TD
U[ページ要求] --> C[生成済みHTML]
C --> D{再生成条件を満たすか}
D -->|はい| R[再生成処理]
R --> C
D -->|いいえ| P[既存HTMLを利用]
```

### 具体例で理解する
記事のHTMLを配りつつ、更新後に新しい版を順次作る設計。古い版が一時的に見える場合があるため、在庫残数のような即時性が必要な内容を同じ更新条件に入れない。

### 実務での注意
更新が直ちに全利用者へ届く保証はない。価格や在庫など即時性が重要な情報はキャッシュポリシーを個別に検討する。

### 参考仕様
- https://nextjs.org/docs/app/guides/incremental-static-regeneration

## 13-004 ハイドレーション

### 一言でいうと
事前に生成されたHTMLにクライアント側のコンポーネント処理を接続すること。

### 仕組み
Reactなどではサーバーが生成したHTMLとクライアントで期待する初期描画を対応付け、イベント処理などを有効にする。方式によって再利用や実行の単位が異なる。

```mermaid
flowchart LR
S[事前生成HTML] --> B[ブラウザに表示]
J[JavaScriptと初期状態] --> H[Hydration]
B --> H
H --> I[操作可能なUI]
```

### 具体例で理解する
サーバーから受け取った予約画面は先に表示されても、選択を処理するJavaScriptは後で準備されることがある。既にある画面へイベント等を結び付け、対話できる状態にする。

### 実務での注意
サーバーとブラウザで日時・乱数・環境依存値が異なると初期描画の不一致につながる。HTMLが表示済みでも操作が即座に可能とは限らない。

### 参考仕様
- https://react.dev/reference/react-dom/client/hydrateRoot
