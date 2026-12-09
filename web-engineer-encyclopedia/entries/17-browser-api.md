# 第11章 ブラウザAPI：補足用語の個別初稿

APIの役割と利用条件、実務上の落とし穴を整理する。出典の逐条照合・対応状況・描画検証は未完了。

## 11-001 Fetch API

**仕組み：** Fetch APIはRequestをネットワーク等へ送りResponseをPromiseで取得する。

**実務上の注意：** 404や500だけではPromiseはrejectされないためresponse.okを確認する。

## 11-002 XMLHttpRequest

**仕組み：** XMLHttpRequestはHTTP要求の状態変化や進捗をイベントで通知するAPI。

**実務上の注意：** 同期通信は画面を止める。アップロード進捗など必要な場合に非同期方式を使う。

## 11-003 AbortController

**仕組み：** AbortControllerはsignalを通じて対応する非同期処理に中断を通知する。

**実務上の注意：** サーバーで既に開始された業務処理の取り消しは保証しない。

## 11-004 Streams API

**仕組み：** Streams APIはデータを断片として順次読み書きし、流量を制御する抽象化。

**実務上の注意：** 全データをメモリに保持せず処理できるが、断片は業務メッセージ境界とは限らない。

## 11-005 ReadableStream

**仕組み：** ReadableStreamは読み取り可能なデータ列をreaderなどから取得する仕組み。

**実務上の注意：** ロック、キャンセル、終了、エラーを管理し、読み取り後の本文再利用を過信しない。

## 11-006 WritableStream

**仕組み：** WritableStreamはsinkへの書き込みをキュー化し、受け入れ能力に応じて待機させる。

**実務上の注意：** writeのPromiseやclose、abortを適切に扱い、無制限にデータを投入しない。

## 11-007 TransformStream

**仕組み：** TransformStreamは書き込み側のデータを変換し読み取り側へ流す。

**実務上の注意：** 文字の途中で分割されたバイト列など、変換処理が保持すべき状態を考慮する。

## 11-008 URL API

**仕組み：** URL APIはURL文字列を解析し、origin、pathname等の成分を操作する。

**実務上の注意：** 相対URLには基準URLが必要。外部遷移先の検証は解析結果で行う。

## 11-009 URLSearchParams

**仕組み：** URLSearchParamsはクエリの名前と値の組を操作するAPI。

**実務上の注意：** 同名の複数値、順序、フォーム形式のプラス記号の解釈に注意する。

## 11-010 Blob

**仕組み：** Blobは不変のバイナリデータを表すオブジェクトで、サイズやメディアタイプを持つ。

**実務上の注意：** 宣言されたtypeは実データの安全性を証明しない。Object URLは不要になれば解放する。

## 11-011 File

**仕組み：** FileはBlobを拡張し、ファイル名や最終変更時刻などを持つ。

**実務上の注意：** ファイル名や拡張子は信頼せず、サーバー側で内容とサイズを検証する。

## 11-012 FileReader

**仕組み：** FileReaderはBlobやFileの内容を非同期で読み取るイベントベースのAPI。

**実務上の注意：** 大きなファイルを一括で読み込むとメモリを消費する。ストリームやBlobのメソッドも検討する。

## 11-013 File System Access API

**仕組み：** File System Access APIは利用者が許可したファイルやディレクトリ等へのアクセスを提供する機能群。

**実務上の注意：** ブラウザ対応、権限の継続性、セキュアコンテキストを確認する。OPFSとの違いも重要。

## 11-014 Clipboard API

**仕組み：** Clipboard APIはクリップボードへの非同期読み書きなどを提供する。

**実務上の注意：** ユーザー操作や権限の条件が実装によって異なる。読み取り内容を無断で送信しない。

## 11-015 Drag and Drop API

**仕組み：** Drag and Drop APIはドラッグ操作のイベントとDataTransferを通じてデータを受け渡す。

**実務上の注意：** タッチやキーボードの代替操作を用意する。ドロップされたファイルは外部入力として検証する。

## 11-016 History API

**仕組み：** History APIは履歴の移動やpushState、replaceStateによる履歴エントリー操作を提供する。

**実務上の注意：** pushStateはページを取得せずpopstateも直ちには発火しない。戻る操作時の状態復元を設計する。

## 11-017 Navigation API

**仕組み：** Navigation APIはナビゲーションの観測・制御を統合的に扱うAPI。

**実務上の注意：** すべての遷移を自由に横取りできるわけではない。対応環境と既存ルーターとの整合性を確認する。

## 11-018 Intersection Observer

**仕組み：** Intersection Observerは対象とルート領域の交差状態を非同期に通知する。

**実務上の注意：** 画面上で実際に見られたことの証明ではない。遅延読み込みや表示範囲検出に使う。

## 11-019 MutationObserver

**仕組み：** MutationObserverはDOMの属性や子ノードなどの変更をまとめて通知する。

**実務上の注意：** CSSによる見た目の変化をすべて検出するものではない。監視範囲を絞りdisconnectする。

## 11-020 ResizeObserver

**仕組み：** ResizeObserverは要素のボックスの寸法変化を通知する。

**実務上の注意：** コールバックで寸法を繰り返し変更すると通知ループが起こりうる。

## 11-021 Performance API

**仕組み：** Performance APIは時間原点に基づく高精度時刻や各種計測エントリーを取得する仕組み。

**実務上の注意：** Date.nowとは基準が異なる。精度制限や計測区間を考慮する。

## 11-022 Resource Timing

**仕組み：** Resource Timingはリソース取得のDNS、接続、要求、応答等の時刻を提供する。

**実務上の注意：** クロスオリジンではTiming-Allow-Originなどの条件により詳細情報が制限される。

## 11-023 Navigation Timing

**仕組み：** Navigation Timingは文書ナビゲーションの取得やDOM処理等に関する時刻を提供する。

**実務上の注意：** SPA内のソフトナビゲーションを従来の文書ナビゲーションと同じようには測れない。

## 11-024 Web Worker

**仕組み：** Web Workerはメインスレッドとは別の実行環境でJavaScriptを動かし、メッセージなどで連携する。

**実務上の注意：** DOMを直接操作できない。起動やデータ複製・転送にもコストがある。

## 11-025 Shared Worker

**仕組み：** Shared Workerは条件を満たす複数の文書などから共有できるWorker。

**実務上の注意：** 同一オリジン等の利用条件、寿命、ブラウザ対応を確認する。

## 11-027 BroadcastChannel

**仕組み：** BroadcastChannelは同一オリジンかつ同じストレージ分割条件等のコンテキスト間でメッセージを配信する。

**実務上の注意：** 永続的なイベント履歴は提供しない。受信側の状態同期や終了時のcloseを設計する。

## 11-028 MessageChannel

**仕組み：** MessageChannelは二つのMessagePortを持つ双方向通信路を作る。

**実務上の注意：** ポートを他の実行環境へ転送できる。相手の信頼性と終了処理を考慮する。

## 11-029 postMessage

**仕組み：** postMessageはウィンドウやWorker等へメッセージを送信するAPI群。

**実務上の注意：** 別ウィンドウへの送信ではtargetOriginを明示し、受信側でoriginやsource、データ構造を検証する。

## 11-030 WebAssembly

**仕組み：** WebAssemblyは検証可能なバイナリ命令形式と実行モデルを提供し、Web等でコンパイル済みコードを動かせる。

**実務上の注意：** DOM等へのアクセスはホストとの連携が必要。JS境界の呼び出しやメモリコピーを含めて測定する。

## 11-031 WebGPU

**仕組み：** WebGPUはGPUデバイス、バッファ、パイプライン等を用いて描画や計算処理を実行するAPI。

**実務上の注意：** 対応端末、リソース制限、デバイスロスト、シェーダーの検証を考慮する。

## 11-032 Geolocation

**仕組み：** Geolocationは利用者の許可に基づいて端末の位置情報や精度などを取得する。

**実務上の注意：** 取得位置は推定値であり常に正確とは限らない。必要最小限の取得と保存を行う。

## 11-033 Web Locks

**仕組み：** Web Locksは名前付きロックを利用して同じオリジン等のコンテキスト間で処理を調整する。

**実務上の注意：** サーバーや別端末との分散ロックではない。処理終了時にロックを長く保持しない設計が必要。

## 11-034 Web Share

**仕組み：** Web ShareはOSなどの共有先選択UIを使ってテキスト、URL、ファイルを共有する。

**実務上の注意：** ユーザー操作、対応形式、ブラウザ対応を確認し、コピー等の代替手段を用意する。

## 11-035 Screen Wake Lock

**仕組み：** Screen Wake Lockは画面が自動で消灯しないよう要求するAPI。

**実務上の注意：** OSやブラウザが解除する場合がある。不要時に解放し、表示状態の変化に対応する。

## 11-036 Notifications API

**仕組み：** Notifications APIは利用者の許可などに基づいてシステム通知を表示する。

**実務上の注意：** Push APIは受信、Notifications APIは表示を担当する。通知頻度と権限要求のタイミングに注意する。

## 11-037 Credential Management API

**仕組み：** Credential Management APIは認証情報の取得や保存等のためのAPI群で、WebAuthnとの連携にも関わる。

**実務上の注意：** 認証方式によって利用条件が異なる。サーバー側のチャレンジ検証やセッション管理は別途必要。

## 11-038 Web Bluetooth

**仕組み：** Web Bluetoothは対応するBluetooth Low Energy機器との通信を許可ベースで提供する。

**実務上の注意：** 任意のBluetooth機器に接続できるわけではない。機器のサービス仕様とブラウザ対応を確認する。

## 11-039 WebUSB

**仕組み：** WebUSBは利用者が許可した対応USB機器へアクセスするAPI。

**実務上の注意：** OSドライバーとの競合や保護対象のインターフェース、機器側プロトコルを確認する。

## 11-040 Web Serial

**仕組み：** Web Serialは許可されたシリアルポートをストリーム等で読み書きするAPI。

**実務上の注意：** ボーレートやデータ形式を機器に合わせ、切断や読み書きロックの解放を処理する。

## 11-041 Navigation Preload

**仕組み：** Navigation PreloadはService Workerの起動とナビゲーション要求の取得を並行させる機能。

**実務上の注意：** fetchイベントでpreloadResponseを適切に利用し、同じ要求を二重に取得しない。

## 11-042 AbortSignal

**仕組み：** AbortSignalは中断状態、理由、abortイベントなどを伝えるオブジェクト。

**実務上の注意：** 一度中断されたsignalは再利用できない。中断に対応するAPIへ渡す必要がある。

## 11-043 AbortSignal.timeout

**仕組み：** AbortSignal.timeoutは一定のアクティブ時間経過後に中断するsignalを作る。

**実務上の注意：** 単純な壁時計の期限と一致しない場合がある。業務全体のタイムアウトとは分ける。

## 11-044 AbortSignal.any

**仕組み：** AbortSignal.anyは複数のsignalのいずれかが中断された場合に中断するsignalを作る。

**実務上の注意：** 利用者による取り消しと期限などを統合できる。中断理由の区別と対応環境を確認する。

## 11-045 Fetchのcredentials

**仕組み：** FetchのcredentialsはCookie等の認証情報の送受信に関する条件を指定する。

**実務上の注意：** includeでもSameSiteやブラウザのCookie制限は解除されない。CORSの資格情報許可も確認する。

## 11-046 Fetchのmode

**仕組み：** Fetchのmodeはクロスオリジン要求等を扱う方式を指定する。

**実務上の注意：** no-corsはCORS制約を解除する機能ではなく、不透明な応答など制限を伴う。

## 11-047 Fetchのredirect

**仕組み：** Fetchのredirectはリダイレクトの追従、エラー化、手動処理を指定する。

**実務上の注意：** manualではブラウザで転送先情報を自由に取得できない場合がある。秘密情報の転送にも注意する。

## 11-048 Fetchのcache

**仕組み：** FetchのcacheはHTTPキャッシュとの相互作用を指定する。

**実務上の注意：** no-cacheは再検証を行う意味を持ち、no-storeとは異なる。Cache APIとは別の仕組み。

## 11-049 RequestとResponse

**仕組み：** RequestとResponseはHTTP要求と応答を表現し、ヘッダーや本文ストリームなどを保持する。

**実務上の注意：** 本文は通常一度消費すると再利用できない。cloneによる分岐もメモリ使用量を考慮する。

## 11-050 Headers API

**仕組み：** Headers APIはHTTPヘッダーの取得や追加等を扱う。

**実務上の注意：** ブラウザによって設定・参照できないヘッダーがある。ヘッダーのguardやCORS条件を確認する。

## 11-051 ReadableStream BYOB

**仕組み：** ReadableStream BYOBは対応するバイトストリームを利用者が用意したバッファに読み込む仕組み。

**実務上の注意：** すべてのReadableStreamで利用できるわけではない。バッファの所有や部分読み取りを正しく扱う。

## 11-052 Compression Streams

**仕組み：** Compression Streamsは対応する圧縮形式の圧縮・展開をストリームで処理するAPI。

**実務上の注意：** 入力が信頼できない場合は展開後のサイズ上限を考慮する。対応形式は環境によって確認する。

## 11-053 TextEncoder

**仕組み：** TextEncoderは文字列をUTF-8のバイト列へ変換する。

**実務上の注意：** 文字列のlengthと変換後のバイト数は一致しない。通信のサイズ制限はバイト数で確認する。

## 11-054 TextDecoder

**仕組み：** TextDecoderは対応する文字エンコーディングのバイト列を文字列へ変換する。

**実務上の注意：** 断片処理ではstreamオプション等を利用して文字の途中で分割された場合に対応する。

## 11-055 Web Crypto API

**仕組み：** Web Crypto APIは暗号学的乱数、鍵生成、暗号化、署名などの処理を提供する。

**実務上の注意：** 独自暗号方式を設計せず、鍵管理やnonce等の要件を守る。パスワード保存は適切な専用方式を用いる。

## 11-056 PerformanceObserver

**仕組み：** PerformanceObserverは指定した種類のPerformanceEntryの追加を観測する。

**実務上の注意：** buffered等の利用条件や対応するentryTypeを確認し、計測負荷を抑える。

## 11-057 ReportingObserver

**仕組み：** ReportingObserverは対応するブラウザレポートをJavaScriptから観測する。

**実務上の注意：** サーバーへの自動レポート配送とは別。すべての障害を取得できるとは限らない。

## 11-058 Payment Request API

**仕組み：** Payment Request APIはブラウザ等が提供する支払い情報の選択・取得UIと連携する。

**実務上の注意：** それ自体は決済の成功や資金移動を保証しない。決済事業者とサーバー側の確認が必要。

## 11-059 URLPattern

**仕組み：** URLPatternはURLの各成分をパターンに照合し、グループ等を取得するAPI。

**実務上の注意：** URLの認可やSSRF対策をパターン照合だけで済ませない。対応環境と正規化規則を確認する。

## 11-060 Intl.Segmenter

**仕組み：** Intl.Segmenterは言語等に応じて文字素、単語、文の境界を求めるECMA-402の機能。

**実務上の注意：** JavaScriptのUTF-16コード単位を人間が認識する一文字とみなさない。

## 11-061 Scheduler API

**仕組み：** Scheduler APIはpostTaskなどを用いてタスクの優先度や実行機会を扱う機能群。

**実務上の注意：** 厳密なリアルタイム実行を保証しない。長い同期処理の分割や対応環境での代替処理を考える。

## 関連図解

### Fetchの応答と失敗

```mermaid
flowchart TD
F[fetch] --> R{応答を取得できたか}
R -->|はい| S[Responseとstatusを確認]
R -->|いいえ| E[Promise拒否を処理]
S --> B[本文を必要に応じて読む]
```

### ストリームと流量制御

```mermaid
flowchart LR
R[ReadableStream] --> T[TransformStream]
T --> W[WritableStream]
W -.->|バックプレッシャー| T
T -.-> R
```

### Workerとの連携

```mermaid
flowchart LR
M[メインスレッド] -->|postMessage| W[Worker]
W -->|結果を送信| M
M --> D[DOM更新]
```

### Observerの役割

```mermaid
flowchart TD
I[交差状態] --> A[IntersectionObserver]
M[DOM変更] --> B[MutationObserver]
R[要素寸法] --> C[ResizeObserver]
P[性能計測] --> D[PerformanceObserver]
```

### 中断の伝播

```mermaid
flowchart LR
C[AbortController] --> S[AbortSignal]
S --> F[対応するfetch等]
F --> E[中断を処理]
```

## 参考資料（確認候補）

- https://fetch.spec.whatwg.org/
- https://streams.spec.whatwg.org/
- https://dom.spec.whatwg.org/
- https://html.spec.whatwg.org/
- https://url.spec.whatwg.org/
- https://encoding.spec.whatwg.org/
- https://w3c.github.io/FileAPI/
- https://www.w3.org/TR/resource-timing/
- https://www.w3.org/TR/navigation-timing-2/
- https://developer.mozilla.org/en-US/docs/Web/API
- https://tc39.es/ecma402/
