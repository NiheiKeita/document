# 必須用語の個別原稿：データ・インフラ・監視

レビュー前の初稿。図は概念モデル。参考URLの逐条照合・描画検証は未完了。

## 31-001 N+1問題

### 一言でいうと
一覧取得の後に各要素の関連情報を個別取得し、問い合わせ回数が増える問題。

### 仕組み
100件の注文を取得するSQLが1回、各注文の顧客を取得するSQLが100回なら合計101回になる。JOINや関連データの一括取得によって往復回数を抑えられる。

```mermaid
flowchart LR
A[一覧取得: 1回] --> B[関連取得: N回]
C[一覧取得: 1回] --> D[関連一括取得: 1回の例]
```

### 実務での注意
ORMの遅延ロードやGraphQLリゾルバで発生しやすい。SQLログとトレースで確認し、一括取得によるメモリ増加にも注意する。

### 参考仕様
- https://laravel.com/docs/12.x/eloquent-relationships#eager-loading

## 31-002 コネクションプール

### 一言でいうと
DBなどへの接続を再利用するための管理機構。

### 仕組み
接続を確立して保持し、処理開始時に貸し出して終了時に返却する。利用可能な接続がなければ待機やエラーになる。

```mermaid
flowchart LR
A[リクエスト群] --> P[接続プール]
P --> C1[接続1]
P --> C2[接続2]
C1 --> D[DB]
C2 --> D
```

### 実務での注意
アプリの台数と各プールの上限の積を考慮する。接続の返却漏れや長時間トランザクションを監視する。

### 参考仕様
- https://www.postgresql.org/docs/current/runtime-config-connection.html

## 31-003 実行計画

### 一言でいうと
DBがSQLを実行するために選んだアクセス方法や演算の構造。

### 仕組み
クエリオプティマイザは統計情報などからテーブル走査、インデックス走査、JOIN順序などのコストを推定して計画を選ぶ。

```mermaid
flowchart LR
Q[SQL] --> O[オプティマイザ]
S[統計情報] --> O
O --> P[実行計画]
P --> E[実行エンジン]
```

### 実務での注意
推定行数と実測行数の差を確認する。EXPLAIN ANALYZEは実際に処理を実行するため更新SQLなどには注意する。

### 参考仕様
- https://www.postgresql.org/docs/current/using-explain.html

## 33-001 MVCC

### 一言でいうと
Multi-Version Concurrency Control。複数のデータバージョンを用いる並行性制御。

### 仕組み
更新前後の行バージョンなどを保持し、トランザクションのスナップショットに応じた可視性を決める。読み取りと書き込みの競合を減らせる。

```mermaid
flowchart TD
R[行の旧バージョン] --> N[行の新バージョン]
A[先に開始した読取] --> R
B[新しいスナップショット] --> N
```

### 実務での注意
書き込み競合やロックがなくなるわけではない。長時間トランザクションにより古いバージョンの回収が遅れることがある。

### 参考仕様
- https://www.postgresql.org/docs/current/mvcc.html

## 34-001 ETag

### 一言でいうと
HTTPレスポンスの表現を識別し、条件付き要求に使うバリデータ。

### 仕組み
クライアントは保存済みETagをIf-None-Matchで送る。GETやHEADで条件が一致すればサーバーは304を返せる。強いETagはIf-Matchによる更新競合対策にも利用できる。

```mermaid
sequenceDiagram
participant C as Client
participant S as Server
C->>S: GET
S-->>C: 200 と ETag
C->>S: GET と If-None-Match
S-->>C: 304（変更なしの場合）
```

### 実務での注意
ETagは必ずしもコンテンツのハッシュではない。弱いETagと強いETagの比較条件を区別する。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc9110.html

## 34-002 Cache-Control

### 一言でいうと
HTTPキャッシュの保存や再利用の条件を伝えるヘッダー。

### 仕組み
max-ageは鮮度の期間、no-cacheは通常再利用前の検証、no-storeは保存の禁止を指示する。privateは共有キャッシュでの保存を制限し、s-maxageは共有キャッシュ向けの鮮度を指定する。

```mermaid
flowchart TD
R[HTTPレスポンス] --> S{保存可能か}
S -->|いいえ| N[保存しない]
S -->|はい| C[保存]
C --> F{再利用条件を満たすか}
F -->|はい| H[キャッシュ応答]
F -->|いいえ| V[再検証または取得]
```

### 実務での注意
no-cacheを保存禁止と混同しない。認証済み情報は共有範囲とキャッシュキーを慎重に設計する。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc9111.html

## 34-010 CDN

### 一言でいうと
Content Delivery Network。分散した配信拠点からコンテンツを提供する仕組み。

### 仕組み
利用者の要求を適切なエッジ拠点で処理し、キャッシュにない場合はオリジンサーバーなどから取得する。キャッシュ以外にもTLS終端やアクセス制御などを提供する製品がある。

```mermaid
flowchart LR
U[利用者] --> E[CDNエッジ]
E -->|Hit| U
E -->|Miss| O[オリジン]
O --> E
```

### 実務での注意
キャッシュキーとTTL、無効化を設計する。利用者ごとの情報が別ユーザーへ配信されないようにする。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc9111.html

## 34-011 Redis

### 一言でいうと
メモリを主なデータアクセス先とするデータ構造サーバー。

### 仕組み
文字列、ハッシュ、リスト、集合などのデータ構造を操作できる。TTLによる失効、Pub/Sub、永続化、レプリケーションなどの機能がある。

```mermaid
flowchart LR
A[アプリ] --> R[Redis]
R --> M[メモリ内データ構造]
R -.-> P[設定に応じ永続化]
A --> D[業務データの正本]
```

### 実務での注意
キャッシュとして使う場合は正本、失効、メモリ上限を定める。永続性やフェイルオーバー時の保証は設定に依存する。

### 参考仕様
- https://redis.io/docs/latest/

## 45-001 コンテナ

### 一言でいうと
アプリと依存環境をまとめ、隔離された実行環境で動かす仕組み。

### 仕組み
LinuxコンテナではNamespaceが資源の見え方を分離し、cgroupsが資源使用量を管理する。イメージを基に実行環境を作り、通常はホストのカーネルを共有する。

```mermaid
flowchart TD
K[ホストカーネル] --> A[コンテナA]
K --> B[コンテナB]
I[イメージ] --> A
I --> B
A --> V[Volume]
```

### 実務での注意
仮想マシンと隔離の仕組みが異なる。永続データは適切なVolumeなどへ保存し、特権実行や秘密情報のイメージ混入を避ける。

### 参考仕様
- https://docs.docker.com/get-started/docker-concepts/the-basics/what-is-a-container/

## 54-004 分散トレーシング

### 一言でいうと
複数のサービスをまたぐ処理を関連付けて追跡する技術。

### 仕組み
一連の処理をTraceとして扱い、個別の処理区間をSpanで表現する。Trace IDなどをHTTPヘッダー等で伝播して、サービス間の処理関係を復元する。

```mermaid
flowchart TD
A[API Span] --> B[DB Span]
A --> C[外部API Span]
C --> D[下流処理 Span]
A -.-> T[共通Trace ID]
B -.-> T
C -.-> T
D -.-> T
```

### 実務での注意
トレースIDと業務IDは別の概念。サンプリングで一部の処理が保存されない場合があり、属性に個人情報や秘密を含めない。

### 参考仕様
- https://www.w3.org/TR/trace-context/

## 54-005 OpenTelemetry

### 一言でいうと
テレメトリの生成・収集・転送などを標準化するオープンな仕組み。

### 仕組み
APIとSDKを用いてトレース、メトリクス、ログなどを生成し、ExporterやCollectorを通じて監視基盤へ転送できる。Collectorでは受信、加工、出力を構成する。

```mermaid
flowchart LR
A[アプリの計装] --> S[SDK]
S --> C[Collector]
C --> P[監視・分析バックエンド]
```

### 実務での注意
OpenTelemetryそのものが必ず監視データの保存・可視化まで行うわけではない。データ量、属性、サンプリング、機密情報を管理する。

### 参考仕様
- https://opentelemetry.io/docs/concepts/

## 54-006 SLI

### 一言でいうと
Service Level Indicator。サービス品質を定量的に表す指標。

### 仕組み
例えば有効な要求のうち成功した要求の割合や、一定時間内に応答した要求の割合を定義する。測定対象、成功条件、除外条件を明確にする。

```mermaid
flowchart LR
R[対象要求] --> D{品質条件を満たすか}
D -->|はい| G[良好なイベント数]
D -->|いいえ| B[不良なイベント数]
G --> S[SLIを計算]
B --> S
```

### 実務での注意
CPU使用率だけでは利用者の体験を直接表さないことがある。測定場所と分母を定義して、SLOと整合させる。

### 参考仕様
- https://sre.google/sre-book/service-level-objectives/

## 54-007 SLO

### 一言でいうと
Service Level Objective。SLIに対して定めるサービス品質の目標。

### 仕組み
例えば30日間の成功率99.9パーセントという目標を定める。許容される不良イベントの割合をエラーバジェットとして運用判断に利用できる。

```mermaid
flowchart LR
M[SLIの測定] --> C[SLOと比較]
C --> E[エラーバジェット消費を確認]
E --> A[改善・リリース判断]
```

### 実務での注意
SLAは契約上の合意でありSLOとは異なる。目標値は利用者の要求と実現費用に合わせ、目標未達時の対応を定める。

### 参考仕様
- https://sre.google/workbook/implementing-slos/
