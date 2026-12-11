# 第5・6部 データ管理とシステム設計 — 初稿

個別用語への展開と出典の詳細照合は今後の作業。図は理解を助ける概念モデルであり、製品の実装を保証しない。

## 31 リレーショナルデータベース

[具体例と個別用語を読む](../entries/31.md#基礎から順に理解する)

**中心用語：** N+1、インデックス、実行計画、コネクションプール

### 仕組み

N+1問題は一覧取得に続き、各要素の関連データを個別に問い合わせることでSQL実行回数が増える問題である。JOINや一括取得などで改善できるが、取得量が大きくなる場合もある。B+Tree系のインデックスは整列したキーを利用して探索を絞る。複合インデックスの列順は検索条件やソートに影響し、最適なアクセス方法はクエリオプティマイザが統計情報などに基づいて選ぶ。

```mermaid
flowchart LR
A[一覧を取得] --> B[関連行1を取得]
A --> C[関連行2を取得]
A --> D[関連行Nを取得]
E[改善: 一覧取得] --> F[関連行を一括取得]
F --> G[アプリで関連付け]
```

### 実務での注意

EXPLAINなどで推定計画と実測を確認する。インデックスは更新コストと容量を増やすため闇雲に追加しない。コネクションプールはDB全体の最大接続数とアプリのインスタンス数を踏まえて調整する。

### 参考資料

- https://www.postgresql.org/docs/current/using-explain.html
- https://www.postgresql.org/docs/current/indexes.html

## 32 NoSQL

[具体例と個別用語を読む](../entries/32.md#基礎から順に理解する)

**中心用語：** ドキュメントDB、KVS、グラフDB、LSM Tree

### 仕組み

NoSQLは複数のデータモデルを含む総称であり、整合性やトランザクションの性質は製品によって異なる。ドキュメントDBでは読み取りパターンに合わせてデータを埋め込むことができる。KVSはキーで値を参照する。グラフDBは関係の探索を表現しやすい。LSM Tree系ではメモリ上の更新をディスク上の整列したデータに反映し、Compactionで整理する。

```mermaid
flowchart LR
W[書き込み] --> M[メモリ上の構造]
M --> S1[SSTable 1]
M --> S2[SSTable 2]
S1 --> C[Compaction]
S2 --> C
C --> S3[統合されたSSTable]
```

### 実務での注意

RDBを使わない理由をアクセスパターンと運用要件から説明できるようにする。パーティションキーの偏りやデータ重複に伴う更新コストも考慮する。

### 参考資料

- https://github.com/facebook/rocksdb/wiki/RocksDB-Basics

## 33 DB内部・運用

[具体例と個別用語を読む](../entries/33.md#基礎から順に理解する)

**中心用語：** MVCC、WAL、分離レベル、レプリケーション

### 仕組み

MVCCでは複数の行バージョンなどを利用し、トランザクションに応じたデータの見え方を実現する。WALはデータページの永続化に先立って変更記録を確実に保存する方式。分離レベルは並行トランザクションで許される観測結果を規定するが、具体的な実装は製品で異なる。レプリケーションはデータを別のノードにも反映する仕組みで、非同期方式では遅延が生じる。

```mermaid
flowchart LR
A[更新要求] --> P[Primary]
P --> W[変更ログ]
W --> D[データページ]
W -->|非同期の例| R[Read Replica]
C[読み取り要求] --> R
```

### 実務での注意

更新直後の読み取りをレプリカに送ると古い値が返ることがある。長時間トランザクションによる古いバージョンの保持にも注意する。バックアップは復元試験まで行う。

### 参考資料

- https://www.postgresql.org/docs/current/mvcc.html
- https://www.postgresql.org/docs/current/wal-intro.html

## 34 キャッシュ

[具体例と個別用語を読む](../entries/34.md#基礎から順に理解する)

**中心用語：** ETag、Cache-Control、CDN、Redis、Cache Aside

### 仕組み

HTTPキャッシュは保存可能性と鮮度などに基づき応答の再利用を判断する。ETagは表現のバリデータであり、If-None-Matchによる条件付き要求では変更がない場合に304を返せる。CDNは利用者に近い配信拠点でコンテンツを提供する。Cache Asideではアプリがキャッシュミス時に正本からデータを取得し保存する。Redisはキャッシュ用途にも利用できるデータストアだが、キャッシュ戦略そのものではない。

```mermaid
flowchart TD
A[アプリ] --> C{キャッシュにあるか}
C -->|Hit| R[キャッシュから返す]
C -->|Miss| D[DBから取得]
D --> S[キャッシュへ保存]
S --> R
```

### 実務での注意

no-cacheは再利用前の検証を要求する指示で、no-storeとは意味が異なる。認証済みデータのキャッシュキーと共有範囲に注意する。同時ミスで正本への負荷が集中するキャッシュスタンピードを防ぐ。

### 参考資料

- https://www.rfc-editor.org/rfc/rfc9111.html
- https://redis.io/docs/latest/

## 35 データ整合性・同期

[具体例と個別用語を読む](../entries/35.md#基礎から順に理解する)

**中心用語：** 楽観的ロック、悲観的ロック、結果整合性、CRDT

### 仕組み

楽観的ロックでは読み取ったバージョンなどを更新条件に含め、競合を検出する。悲観的ロックでは更新対象などを先にロックする。結果整合性は更新が止まり必要な通信ができればレプリカなどが最終的に同じ状態へ収束する性質を指す。CRDTは一定の条件の下で独立した更新を統合し、収束を実現するためのデータ型である。

```mermaid
sequenceDiagram
participant A as 利用者A
participant B as 利用者B
participant D as DB
A->>D: version 1を読む
B->>D: version 1を読む
A->>D: version 1を条件に更新
D-->>A: 成功・version 2
B->>D: version 1を条件に更新
D-->>B: 競合・再取得が必要
```

### 実務での注意

予約や在庫は更新件数、DB制約、トランザクションを確認して競合時の応答を設計する。クライアントの画面表示が最新でも更新の成功は保証されない。

### 参考資料

- https://www.postgresql.org/docs/current/explicit-locking.html
- https://www.rfc-editor.org/rfc/rfc9110.html

## 36 データ処理・形式

[具体例と個別用語を読む](../entries/36.md#基礎から順に理解する)

**中心用語：** ETL、ELT、ストリーム処理、スキーマ進化

### 仕組み

ETLは抽出・変換・ロードの順でデータを運ぶ方式で、ELTはロード先で変換する。バッチ処理はある範囲のデータをまとめて処理し、ストリーム処理は継続するイベントを扱う。イベント発生時刻と処理時刻が異なると遅延到着の扱いが必要になる。JSON SchemaはJSON文書の構造等の検証に利用できる。

```mermaid
flowchart LR
S[データ源] --> E[抽出]
E --> T[変換・検証]
T --> L[保存]
L --> A[分析・検索]
T --> Q[検証失敗を隔離]
```

### 実務での注意

再実行時の重複、スキーマ変更、入力の欠落を考慮する。処理件数や失敗件数を計測し、元データと結果を照合できるようにする。

### 参考資料

- https://json-schema.org/specification
- https://beam.apache.org/documentation/basics/

## 37 ソフトウェア設計

[具体例と個別用語を読む](../entries/37.md#基礎から順に理解する)

**中心用語：** SOLID、DI、DDD、Clean Architecture

### 仕組み

設計の目的は変更時の影響を小さくし、業務ルールを正しく表現しやすくすることにある。DIは必要な依存オブジェクトを外から渡す手法。DDDでは業務のモデルと言葉を特定の境界で整合させる。Clean Architectureなどは業務ロジックが外部技術の詳細に直接依存しないようにする考え方を提供する。

```mermaid
flowchart LR
W[HTTPなどの外部入口] --> U[ユースケース]
U --> D[ドメインモデル]
U --> I[永続化の抽象]
P[DBアダプタ] -->|実装| I
P --> B[DB]
```

### 実務での注意

抽象化の数を品質指標にしない。実際の変更理由やテスト容易性から境界を決める。小さなCRUDに過剰な階層を強制しない。設計判断はADRに残す。

### 参考資料

- https://martinfowler.com/bliki/BoundedContext.html

## 38 設計パターン

[具体例と個別用語を読む](../entries/38.md#基礎から順に理解する)

**中心用語：** Repository、Strategy、Adapter、Unit of Work

### 仕組み

設計パターンは繰り返し現れる設計上の問題を整理したもの。Repositoryはドメイン側から永続化されたオブジェクトへのアクセスを抽象化する。Strategyは交換可能な振る舞い、Adapterは異なるインターフェース間の変換を扱う。Unit of Workは一連の変更をまとめて永続化する責務を持つことがある。

```mermaid
flowchart TD
U[ユースケース] --> I[Repository Interface]
M[DB Repository] -->|実装| I
F[Fake Repository] -->|実装| I
M --> D[実際のDB]
```

### 実務での注意

名前を付けることより責務と依存関係が重要。ORMが既に同様の責務を担う場合は抽象化の追加が本当に必要か検討する。

### 参考資料

- https://martinfowler.com/eaaCatalog/repository.html
- https://martinfowler.com/eaaCatalog/unitOfWork.html

## 39 システムアーキテクチャ

[具体例と個別用語を読む](../entries/39.md#基礎から順に理解する)

**中心用語：** モノリス、マイクロサービス、CQRS、Event Sourcing

### 仕組み

モノリスは主に一つのデプロイ単位で構成されるアプリケーション。モジュラーモノリスはその内部境界を明示する。マイクロサービスでは独立したデプロイやデータ所有を重視する設計がよく用いられる。CQRSは更新と読み取りのモデルを分ける考え方であり、Event Sourcingは状態の変化をイベント列として保持する方式。両者は同義ではない。

```mermaid
flowchart TD
M[モジュラーモノリス] --> A[注文モジュール]
M --> B[在庫モジュール]
M --> C[決済モジュール]
X[独立サービス構成] --> O[注文サービス]
X --> I[在庫サービス]
X --> P[決済サービス]
O -->|APIまたはイベント| I
O -->|APIまたはイベント| P
```

### 実務での注意

マイクロサービスはネットワーク障害、契約変更、監視、分散データ整合性などの複雑さを伴う。チーム規模と業務境界に合わせ、単一デプロイで十分か先に検討する。

### 参考資料

- https://martinfowler.com/articles/microservices.html
- https://martinfowler.com/bliki/CQRS.html

## 40 分散システム

[具体例と個別用語を読む](../entries/40.md#基礎から順に理解する)

**中心用語：** CAP、分散ロック、Transactional Outbox、クォーラム

### 仕組み

CAP定理の議論ではネットワーク分断が発生した条件下における一貫性と可用性の両立の限界を扱う。分散ロックは複数ノード間の調整に利用されるが、期限切れ後に古い所有者が処理する可能性を考慮する必要がある。Transactional Outboxでは業務データと配信予定イベントを同じDBトランザクションに記録し、後続処理で配信する。

```mermaid
flowchart TD
A[業務処理] --> T[同一DBトランザクション]
T --> D[業務データ]
T --> O[Outboxレコード]
O --> P[配信ワーカー]
P --> Q[ブローカー]
Q --> C[冪等な受信処理]
```

### 実務での注意

DB更新とメッセージ送信を個別に成功させるだけでは両者の不整合が残る。Outboxでも重複配信を考慮する。分散ロックでは必要に応じてfencing tokenを下流で検証する。

### 参考資料

- https://microservices.io/patterns/data/transactional-outbox.html

## 41 障害対策

[具体例と個別用語を読む](../entries/41.md#基礎から順に理解する)

**中心用語：** タイムアウト、指数バックオフ、サーキットブレーカー、Bulkhead

### 仕組み

タイムアウトは待ち時間に上限を設定する。リトライは一時的障害の回復に役立つが、過負荷時には追加の負荷になる。指数バックオフとジッターは再試行間隔を広げ、集中を緩和する。サーキットブレーカーは障害状況に応じて呼び出しを一時的に拒否し、回復を確認する。Bulkheadは資源の枯渇が他の処理へ波及しにくいように分離する。

```mermaid
stateDiagram-v2
[*] --> Closed
Closed --> Open: 失敗率などが閾値超過
Open --> HalfOpen: 待機期間終了
HalfOpen --> Closed: 試行が成功
HalfOpen --> Open: 試行が失敗
```

### 実務での注意

多段のリトライで呼び出し数が乗算的に増えないようにする。全体の期限を意識し、再試行対象を限定する。処理結果が不明な状態変更は冪等性なしで再実行しない。

### 参考資料

- https://sre.google/sre-book/addressing-cascading-failures/
- https://aws.amazon.com/builders-library/timeouts-retries-and-backoff-with-jitter/
