# 必須用語の個別原稿：バックエンド

レビュー前の初稿。図は概念モデル。

## 25-001 Nginx

### 一言でいうと
イベント駆動型のWebサーバー・リバースプロキシ。

### 仕組み
マスタープロセスが設定やワーカーを管理し、ワーカーはイベント通知を使って複数の接続を処理する。静的ファイルは直接返し、動的処理はHTTPやFastCGIなどで上流へ渡せる。

```mermaid
flowchart LR
C[クライアント] --> W[Nginxワーカー]
W --> F[静的ファイル]
W --> U[上流アプリ]
M[マスター] --> W
```

### 実務での注意
Nginxの接続数と上流アプリの同時実行数は異なる。上流タイムアウト、バッファリング、接続数制限を一緒に調べる。

### 参考仕様
- https://nginx.org/en/docs/

## 25-002 Apache

### 一言でいうと
複数のMPMを選択できるWebサーバー。

### 仕組み
preforkは主に子プロセス単位、workerは子プロセス内の複数スレッド、eventはKeep-Alive待機などを効率的に扱う仕組みを持つ。選択したMPMとモジュールによって挙動が変わる。

```mermaid
flowchart TD
M[Apache親プロセス] --> P[子プロセスA]
M --> Q[子プロセスB]
P --> T1[worker MPMのスレッド1]
P --> T2[worker MPMのスレッド2]
Q --> T3[スレッド群]
```

### 実務での注意
Apacheは常に1接続1プロセスだと説明しない。PHPをmod_phpで実行する構成とFastCGIで外部プロセスに渡す構成も区別する。

### 参考仕様
- https://httpd.apache.org/docs/2.4/mpm.html

## 25-003 PHP-FPM

### 一言でいうと
FastCGI経由のPHP実行要求を受けるプロセス群の管理機構。

### 仕組み
Webサーバーがソケットを通してFastCGI要求を送る。FPMはプール内の子プロセスでPHPを実行して結果を返す。子プロセスの管理方式にはstatic、dynamic、ondemandがある。

```mermaid
flowchart LR
N[Webサーバー] -->|FastCGI| S[待受ソケット]
S --> P1[FPM子プロセス1]
S --> P2[FPM子プロセス2]
P1 --> D[DB]
P2 --> D
```

### 実務での注意
pm.max_childrenは同時実行できるPHP要求数に関係する。待ち行列、メモリ、DB接続数を合わせて計測する。

### 参考仕様
- https://www.php.net/manual/en/install.fpm.php

## 25-006 リバースプロキシ

### 一言でいうと
クライアントの前面で要求を受け、上流サーバーへ中継する仕組み。

### 仕組み
接続先をクライアントから隠し、ルーティング、TLS終端、負荷分散、キャッシュなどを行う場合がある。フォワードプロキシとは代理する側の立場が異なる。

```mermaid
flowchart LR
C[クライアント] --> R[Reverse Proxy]
R --> A[アプリA]
R --> B[アプリB]
```

### 実務での注意
転送ヘッダーを無条件に信頼しない。信頼できるプロキシの範囲を設定し、元のホスト・スキーム・IPの扱いを確認する。

### 参考仕様
- https://nginx.org/en/docs/http/ngx_http_proxy_module.html

## 26-001 REST

### 一言でいうと
分散ハイパーメディアシステムのためのアーキテクチャスタイル。

### 仕組み
クライアント・サーバー、ステートレス、キャッシュ、統一インターフェースなどの制約を持つ。HTTP APIではリソースの表現とHTTPの意味論を活用する設計が一般的。

```mermaid
flowchart LR
C[Client] -->|GET /orders/123| R[リソース]
R -->|表現| C
C -->|PATCH /orders/123| R
```

### 実務での注意
JSONを返すHTTP APIがすべてRESTの制約を満たすわけではない。GETの安全性、更新の意味、エラー表現などを整える。

### 参考仕様
- https://ics.uci.edu/~fielding/pubs/dissertation/rest_arch_style.htm

## 26-002 GraphQL

### 一言でいうと
型付きスキーマを基に、クライアントが取得するフィールドなどを指定するクエリ言語と実行仕様。

### 仕組み
サーバーはクエリをスキーマに対して検証し、フィールドに対応する処理から結果を組み立てる。MutationやSubscriptionも定義できる。

```mermaid
flowchart LR
Q[Queryと選択フィールド] --> V[スキーマ検証]
V --> R[Resolver]
R --> D[DB・外部API]
D --> R
R --> O[要求した構造の応答]
```

### 実務での注意
リゾルバでN+1が起きることがある。フィールド単位の認可、クエリ深さ・コスト制限、部分エラーの処理を設計する。

### 参考仕様
- https://spec.graphql.org/

## 26-003 gRPC

### 一言でいうと
サービスとメソッドの契約に基づくRPCフレームワーク。

### 仕組み
一般的な構成では.protoでサービスとメッセージを定義し、クライアント・サーバーのコードを生成する。HTTP/2を利用し、単一応答やストリーミングなどに対応する。

```mermaid
flowchart LR
P[proto契約] --> C[クライアントスタブ]
P --> S[サーバー実装]
C <-->|RPC通信| S
```

### 実務での注意
ブラウザからの直接利用には制約があり、gRPC-Webなどを検討する。期限、ステータス、スキーマの後方互換性を設計する。

### 参考仕様
- https://grpc.io/docs/what-is-grpc/introduction/

## 26-004 Webhook

### 一言でいうと
イベント発生を契機として登録済みの受信先へHTTP通知を送る方式。

### 仕組み
イベント発生元は受信側へイベントデータと識別子などを送る。失敗時に再送する実装も多い。受信側は署名等で送信元と内容を確認し、業務処理を行う。

```mermaid
sequenceDiagram
participant P as Provider
participant R as Receiver
participant Q as Queue
P->>R: イベント通知と署名
R->>R: 検証・重複確認
R->>Q: 永続的に処理を登録
R-->>P: 受付応答
```

### 実務での注意
配信順序や一回限りの配信を前提にしない。イベントIDによる重複排除、署名検証、短時間の応答、後続処理の分離を検討する。

### 参考仕様
- https://docs.github.com/en/webhooks/using-webhooks/validating-webhook-deliveries

## 27-001 ジョブキュー

### 一言でいうと
時間のかかる処理などを要求処理から分離し、後でワーカーに実行させる仕組み。

### 仕組み
Producerがジョブを登録し、Workerが取得して実行する。成功時のACK、失敗時の再試行、隔離などの方式はブローカーや実装によって異なる。

```mermaid
flowchart LR
A[API] --> Q[永続キュー]
A --> B[受付応答]
Q --> W[Worker]
W --> D[処理結果]
W -.-> L[再試行・隔離]
```

### 実務での注意
HTTPが成功してもジョブ実行が完了したとは限らない。業務状態とキュー登録の整合性、再実行時の冪等性、キュー滞留を考える。

### 参考仕様
- https://www.rabbitmq.com/docs/confirms

## 27-003 冪等性

### 一言でいうと
同じ操作を繰り返しても意図した効果が一回の場合と同じである性質。

### 仕組み
HTTPメソッドの冪等性と業務処理の重複防止は区別する。決済などの作成要求ではIdempotency Keyと要求の対応を永続化し、同一操作の再試行で二重実行しない設計がある。

```mermaid
flowchart TD
R[要求と操作キー] --> K{キーを原子的に確保できるか}
K -->|初回| P[処理と結果保存]
K -->|既存| C[内容と処理状態を確認]
C --> O[既存結果・処理中などを返す]
P --> O
```

### 実務での注意
キーの有効範囲・保存期間・同一キーで内容が変わった場合を定義する。並行要求は原子的な一意制約などで処理する。応答内容まで同じになることが定義上必須とは限らない。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc9110.html
