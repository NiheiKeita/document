# 第7・8部 インフラと開発・運用 — 初稿

製品固有の実装と一般概念を区別する。図は概念モデル。個別用語の本文、設定の検証、参考資料との全項目照合は未完了。

## 42 OS・Linux

[具体例と個別用語を読む](../entries/42.md#基礎から順に理解する)

**中心用語：** ファイルディスクリプタ、システムコール、I/O多重化、epoll

### 仕組み

プロセスはファイルやソケットなどをファイルディスクリプタで参照する。システムコールを通じてカーネルの機能を利用する。ブロッキングI/Oでは要求が完了するまで呼び出しが待つことがあるが、ノンブロッキングI/Oでは直ちに結果や未完了を返せる。Linuxのepollは複数のディスクリプタの準備状態を監視する仕組みであり、ワーカーがI/O待ちの間に別の処理を進める設計に利用できる。

```mermaid
flowchart TD
A[アプリのワーカー] --> E[epollでイベント待ち]
S1[ソケットA] --> E
S2[ソケットB] --> E
S3[ソケットC] --> E
E -->|準備できたFD| P[対応する処理を再開]
P --> E
```

### 実務での注意

接続数の上限はアプリ設定だけでなくファイルディスクリプタ制限、メモリ、バックログにも依存する。CPU使用率が低くてもI/Oや他の資源がボトルネックになる。

### 参考資料

- https://man7.org/linux/man-pages/man7/epoll.7.html
- https://man7.org/linux/man-pages/man2/open.2.html

## 43 ネットワークインフラ

[具体例と個別用語を読む](../entries/43.md#基礎から順に理解する)

**中心用語：** VPC、サブネット、NAT Gateway、Security Group

### 仕組み

VPCなどの仮想ネットワークではアドレス範囲、サブネット、ルーティング、通信の許可条件を構成できる。パブリックとプライベートの区別はクラウドの実装によるが、一般にインターネットへの直接経路の有無などを指す。NAT Gatewayはプライベート側の外向き通信などに利用される。Security GroupはAWSなどでリソースへの通信を制御する機構。

```mermaid
flowchart LR
I[インターネット] --> L[公開ロードバランサー]
L --> A[プライベート側アプリ]
A --> D[DB]
A --> N[NAT Gateway]
N --> O[外部API]
```

### 実務での注意

プライベートサブネットへの配置だけで安全性を保証できるわけではない。到達経路、許可ポート、外向き通信、認証を確認する。NATなどの費用や可用性も設計に含める。

### 参考資料

- https://docs.aws.amazon.com/vpc/latest/userguide/what-is-amazon-vpc.html

## 44 負荷分散

[具体例と個別用語を読む](../entries/44.md#基礎から順に理解する)

**中心用語：** L4・L7ロードバランサー、Sticky Session、Connection Draining

### 仕組み

L4の負荷分散は主にトランスポート層の情報を扱い、L7はHTTPのホストやパスなどアプリケーション層の情報を利用できる。Round Robinは対象を順番に割り当てる考え方で、Least Connectionsは接続数を考慮する。Sticky Sessionは同じ利用者の要求を特定の対象へ寄せる。Connection Drainingは対象を外す際に進行中の通信を一定時間維持する考え方。

```mermaid
flowchart TD
C[クライアント] --> L[ロードバランサー]
L --> A[正常なアプリA]
L --> B[正常なアプリB]
L -.->|新規割当停止| D[終了予定のアプリC]
H[ヘルスチェック] --> L
```

### 実務での注意

接続数と負荷が比例するとは限らない。WebSocketのような長寿命接続では、新規接続だけでなく既存接続の終了と再接続を考える。ヘルスチェックは検出したい異常に合わせて設計する。

### 参考資料

- https://docs.aws.amazon.com/elasticloadbalancing/latest/userguide/what-is-load-balancing.html

## 45 コンテナ

[具体例と個別用語を読む](../entries/45.md#基礎から順に理解する)

**中心用語：** Namespace、cgroups、イメージレイヤー、マルチステージビルド

### 仕組み

Linuxコンテナは一般にホストカーネルを共有し、Namespaceで資源の見え方を分離し、cgroupsで資源使用量を管理する。コンテナイメージはファイルシステムのレイヤーと実行設定を持つ。マルチステージビルドではビルドに必要な工具と実行時に必要な成果物を分離できる。

```mermaid
flowchart TD
K[共有するLinuxカーネル] --> A[コンテナA: Namespaceとcgroups]
K --> B[コンテナB: Namespaceとcgroups]
I[イメージの読取専用レイヤー] --> A
I --> B
A --> V[永続Volume]
```

### 実務での注意

コンテナが仮想マシンと同等の境界を提供するとは限らない。不要な権限を与えず、秘密をイメージに含めない。PID 1のシグナル処理や永続データの保存先を確認する。

### 参考資料

- https://docs.docker.com/engine/storage/drivers/
- https://docs.kernel.org/admin-guide/cgroup-v2.html

## 46 Kubernetes

[具体例と個別用語を読む](../entries/46.md#基礎から順に理解する)

**中心用語：** Pod、Deployment、Service、Ingress、Probe

### 仕組み

PodはKubernetesで実行するコンテナ群の基本単位。Deploymentは希望するレプリカ数や更新をコントローラーによって維持する。Serviceは変化するPod群への安定したアクセス先を提供し、IngressやGateway APIは対応する実装を通じて外部からの通信を経路制御する。Readiness ProbeとLiveness Probeはそれぞれ通信受付の可否と再起動判断に使われる。

```mermaid
flowchart TD
U[外部利用者] --> G[IngressまたはGateway]
G --> S[Service]
S --> P1[ReadyなPod A]
S --> P2[ReadyなPod B]
D[Deployment] --> P1
D --> P2
D --> P3[起動中のPod C]
```

### 実務での注意

ReadinessとLivenessの失敗条件を同じにする必要はない。外部DBの一時障害で全Podを再起動すると障害が拡大することがある。RequestsとLimits、終了猶予、ローリング更新を合わせて調整する。

### 参考資料

- https://kubernetes.io/docs/concepts/
- https://kubernetes.io/docs/concepts/configuration/liveness-readiness-startup-probes/

## 47 クラウド

[具体例と個別用語を読む](../entries/47.md#基礎から順に理解する)

**中心用語：** サーバーレス、コールドスタート、IAM、IaC、FinOps

### 仕組み

サーバーレスはサーバー管理の一部をサービス提供者が担う運用モデルで、実際にサーバーが存在しないわけではない。実行環境の準備が必要な場合はコールドスタートによる遅延が生じうる。IAMは主体とリソースへのアクセス権を管理する。IaCは構成をコード化して再現・レビューしやすくする。FinOpsはクラウド支出を価値や利用量と結び付けて管理する取り組み。

```mermaid
flowchart LR
C[構成コード] --> P[差分計画とレビュー]
P --> A[適用]
A --> R[クラウド資源]
R --> M[監視・費用計測]
M --> C
```

### 実務での注意

固定費、従量課金、通信費、ログ保管費を含めて比較する。長期のアクセスキーより利用可能な短期資格情報を検討する。IaCの状態ファイルにも機密情報が含まれる可能性がある。

### 参考資料

- https://opentofu.org/docs/
- https://www.finops.org/framework/

## 48 可用性

[具体例と個別用語を読む](../entries/48.md#基礎から順に理解する)

**中心用語：** SPOF、RTO、RPO、マルチAZ、ディザスタリカバリ

### 仕組み

SPOFは停止するとサービス全体などに影響する単一障害点。冗長化は一部の障害に耐える構成だが、共通依存や同時障害は残る。RTOは復旧までの目標時間、RPOは許容するデータ喪失の時間的な目安。マルチAZやマルチリージョンは障害ドメインを分ける手段の一つである。

```mermaid
flowchart LR
A[主系] -->|複製| B[待機系]
A -->|定期保存| C[独立したバックアップ]
A -.->|障害| F[復旧判断]
F --> B
F --> C
```

### 実務での注意

バックアップを取得するだけで復旧要件を満たすとは限らない。実際に復元し、依存サービスとデータ整合性を確認する。マルチリージョンでも論理的な誤削除が複製される場合がある。

### 参考資料

- https://docs.aws.amazon.com/wellarchitected/latest/reliability-pillar/rel_planning_for_recovery.html

## 49 Git

[具体例と個別用語を読む](../entries/49.md#基礎から順に理解する)

**中心用語：** Rebase、Cherry-pick、Reflog、Bisect、Worktree

### 仕組み

Gitはコミットと親コミットなどの関係から履歴を構成する。Rebaseは一連の変更を別の土台に適用し直すため、一般に新しいコミットIDになる。Cherry-pickは指定したコミットの変更を取り込む。Reflogはローカル参照の移動履歴、Bisectはテスト結果を利用して問題を導入した候補を絞る機能である。Worktreeは複数の作業ディレクトリを利用できる仕組み。

```mermaid
flowchart LR
A[共通祖先] --> B[mainの変更]
A --> C[featureの変更]
B --> D[Rebase後のfeature変更]
C -.->|変更を適用し直す| D
```

### 実務での注意

共有ブランチの履歴を無断で書き換えない。RebaseとMergeの選択はチームの履歴管理方針に合わせる。Reflogは永久保存ではなく、未追跡ファイルのすべてを復元できるわけではない。

### 参考資料

- https://git-scm.com/docs/git-rebase
- https://git-scm.com/docs/git-bisect

## 50 ビルド・パッケージ管理

[具体例と個別用語を読む](../entries/50.md#基礎から順に理解する)

**中心用語：** Transpile、Bundle、Tree Shaking、Source Map、Lockfile

### 仕組み

Transpileはコードを別の構文などに変換し、Bundlingは依存モジュールを配信可能な成果物にまとめる。Tree Shakingは静的に解析できる未使用コードの除去などを目的とする。Source Mapは生成コードと元コードの対応を表す。Lockfileは依存解決の結果を記録し、環境間の再現性を高める。

```mermaid
flowchart LR
S[ソースと依存] --> T[構文・型変換]
T --> B[依存グラフとBundle]
B --> O[最適化とChunk生成]
O --> F[配信成果物]
O --> M[Source Map]
```

### 実務での注意

Polyfillは不足する実行時機能の補完であり、構文変換とは別。副作用を持つモジュールを不用意に削除しない。Lockfileとツールのバージョン、ビルド設定を管理する。公開Source Mapに内部情報が含まれていないか確認する。

### 参考資料

- https://webpack.js.org/guides/tree-shaking/
- https://tc39.es/ecma426/

## 51 CI/CD・デプロイ

[具体例と個別用語を読む](../entries/51.md#基礎から順に理解する)

**中心用語：** Blue-Green、カナリア、ローリング更新、Feature Flag

### 仕組み

CIは変更を頻繁に統合し自動検証する取り組み。Continuous Deliveryは変更をリリース可能な状態に保つ考え方で、Continuous Deploymentでは自動で本番へ反映する運用も含まれる。Blue-Greenは新旧環境の切替、カナリアは小さな割合などで新バージョンを検証しながら拡大、ローリング更新は実行単位を順に更新する方式。Feature Flagは機能公開をデプロイから分離できる。

```mermaid
flowchart TD
C[コミット] --> T[テスト]
T --> A[不変な成果物]
A --> V[少量の本番トラフィック]
V --> D{指標が正常か}
D -->|正常| P[段階的に拡大]
D -->|異常| R[停止・切り戻し]
```

### 実務での注意

ロールバック時に旧アプリが新DBスキーマと互換であるか確認する。Expand and Contractは変更を追加・移行・削除に分ける考え方。監視指標と停止条件を先に定める。

### 参考資料

- https://sre.google/workbook/canarying-releases/

## 52 テスト

[具体例と個別用語を読む](../entries/52.md#基礎から順に理解する)

**中心用語：** テストピラミッド、Contract Testing、Test Double、Flaky Test

### 仕組み

テストピラミッドは小さく高速なテストと、統合・E2Eなどの広範囲なテストの配分を考える指針。Test Doubleは本物の依存を置き換える総称で、Stubは応答を用意し、Mockは期待する相互作用などを検証する使われ方がある。Contract Testingはサービス間などの契約を検証する。Flaky Testは同じ条件でも結果が安定しないテスト。

```mermaid
flowchart TD
E[E2E: 主要な利用経路] --> I[統合・契約テスト]
I --> U[単体: 多数の小さな振る舞い]
Q[品質リスク] -.-> E
Q -.-> I
Q -.-> U
```

### 実務での注意

テストの個数やカバレッジだけを目的にしない。時刻、乱数、外部I/O、並行実行などの影響を制御する。E2Eではユーザーにとって重要な流れを、契約テストでは境界の互換性を検証する。

### 参考資料

- https://martinfowler.com/articles/practical-test-pyramid.html
- https://docs.pact.io/

## 53 品質管理

[具体例と個別用語を読む](../entries/53.md#基礎から順に理解する)

**中心用語：** 静的解析、コードスメル、凝集度・結合度、品質ゲート

### 仕組み

静的解析はプログラムを実行せずに構造や規則違反などを分析する。Lintはコードの問題や規則違反を検出し、Formatterは表記の統一を支援する。コードスメルは設計上の問題の兆候であり、必ずしも欠陥ではない。循環的複雑度やカバレッジは品質を考えるための指標だが、単独で品質を表さない。

```mermaid
flowchart TD
C[コード変更] --> L[Lintと静的解析]
L --> T[自動テスト]
T --> R[人によるレビュー]
R --> G{品質条件を満たすか}
G -->|満たす| M[統合]
G -->|不足| C
```

### 実務での注意

レビューでは正しさ、認可、変更の影響、異常系、テスト可能性などを確認する。測定値を改善しても実際の利用者の問題を解決しない場合があるため、指標と目的を結び付ける。

### 参考資料

- https://docs.sonarsource.com/sonarqube-server/user-guide/code-metrics/metrics-definition

## 54 監視・オブザーバビリティ

[具体例と個別用語を読む](../entries/54.md#基礎から順に理解する)

**中心用語：** MELT、APM、分散トレーシング、OpenTelemetry、SLI・SLO

### 仕組み

オブザーバビリティはシステムの出力から内部の状態を理解するための考え方。メトリクスは集計された数値、ログは個別の記録、トレースはリクエストに関連する処理の経路、イベントは状態の変化などを表す。分散トレースではTrace IDで関連するSpanを結び付ける。OpenTelemetryはテレメトリの生成・収集・転送などの標準化を支える。SLIはサービス水準の指標、SLOはその目標、SLAは合意内容。

```mermaid
flowchart LR
B[ブラウザ] --> A[API: Span A]
A --> D[DB: Span B]
A --> X[別サービス: Span C]
A -.-> C[Collector]
D -.-> C
X -.-> C
C --> O[監視基盤: Trace IDで関連付け]
```

### 実務での注意

平均値だけでは遅い要求を見落とすため分布やp95なども見る。ユーザーへの影響とエラーバジェットに基づくアラート設計を行う。高カーディナリティの属性は監視費用に影響し、個人情報を含めないようにする。

### 参考資料

- https://opentelemetry.io/docs/concepts/
- https://sre.google/sre-book/service-level-objectives/
