# 第16章 PWA：個別初稿

関連用語で図を共有。出典照合・対応環境確認・描画検証は未完了。

## 16-001 PWA

**仕組み：** PWAはWeb技術を用いてインストールやオフライン利用などアプリらしい体験を提供する考え方。

**実務上の注意：** 機能やインストール条件はOS・ブラウザによって異なる。すべてのPWAが完全にオフラインで動くわけではない。

## 16-002 Web App Manifest

**仕組み：** Web App Manifestはアプリ名、アイコン、起動URL、表示形式などのメタデータを記述するJSON文書。

**実務上の注意：** manifestだけでオフライン動作やインストールが保証されるわけではない。

## 16-003 App Shell

**仕組み：** App Shellは画面の基本構造や共通資源を先に用意し、内容を後から取得する構成。

**実務上の注意：** 殻だけ表示しても利用可能とは限らない。初期データ、エラー、更新との整合性を考慮する。

## 16-004 オフラインファースト

**仕組み：** オフラインファーストは通信断を例外ではなく設計条件として扱い、ローカルでの利用と後からの同期を重視する設計。

**実務上の注意：** 業務上オフラインで確定できない操作を区別し、保留中であることを明示する。

## 16-005 Background Sync

**仕組み：** Background Syncは対応するブラウザでService Workerに後続の同期処理を実行する機会を要求する仕組み。

**実務上の注意：** 必ず指定時刻に実行されるわけではない。永続キューと再試行・重複防止を用意する。

## 16-006 Periodic Background Sync

**仕組み：** Periodic Background Syncは対応環境で定期的なバックグラウンド同期の機会を要求する機能。

**実務上の注意：** 実行間隔はブラウザの判断などに依存する。正確な定期ジョブにはサーバー側の仕組みを使う。

## 16-007 Cache First

**仕組み：** Cache Firstはキャッシュに一致する応答があれば優先して返し、なければネットワークを利用する戦略。

**実務上の注意：** バージョン付き静的資源などに適する。個人別データや頻繁に更新される内容には鮮度・分離を考慮する。

## 16-008 Network First

**仕組み：** Network Firstはネットワーク取得を優先し、失敗などの場合にキャッシュへ切り替える戦略。

**実務上の注意：** タイムアウトやHTTPエラーの扱いを設計する。機密データのキャッシュには注意する。

## 16-009 Network Only

**仕組み：** Network Onlyは対象要求をネットワークから取得する戦略。

**実務上の注意：** Service WorkerのCache APIを使わなくてもHTTPキャッシュが働く場合がある。通信断時のUIを用意する。

## 16-010 Cache Only

**仕組み：** Cache Onlyは事前保存済みの応答などをキャッシュから取得する戦略。

**実務上の注意：** 未保存、バージョン不一致、削除済みの場合の代替処理を設計する。

## 16-011 Stale While Revalidate

**仕組み：** Stale While Revalidateはキャッシュされた応答を先に利用しつつ、裏で新しい応答を取得する戦略。

**実務上の注意：** HTTPの同名キャッシュ制御拡張とアプリ実装を区別する。更新結果を現在の表示へ反映するかも設計する。

## 16-012 Service Worker Lifecycle

**仕組み：** Service Worker Lifecycleは登録、インストール、待機、アクティブ化などの状態遷移を指す。

**実務上の注意：** 登録成功と現在のページが制御下にあることは別。イベントの寿命と更新時の整合性を理解する。

## 16-013 Service Worker更新

**仕組み：** Service Worker更新は登録済みのスクリプト等の変更を検出し、新しいWorkerをインストール・有効化する処理。

**実務上の注意：** 古いページと新しいキャッシュが混在する場合がある。資源の互換性と更新通知を設計する。

## 16-014 Installability

**仕組み：** InstallabilityはWebアプリがOSやブラウザからインストール可能と判断される条件を指す。

**実務上の注意：** 条件は実装によって異なるため固定のチェック項目だけを信頼しない。非対応環境でもWebサイトとして利用できるようにする。

## 16-015 Offline Fallback

**仕組み：** Offline Fallbackは通信できない場合などに代替ページや保存済みデータを返す設計。

**実務上の注意：** すべての要求に同じHTMLを返すとAPI等が壊れる。要求の種類とエラーを区別する。

## 16-016 Web App Manifest Scope

**仕組み：** Web App Manifest ScopeはインストールされたWebアプリのナビゲーション上の対象範囲を示す設定。

**実務上の注意：** Service Workerが制御する範囲とは独立している。起動URLや外部リンクとの関係を確認する。

## 16-017 Service Worker Scope

**仕組み：** Service Worker Scopeは登録されたWorkerが制御対象としうるクライアントのURL範囲。

**実務上の注意：** 既定の範囲はスクリプトの位置などに関係し、Service-Worker-Allowedで許容範囲を変更できる場合がある。

## 16-018 Service Worker Registration

**仕組み：** Service Worker RegistrationはWorkerのスクリプトとスコープなどを登録し管理する仕組み。

**実務上の注意：** セキュアコンテキスト等の条件を満たす必要がある。登録失敗を監視し、複数の登録との競合を確認する。

## 16-019 Service Worker Skip Waiting

**仕組み：** Service Worker Skip Waitingは新しいWorkerが待機段階を省略してアクティブ化へ進むよう要求する機能。

**実務上の注意：** 開いているページと新しいWorkerの互換性がなければ破損する。無条件適用せず更新方針を決める。

## 16-020 Clients Claim

**仕組み：** Clients ClaimはアクティブなWorkerがスコープ内の制御対象となりうるクライアントを取得する機能。

**実務上の注意：** 現在のページの通信経路が途中から変わりうる。初回読み込み時と既存ページの動作を確認する。

## 16-021 Push Subscription

**仕組み：** Push SubscriptionはPush Service経由で通知を受け取る購読を表す情報。エンドポイントや暗号化用の鍵などを持つ。

**実務上の注意：** 失効・再購読・利用者との対応を管理する。購読情報の不要な公開を避ける。

## 16-022 VAPID

**仕組み：** VAPIDはWeb Pushでアプリケーションサーバーの識別や署名による認証に関わる仕組み。

**実務上の注意：** プッシュ本文の暗号化とは別。秘密鍵の管理と既存購読への鍵変更の影響を確認する。

## 16-023 Web Push暗号化

**仕組み：** Web Push暗号化はアプリケーションサーバーから購読先へ送るメッセージ内容を対応する方式で暗号化する仕組み。

**実務上の注意：** Push Serviceから見える配送メタデータまで隠すわけではない。独自実装より検証済みのライブラリを利用する。

## 16-024 オフライン時の競合解決

**仕組み：** オフライン時の競合解決はローカル更新とサーバー上の変更が衝突した際に整合する結果を決める処理。

**実務上の注意：** 更新順、バージョン、業務ルール、利用者への確認を設計する。最後の書き込み優先が常に安全とは限らない。

## 関連図解

### Service Workerの状態遷移

```mermaid
flowchart LR
R[登録] --> I[installing]
I --> W[waiting]
W --> A[activating]
A --> C[activated]
I -.-> E[失敗などでredundant]
```

### キャッシュ戦略

```mermaid
flowchart TD
R[要求] --> S{採用した戦略}
S --> C[Cache First: 保存済みを優先]
S --> N[Network First: 通信を優先]
S --> W[Stale While Revalidate: 保存済み応答と裏の更新]
```

### オフライン同期

```mermaid
flowchart LR
U[利用者の操作] --> Q[永続的な保留キュー]
Q --> N[通信回復後に送信]
N --> S[サーバーで検証・重複防止]
S --> R[確定結果を反映]
```

### Pushの配送

```mermaid
flowchart LR
A[アプリサーバー] -->|暗号化したメッセージ| P[Push Service]
P --> W[Service Worker]
W --> N[必要に応じ通知を表示]
```

## 参考資料（確認候補）

- https://www.w3.org/TR/appmanifest/
- https://w3c.github.io/ServiceWorker/
- https://wicg.github.io/background-sync/spec/
- https://wicg.github.io/periodic-background-sync/
- https://www.w3.org/TR/push-api/
- https://www.rfc-editor.org/rfc/rfc8292.html
- https://www.rfc-editor.org/rfc/rfc8291.html
- https://www.rfc-editor.org/rfc/rfc5861.html
