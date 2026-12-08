# Webエンジニアの技術図鑑 300（仮題）

基本情報のその先へ。Web開発の現場で出会う技術と仕組み。

## 企画

- 対象：新人〜中堅Webエンジニア。
- 基本情報技術者試験の基礎説明は原則省略し、実務上の挙動、内部構造、設計判断に焦点を当てる。
- 言語・フレームワーク固有の使い方より、長く使える知識を優先する。
- 図解中心の用語集と教科書の中間。どこからでも読める構成。
- 300用語を目標とするが、重複する用語は統合し、最終件数は精査後に確定する。

## 掲載候補（未確定）

| 分野 | 用語 |
|---|---|
| ネットワーク | ソケット、3ウェイハンドシェイク、TCP接続終了、RTT、TCP再送、輻輳制御、MTU、Nagleアルゴリズム、Head-of-Line Blocking、QUIC、NAT |
| DNS | DNS名前解決、再帰リゾルバ、権威DNS、ルートDNS、TLD、DNSキャッシュ、TTL、A、AAAA、CNAME、MX、TXT、DNS over HTTPS |
| HTTP | HTTP/1.1・2・3、Keep-Alive、HTTPヘッダー、HTTP Upgrade、マルチプレキシング、Chunked Transfer Encoding、Range Request、Content-Type、Content-Encoding、コンテンツネゴシエーション、Early Hints、ステータスコード |
| TLS | TLSハンドシェイク、証明書チェーン、SNI、mTLS、ALPN、ACME、TLS終端、セッション再開、HSTS |
| リアルタイム通信 | WebSocket、WebRTC、SSE、ポーリング、ロングポーリング、Heartbeat、STUN、TURN、ICE、SDP、シグナリング、P2P、WebTransport、DataChannel |
| Webサーバー | Nginx、Apache、PHP-FPM、CGI、FastCGI、リバースプロキシ、フォワードプロキシ、イベント駆動、MPM、prefork、worker、event、epoll、kqueue、ワーカープロセス、Unixドメインソケット |
| ブラウザ内部 | DOM、CSSOM、レンダリングツリー、クリティカルレンダリングパス、イベントループ、タスク、マイクロタスク、Layout、Paint、Composite、リフロー、リペイント、マルチプロセス構成 |
| ブラウザAPI・ストレージ | Cookie、LocalStorage、SessionStorage、IndexedDB、Cache API、Service Worker、Web Worker、Shared Worker、BroadcastChannel、Intersection Observer、WebAssembly、WebGPU |
| Webセキュリティ | Same-Origin Policy、CORS、プリフライト、CSP、SameSite、CSRF、XSS、SSRF、クリックジャッキング、オープンリダイレクト、セッション固定攻撃、SRI、Trusted Types、サプライチェーン攻撃 |
| 認証・認可 | セッション認証、JWT、OAuth 2.0、OIDC、PKCE、SSO、パスキー、WebAuthn、アクセストークン、リフレッシュトークン、JWK・JWKS、RBAC、ABAC、SAML、TOTP、CSRFトークン |
| API | REST、GraphQL、gRPC、Webhook、OpenAPI、BFF、カーソルページネーション、Idempotency Key、JSON-RPC、tRPC、API Gateway、APIバージョニング、Protocol Buffers、レートリミット |
| DB | N+1問題、コネクションプール、デッドロック、MVCC、レプリケーション、シャーディング、実行計画、複合インデックス、カバリングインデックス、B+Tree、WAL、ギャップロック、スロークエリ、トランザクション分離レベル |
| キャッシュ | ETag、Cache-Control、304、CDN、Redis、キャッシュ無効化、Cache Aside、キャッシュスタンピード、Write Through、Write Back、キャッシュヒット率、stale-while-revalidate |
| データ同期・分散システム | 楽観的ロック、悲観的ロック、結果整合性、強整合性、CDC、CRDT、Optimistic UI、指数バックオフ、ジッター、CAP定理、分散ロック、Outboxパターン、Split Brain、クォーラム |
| 非同期処理・障害対策 | ジョブキュー、メッセージキュー、冪等性、サーキットブレーカー、バックプレッシャー、デッドレターキュー、Pub/Sub、At-Least-Once、At-Most-Once、Exactly-Once、タイムアウト、リトライストーム、フォールバック、Graceful Degradation、Graceful Shutdown、Bulkhead |
| フロントエンド | CSR、SSR、SSG、ISR、ハイドレーション、仮想DOM、Streaming SSR、React Server Components、Islands Architecture、Signals、Reconciliation、Partial Hydration |
| ビルド・パッケージ管理 | Transpile、Polyfill、Bundling、Minify、Source Map、HMR、ESM、CommonJS、Dead Code Elimination、Tree Shaking、Lockfile、依存関係解決、Peer Dependencies、Hoisting、Monorepo、Workspace |
| ランタイム | ガベージコレクション、メモリリーク、JITコンパイル、参照カウント、Copy-on-Write、OPcache |
| インフラ・クラウド | コンテナ、仮想マシン、オーケストレーション、ロードバランサー、オートスケーリング、サイドカー、Namespace、cgroups、OverlayFS、OCI、コンテナランタイム、マルチステージビルド、コールドスタート、サーバーレス、エッジコンピューティング、マネージドサービス、IaC、イミュータブルインフラ |
| CI/CD・デプロイ | Blue-Green Deployment、カナリアリリース、ローリングアップデート、Feature Flag、GitOps、ロールバック、Preview Environment、Artifact、Trunk-Based Development |
| テスト | テストピラミッド、Contract Testing、Visual Regression Testing、Flaky Test、スナップショットテスト、Mutation Testing |
| パフォーマンス | Core Web Vitals、TTFB、LCP、INP、CLS、Lazy Loading、コード分割、Preload、Critical CSS、Resource Hints、Preconnect、Prefetch、Brotli |
| 監視・運用 | オブザーバビリティ、MELT、APM、分散トレーシング、OpenTelemetry、SLI、SLO、SLA、Trace ID、Span、構造化ログ、コンテキスト伝播、REDメソッド、USEメソッド、エラーバジェット、サンプリング |
| アーキテクチャ | モノリス、マイクロサービス、モジュラーモノリス、イベント駆動、CQRS、Saga |
| ファイル管理 | オブジェクトストレージ、署名付きURL、マルチパートアップロード、ストリーミング、Content-Disposition |
| メール | SPF、DKIM、DMARC、バウンス、サプレッションリスト |
| アクセシビリティ | ARIA、アクセシビリティツリー、セマンティックHTML、フォーカストラップ、WCAG |
| AI連携 | MCP、SSEストリーミング、Function Calling、Embedding、RAG、ベクトル検索 |

## 比較ページ

- WebSocket vs SSE vs WebRTC
- Nginx vs Apache（MPMごとの違いも扱う）
- REST vs GraphQL vs gRPC
- CSR vs SSR vs SSG vs ISR
- セッション認証 vs トークン認証（JWTはトークン形式であることを明示）
- OAuth 2.0 vs OIDC
- スレッドとイベントループ
- モノリス vs マイクロサービス
- 仮想マシン vs コンテナ
- モニタリングとオブザーバビリティ

## 各項目のテンプレート

1. 用語名（英語表記）
2. 一言でいうと
3. なぜ必要か
4. どのように動くか（図解）
5. 実務での利用例
6. 注意点・よくある誤解
7. 関連用語
8. 一次資料（RFC、仕様書、公式ドキュメントなど）

## 紙面の目安

- A：必須知識 60項目 × 2ページ
- B：実務知識 140項目 × 1ページ
- C：発展知識 100項目 × 0.5ページ
- 本文約310ページ＋目次・比較ページ・索引等。件数・紙面配分は仮案。

## 逆引き索引の例

| 疑問 | 関連用語 |
|---|---|
| なぜCORSエラーが起きる？ | Same-Origin Policy、Preflight |
| APIの二重実行を防ぐには？ | 冪等性、Idempotency Key |
| ログイン状態はなぜ維持される？ | Cookie、セッション |
| デプロイ後も画面が古いのは？ | CDN、ブラウザキャッシュ、ETag |
| DBが遅い原因は？ | N+1、実行計画、インデックス |
| リトライで障害が悪化するのは？ | リトライストーム、指数バックオフ、ジッター |
| 動画通話はなぜ直接通信できる？ | WebRTC、ICE、STUN、TURN |
| Dockerが軽量な理由は？ | Namespace、cgroups |
| JavaScriptの非同期処理はどう動く？ | イベントループ、タスク、マイクロタスク |
| 一部ユーザーだけ新機能を利用できるのは？ | Feature Flag、カナリアリリース |

## 執筆前のTODO

- [ ] IPA公式シラバスとの照合（https://www.ipa.go.jp/shiken/syllabus/gaiyou.html）
- [ ] 用語の重複・粒度の整理
- [ ] A/B/Cの優先度付けと最終目次の確定
- [ ] WebSocketなど代表項目の見本原稿・図解作成
- [ ] 一次資料の確認と技術レビュー
- [ ] 紙面デザイン、ページ数、印刷仕様の決定

現時点では企画・掲載候補であり、本文や技術的な事実確認は未完了。
