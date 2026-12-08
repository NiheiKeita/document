# 第9・10部 Web開発の実務とAI — 初稿

実務上の設計判断と仕組みに焦点を当てる。図は簡略モデルで、業務や製品の全状態を表さない。個別用語の解説と一次資料との照合は今後のレビュー対象。

## 55 パフォーマンス

**中心用語：** Core Web Vitals、TTFB、LCP、INP、CLS

### 仕組み

TTFBは要求開始から応答の最初のバイトまでの時間に関する指標で、ネットワークやサーバー処理の影響を受ける。LCPはビューポート内の主要コンテンツの表示、INPはユーザー操作に対する応答性、CLSは予期しないレイアウトのずれを評価する。Resource Hintsはリソース取得の準備や優先度調整に利用できる。

```mermaid
flowchart LR
N[ナビゲーション開始] --> B[最初のバイト: TTFB]
B --> H[HTML解析・取得]
H --> L[主要要素表示: LCP]
U[ユーザー操作] --> J[処理と描画: INP]
S[予期しない位置のずれ] --> C[CLS]
```

### 実務での注意

実環境の計測と開発環境の計測を分ける。LCPの遅さがサーバー待ち、画像取得、描画のどこで生じるか切り分ける。Preloadの多用は重要なリソースと帯域を競合させる。

### 参考資料

- https://web.dev/articles/vitals
- https://web.dev/articles/ttfb

## 56 ファイル・メディア

**中心用語：** オブジェクトストレージ、署名付きURL、WebP・AVIF、HLS

### 仕組み

オブジェクトストレージはオブジェクトとキー、メタデータなどを管理する。署名付きURLは指定された操作などに対する期限付きのアクセス手段。マルチパートアップロードは大きなファイルを分割して送れる仕組み。WebPやAVIFは画像形式、HLSとMPEG-DASHはメディアのセグメントなどをHTTPで配信する方式であり、コーデックそのものとは異なる。

```mermaid
sequenceDiagram
participant B as ブラウザ
participant A as アプリ
participant O as ストレージ
B->>A: アップロードの許可を要求
A-->>B: 期限付きURL
B->>O: ファイルを直接送信
O-->>B: 結果
B->>A: 完了通知
A->>O: 保存状態と内容を検証
```

### 実務での注意

署名付きURLを秘密として扱い、有効期間や操作範囲を絞る。アップロード後はファイルの検証を行う。画像の寸法を確保してレイアウトのずれを抑え、動画は回線速度に合う品質へ切り替えられる構成を検討する。

### 参考資料

- https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html
- https://www.rfc-editor.org/rfc/rfc8216.html

## 57 メール配信

**中心用語：** SPF、DKIM、DMARC、バウンス

### 仕組み

SPFは送信ホストがエンベロープ送信元などのドメインに許可されているか検証する。DKIMはドメインに対応する署名でメッセージの一部が改変されていないか確認できる。DMARCは表示上のFromドメインとSPFまたはDKIMで認証されたドメインの整合などに基づいてポリシーを適用する。バウンスはメールを配信できなかったことに関する通知。

```mermaid
flowchart LR
A[送信側メールサーバー] --> R[受信側メールサーバー]
D[DNS上のSPF・DKIM・DMARC情報] --> R
R --> V[認証と整合性を確認]
V --> P[受信側の配信判断]
```

### 実務での注意

SPFやDKIMが通るだけで受信箱への到達が保証されるわけではない。配信停止や恒久的な配送失敗を管理し、同じ宛先に失敗する送信を繰り返さない。パスワード再設定などのメールには期限付きの安全なリンクを使用する。

### 参考資料

- https://www.rfc-editor.org/rfc/rfc7208.html
- https://www.rfc-editor.org/rfc/rfc6376.html
- https://www.rfc-editor.org/rfc/rfc7489.html

## 58 アクセシビリティ

**中心用語：** ARIA、アクセシビリティツリー、WCAG、フォーカス

### 仕組み

ブラウザはDOMなどからアクセシビリティ情報を構成し、支援技術に名前や役割、状態を提供する。ネイティブHTML要素にはあらかじめ適切な意味や操作がある場合が多い。ARIAは不足する情報を補う手段だが、それだけでキーボード操作が実装されるわけではない。WCAGはWebコンテンツのアクセシビリティに関する達成基準などを定める。

```mermaid
flowchart LR
D[DOMとスタイル] --> A[アクセシビリティツリー]
S[セマンティクスとARIA] --> A
A --> T[支援技術]
T --> U[利用者への情報提供]
```

### 実務での注意

クリック可能なdivを安易に使わず、適切なbuttonなどを選ぶ。モーダルではフォーカスの移動と復帰を確認する。自動検査だけでは発見できない問題もあり、キーボードと支援技術で実際の操作を試す。

### 参考資料

- https://www.w3.org/TR/WCAG22/
- https://www.w3.org/WAI/ARIA/apg/

## 59 SEO・検索

**中心用語：** クローリング、インデキシング、Canonical、転置インデックス

### 仕組み

クローリングはページの取得、インデキシングは検索対象となる情報の登録などを指す。SitemapはURLの発見を助け、robots.txtはクローラーへの取得指示を提供する。Canonical URLは重複するページの正規候補を示す。全文検索で使われる転置インデックスは語などからそれを含む文書を引ける構造である。

```mermaid
flowchart LR
P[公開ページ] --> C[クローラー]
C --> I[解析とインデックス登録]
Q[検索語] --> M[インデックス照合]
I --> M
M --> R[順位付けと検索結果]
```

### 実務での注意

robots.txtはアクセス制御でも確実な非表示設定でもない。公開したくない情報は認証で守る。検索結果に出る保証はなく、SSRの導入だけで検索順位が改善するとも限らない。アプリ内検索は同義語やゼロ件率などを計測する。

### 参考資料

- https://developers.google.com/search/docs/fundamentals/how-search-works
- https://www.rfc-editor.org/rfc/rfc9309.html

## 60 国際化・日時

**中心用語：** Unicode、Grapheme Cluster、i18n、タイムゾーン

### 仕組み

Unicodeのコードポイントと、UTF-16などのコード単位、利用者が一文字と認識する書記素クラスタは一致しないことがある。国際化は複数地域・言語に対応できる設計で、ローカライズは具体的な地域への適応。日時では絶対時刻、現地の日時、日付のみの値を区別する必要がある。タイムゾーンは単なる固定時差ではなく、歴史的なオフセット変更なども持つ。

```mermaid
flowchart TD
I[入力] --> D{値の意味}
D -->|誕生日など| A[日付のみ]
D -->|ログ時刻など| B[絶対時刻]
D -->|将来の開催予定など| C[現地日時とタイムゾーン]
B --> V[表示時に地域へ変換]
```

### 実務での注意

誕生日をUTCの午前0時という瞬間に変換すると日付がずれる場合がある。将来の予定は現地日時とタイムゾーンが必要なことがある。文字数制限をJavaScriptのlengthだけで判断せず、仕様に合った単位を選ぶ。金額の計算に浮動小数点の誤差を持ち込まない。

### 参考資料

- https://www.unicode.org/reports/tr29/
- https://www.iana.org/time-zones
- https://tc39.es/ecma402/

## 61 決済

**中心用語：** オーソリ、キャプチャ、Webhook、冪等性

### 仕組み

決済では利用枠の確保を行うオーソリと資金移動につながるキャプチャが分かれる方式がある。決済サービスの状態とアプリ内の注文状態は別々に管理されるため、Webhookや定期照合などで同期する。3Dセキュアはカード決済時の本人認証に関わる仕組みで、すべての不正やチャージバックを防ぐものではない。

```mermaid
stateDiagram-v2
[*] --> Pending
Pending --> Authorized: オーソリ成功
Authorized --> Captured: キャプチャ成功
Pending --> Failed: 決済失敗
Authorized --> Canceled: 取消
Captured --> Refunded: 返金
```

### 実務での注意

画面の完了表示だけで支払い済みと判断しない。署名検証済み通知や提供元APIなどの信頼できる状態を確認する。再送時の重複、部分返金、期限切れ、決済成功後に注文保存が失敗するケースを設計する。

### 参考資料

- https://docs.stripe.com/payments/payment-intents
- https://www.pcisecuritystandards.org/standards/pci-dss/

## 62 マルチテナント

**中心用語：** テナント分離、RLS、DB分離、Noisy Neighbor

### 仕組み

マルチテナントでは複数の組織などが同じシステムを利用する。データの分離方法には共通DBでのテナント識別、スキーマ分離、DB分離などがある。Row Level SecurityはDB側で行へのアクセスを制約する仕組み。Noisy Neighborは一部テナントの負荷が共有資源を通じて他のテナントに影響する問題。

```mermaid
flowchart TD
U[認証済み利用者] --> A[所属・権限検証]
A --> T[Tenant Context]
T --> D[DBの分離・RLS]
T --> C[テナント別キャッシュキー]
T --> Q[テナント別ジョブ・制限]
```

### 実務での注意

クライアントが渡したテナントIDだけを信用しない。認証済み主体の所属と操作権限を検証し、キャッシュキー、バックグラウンドジョブ、ログ、検索にもテナント境界を伝える。DBのRLSは実行ロールやバイパス権限を含めて検証する。

### 参考資料

- https://www.postgresql.org/docs/current/ddl-rowsecurity.html

## 63 ソフトウェアサプライチェーン

**中心用語：** SBOM、Provenance、署名、SLSA

### 仕組み

アプリの安全性は自分のコードだけでなく依存ライブラリ、ビルド環境、配布経路に依存する。SBOMは構成部品の情報を記録する。Provenanceは成果物がどのように生成されたかを示す情報で、署名は検証対象の完全性や署名主体の確認に利用できる。SLSAはサプライチェーンの保護を考えるための枠組み。

```mermaid
flowchart LR
D[依存関係] --> B[管理されたビルド]
S[ソース] --> B
B --> A[成果物]
B --> P[Provenance・SBOM]
A --> G[署名と公開]
P --> V[利用側で検証]
G --> V
```

### 実務での注意

署名が正しいことはコードに脆弱性がない保証ではない。依存解決、CIの権限、ビルド入力、公開先への書き込み権限を管理する。Lockfileを利用し、依存追加と更新をレビューする。

### 参考資料

- https://slsa.dev/
- https://www.sigstore.dev/
- https://cyclonedx.org/

## 64 AIアプリケーション

**中心用語：** MCP、Tool Calling、RAG、Prompt Injection

### 仕組み

Tool Callingはモデルが構造化されたツール呼び出しを提案し、アプリが検証して処理を実行する構成で使われる。MCPはAIアプリケーションと外部のツールやリソースなどを連携させるプロトコル。RAGは検索で取得した情報をモデルの入力に追加して回答を支援する方式。Prompt Injectionは信頼できない入力に含まれる指示などによって意図しない動作を誘発する問題である。

```mermaid
flowchart LR
U[利用者] --> A[AIアプリ]
A --> R[権限を考慮した検索]
R --> M[モデル]
A --> M
M -->|ツール呼び出し提案| V[入力検証・認可]
V --> T[MCP等のツール]
T --> A
```

### 実務での注意

モデル出力を認証や認可の根拠にしない。ツール入力を検証し、業務操作の権限は実行側で確認する。RAG検索でも文書のアクセス制御を適用する。副作用のある操作や機密情報へのアクセスは利用者の意図に沿った制御と監査を設ける。

### 参考資料

- https://modelcontextprotocol.io/specification/
- https://genai.owasp.org/

## 65 Webサービス運用・実務横断

**中心用語：** 監査ログ、在庫引当、予約仮押さえ、データ移行

### 仕組み

Webサービスでは業務の不変条件を明確にすることが重要。予約や在庫では二重確保を防ぎ、仮押さえに有効期限を付けることがある。監査証跡は誰がどの対象へどの操作をしたかなどを追跡するための記録。データ移行では新旧の整合性を確認しながら、再開可能な手順で移し替える。

```mermaid
stateDiagram-v2
[*] --> Available
Available --> Held: 原子的に仮押さえ
Held --> Confirmed: 条件を満たして確定
Held --> Available: 期限切れ・解除
Confirmed --> Canceled: 取消処理
```

### 実務での注意

期限切れと決済完了が競合する場面ではDBトランザクションや状態遷移の条件で勝者を決める。管理画面の特権操作は認可し、秘密情報を除いた監査記録を残す。移行後の件数照合だけでなく重要な業務上の条件を検証する。

### 参考資料

- https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- https://www.postgresql.org/docs/current/transaction-iso.html
