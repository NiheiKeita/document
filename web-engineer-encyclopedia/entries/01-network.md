# 必須用語の個別原稿：Web通信

索引IDで対応付ける。各項目はレビュー前の初稿。図は代表的な正常系を簡略化したもので、全分岐・実機検証・出典の逐条照合は未完了。

## 01-008 3ウェイハンドシェイク

### 一言でいうと
TCP接続の開始時に双方の初期シーケンス番号を共有し、送受信の準備を確認する手続き。

### 仕組み
クライアントがSYN、サーバーがSYN+ACK、クライアントがACKを送る。SYNはシーケンス番号を1消費する。通常の接続確立には約1 RTTが必要。

```mermaid
sequenceDiagram
participant C as Client
participant S as Server
C->>S: SYN seq=x
S-->>C: SYN+ACK seq=y ack=x+1
C->>S: ACK ack=y+1
```

### 実務での注意
接続時間の増加はアプリ処理時間と区別して調べる。ACKは業務処理の完了通知ではない。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc9293.html

## 02-001 DNS名前解決

### 一言でいうと
ドメイン名に対応するレコードを取得する処理。

### 仕組み
端末は通常、再帰リゾルバに問い合わせる。キャッシュミス時はルートからTLD、権威DNSへ委任をたどる。応答はTTLなどの条件に従ってキャッシュされる。

```mermaid
sequenceDiagram
participant B as 端末
participant R as 再帰リゾルバ
participant T as ルート・TLD
participant A as 権威DNS
B->>R: A / AAAA
R->>T: 委任を探索
T-->>R: 委任情報
R->>A: レコード要求
A-->>R: IPとTTL
R-->>B: 応答
```

### 実務での注意
DNS変更時は権威DNSの値と利用者側の再帰リゾルバの値を比較する。TTLは一斉反映時刻ではない。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc1034.html

## 03-002 HTTP/1.1

### 一言でいうと
テキスト形式の開始行とヘッダーを持つHTTPの転送方式。

### 仕組み
持続接続ではTCP接続を再利用する。ボディの長さはContent-Lengthやchunked転送などで判定する。HTTP/1.1のパイプラインでは応答順序が制約される。

```mermaid
flowchart LR
C[Client] -->|Request 1| S[Server]
S -->|Response 1| C
C -->|Request 2: 同じ接続| S
S -->|Response 2| C
```

### 実務での注意
接続の再利用、応答の境界、タイムアウトを理解する。プロキシ間でメッセージ境界の解釈が一致するようにする。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc9112.html

## 03-003 HTTP/2

### 一言でいうと
HTTPメッセージをバイナリフレームで転送し、一つの接続内で複数ストリームを多重化する方式。

### 仕組み
各フレームはストリームIDを持つ。HPACKでヘッダーを圧縮し、ストリーム・接続単位のフロー制御を行う。通常はTCP上で動く。

```mermaid
flowchart LR
A[Stream 1] --> T[単一TCP接続]
B[Stream 3] --> T
C[Stream 5] --> T
T --> S[受信側でストリーム別に復元]
```

### 実務での注意
リクエストを並行処理できるがTCPパケット損失に起因する接続全体の順序待ちは残る。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc9113.html

## 03-004 HTTP/3

### 一言でいうと
QUIC上でHTTPの意味論を実現する転送方式。

### 仕組み
QUICはUDPを利用し、暗号化された複数のストリームを提供する。ストリーム単位の順序保証により、あるストリームの損失が別ストリームの順序待ちを直接引き起こすことを抑える。ヘッダー圧縮にはQPACKを使う。

```mermaid
flowchart TD
H[HTTP 3] --> Q[QUIC: 暗号化・多重化]
Q --> U[UDP]
Q --> A[Stream A]
Q --> B[Stream B]
```

### 実務での注意
UDPが通らない環境では別バージョンへのフォールバックが必要になることがある。輻輳制御の共有やQPACK依存による待ちは残りうる。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc9114.html

## 04-001 TLSハンドシェイク

### 一言でいうと
安全な通信のために暗号パラメータと鍵を確立し、通常はサーバーの身元を検証する処理。

### 仕組み
TLS 1.3の証明書ベースの通常の接続ではClientHelloとServerHelloで鍵共有などを行い、以降の証明書・署名・Finishedを検証する。アプリケーションデータ用の鍵を導出する。

```mermaid
sequenceDiagram
participant C as Client
participant S as Server
C->>S: ClientHello
S-->>C: ServerHello
Note over C,S: ハンドシェイク鍵導出
S-->>C: 暗号化された証明書・署名・Finished
C->>S: Finished
```

### 実務での注意
証明書検証を無効にしない。TLS終端より後ろの通信も保護要件を確認する。再開や0-RTTは別の分岐。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc8446.html

## 04-005 証明書チェーン

### 一言でいうと
エンドエンティティ証明書を信頼済みのルートCAへ結び付ける証明書の関係。

### 仕組み
サーバー証明書は中間CAなどの署名を受ける。クライアントは認証パスと署名、制約、有効期限、接続先ホスト名などを検証する。通常、信頼の根はクライアント側の信頼ストアにある。

```mermaid
flowchart TD
R[信頼済みルートCA] -->|署名| I[中間CA]
I -->|署名| S[サーバー証明書]
C[クライアント] -->|検証| S
C -->|信頼の起点| R
```

### 実務での注意
中間証明書の配信漏れは環境によって接続失敗を引き起こす。証明書が有効でもアプリの認可や安全性は保証しない。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc5280.html

## 04-010 CSR

### 一言でいうと
Certificate Signing Request。公開鍵と証明書発行に必要な情報を含む署名付き要求。

### 仕組み
申請者が鍵ペアを生成し、公開鍵と申請情報を秘密鍵で署名してCAに渡す。CAは必要な検証を行い、証明書を発行する。CSRそのものは証明書ではない。

```mermaid
flowchart LR
K[鍵ペア生成] --> C[公開鍵・申請情報からCSR]
C --> A[CAの検証]
A --> S[証明書発行]
K --> P[秘密鍵は保持]
```

### 実務での注意
秘密鍵はCSRに含めず、安全な場所で管理する。フロントエンドのClient Side RenderingもCSRと略すため文脈で区別する。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc2986.html

## 05-001 WebSocket

### 一言でいうと
クライアントとサーバー間の持続的な双方向メッセージ通信。

### 仕組み
HTTP/1.1ではUpgradeを使って接続を確立し、以降はWebSocketフレームで通信する。HTTP/2・3では対応する拡張CONNECT方式がある。

```mermaid
sequenceDiagram
participant B as Browser
participant S as Server
B->>S: HTTP Upgrade
S-->>B: 101 Switching Protocols
B->>S: メッセージ
S-->>B: 任意タイミングの通知
```

### 実務での注意
チャットでは接続断、再認証、再接続後の欠落イベント補完を設計する。ブラウザのOriginを確認し、各操作の認可を行う。

### 参考仕様
- https://www.rfc-editor.org/rfc/rfc6455.html

## 05-007 SSE

### 一言でいうと
Server-Sent Events。HTTPレスポンスを利用したサーバーからクライアントへのイベント配信。

### 仕組み
EventSourceはtext/event-streamの応答を読み、イベント境界ごとに通知する。接続断時には再接続を試み、イベントIDを使って再開位置を伝えられる。

```mermaid
sequenceDiagram
participant B as Browser
participant S as Server
B->>S: GET /events
S-->>B: text/event-stream
S-->>B: event 1
S-->>B: event 2
Note over B,S: 接続を維持
```

### 実務での注意
生成AIのストリーミングや進捗通知に適する。ブラウザからの送信は別のHTTP要求が必要。プロキシのバッファリングに注意する。

### 参考仕様
- https://html.spec.whatwg.org/multipage/server-sent-events.html

## 05-012 WebRTC

### 一言でいうと
ブラウザなどがリアルタイムの音声・映像・データ通信を行うためのAPIと関連プロトコル。

### 仕組み
アプリがシグナリング経路でSDPやICE候補を交換する。ICEは接続可能な経路を探し、STUNや必要に応じTURNを利用する。メディアは暗号化された通信で送られる。

```mermaid
flowchart LR
A[端末A] <-->|シグナリング| S[アプリサーバー]
B[端末B] <-->|シグナリング| S
A <-->|可能なら直接通信| B
A -.-> T[TURN中継]
T -.-> B
```

### 実務での注意
必ずP2PになるわけではなくTURNやSFUを経由する構成も多い。ICE接続状態、帯域、パケットロス、再接続を監視する。

### 参考仕様
- https://www.w3.org/TR/webrtc/

## 05-029 Web Push

### 一言でいうと
Webアプリが開いていない場合にも、対応環境でサーバーから通知用のメッセージを届ける仕組み。

### 仕組み
ブラウザはPush Serviceを介した購読情報を作り、アプリサーバーはその購読先へメッセージを送る。Service Workerがpushイベントを処理し、必要に応じ通知を表示する。

```mermaid
flowchart LR
A[アプリサーバー] --> P[Push Service]
P --> W[Service Worker]
W --> N[通知]
```

### 実務での注意
購読期限や失効、通知許可、端末やブラウザの制限を考慮する。購読URLは機密性のある情報として管理する。

### 参考仕様
- https://www.w3.org/TR/push-api/
