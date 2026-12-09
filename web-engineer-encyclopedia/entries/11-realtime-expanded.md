# 第5章 リアルタイム通信：補足用語の個別初稿

通信プロトコル、API、アプリの設計を区別する。関連用語で図を共有。参考資料の逐条照合・図の描画検証は未完了。

## 05-002 WebSocketハンドシェイク

**仕組み：** WebSocketハンドシェイクはHTTP/1.1のUpgrade要求と101応答によってWebSocket通信に切り替える処理。Sec-WebSocket-KeyとAcceptによってプロトコルの成立を確認する。

**実務上の注意：** Acceptの検証は利用者認証ではない。Origin、認証、サブプロトコルの選択を確認する。HTTP/2・3では拡張CONNECTが使われる。

## 05-003 WebSocketフレーム

**仕組み：** WebSocketフレームはFIN、opcode、長さ、マスク情報などとペイロードから構成される通信単位。メッセージを複数のフレームに分割することもできる。

**実務上の注意：** フレームとメッセージを区別する。ブラウザAPIでは通常、受信メッセージを扱う。クライアントからのマスキングは暗号化ではない。

## 05-004 Ping/Pong

**仕組み：** Ping/PongはWebSocketの制御フレーム。Pingに対し相手は原則Pongを返し、接続状態の確認などに利用できる。

**実務上の注意：** ブラウザの標準WebSocket APIから制御フレームを自由に送信することはできない。業務上の応答確認とは区別する。

## 05-005 Heartbeat

**仕組み：** Heartbeatは定期的な通信によって相手や接続の生存状態を確認する仕組みの総称。アプリ独自のメッセージやプロトコルのPing/Pongが利用される。

**実務上の注意：** 応答がないことは即座に相手の停止を意味しない。遅延、バックグラウンド制限、タイムアウトの余裕を考慮する。

## 05-006 再接続処理

**仕組み：** 再接続処理は接続断の検出後、新しい通信経路を確立し必要な状態を復元する処理。指数バックオフ、ジッター、再認証、イベント履歴の取得などを組み合わせる。

**実務上の注意：** 接続が戻っただけでデータの同期が完了したとは限らない。最後に処理したイベントID、重複排除、再試行上限を設計する。

## 05-008 EventSource

**仕組み：** EventSourceはブラウザでSSEを受信するためのAPI。URLを指定してtext/event-streamの応答を受け取り、イベントを発火させる。

**実務上の注意：** 標準APIでは任意の要求ヘッダーを設定できない。認証方法、withCredentials、CORS、接続終了時のcloseを確認する。

## 05-009 Last-Event-ID

**仕組み：** Last-Event-IDはSSEの再接続時に最後に認識したイベントIDをサーバーへ伝えるヘッダー。サーバーが履歴を保持していれば続きの配信に利用できる。

**実務上の注意：** ヘッダーだけで再送保証が実現するわけではない。履歴保持期限、重複処理、欠落時のスナップショット取得を設計する。

## 05-010 ポーリング

**仕組み：** ポーリングはクライアントが一定間隔などでサーバーへ問い合わせ、状態の変化を確認する方式。

**実務上の注意：** 実装しやすいが変更がなくても要求が発生する。間隔による遅延とサーバー負荷、非表示タブでの停止などを考慮する。

## 05-011 ロングポーリング

**仕組み：** ロングポーリングは新しいデータが発生するかタイムアウトまでサーバーが応答を待ち、応答後にクライアントが次の要求を送る方式。

**実務上の注意：** 待受中の資源消費や再接続時の空白を考慮する。SSEのように一つの応答で連続したイベントを送る方式とは異なる。

## 05-013 ICE

**仕組み：** ICEはInteractive Connectivity Establishment。通信候補を収集し、相手との接続確認を通じて利用可能な候補ペアを選ぶ仕組み。

**実務上の注意：** NATやファイアウォールによって直接接続できない場合がある。TURN中継を準備し、接続失敗時の情報を取得する。

## 05-014 STUN

**仕組み：** STUNはSession Traversal Utilities for NAT。外部のサーバーとの通信からNAT越しに観測されるアドレスとポートなどを取得できる。ICEの接続確認にも利用される。

**実務上の注意：** STUNだけで直接通信が成立するとは限らない。メディアを継続的に中継するTURNとは役割が異なる。

## 05-015 TURN

**仕組み：** TURNはTraversal Using Relays around NAT。直接経路が成立しない場合などに中継アドレスを提供し、通信データをリレーする仕組み。

**実務上の注意：** 映像や音声の帯域と中継費用を見積もる。認証情報の有効期限と利用制限を設計する。

## 05-016 SDP

**仕組み：** SDPはSession Description Protocol。メディアの種類、コーデック、通信条件などを記述する形式。WebRTCではofferとanswerによる条件調整に利用される。

**実務上の注意：** SDP自体が通信データの転送を行うわけではない。受信した内容をアプリ独自の文字列操作で安易に変更しない。

## 05-017 シグナリング

**仕組み：** シグナリングは接続前後に必要なSDP、ICE候補、通話の状態などを相手へ伝える仕組み。WebSocketなどで実装できる。

**実務上の注意：** WebRTCはシグナリング用の通信方式を一つに固定していない。ルームへの参加認可、相手の識別、メッセージ順序を考慮する。

## 05-018 P2P

**仕組み：** P2Pは端末同士が通信する構成。WebRTCでは直接経路を確立できればメディア等を端末間で転送できる。

**実務上の注意：** 相手の発見、認証、接続条件の交換にサーバーを使うことは珍しくない。参加者が増えるとフルメッシュ方式の帯域負荷が大きくなる。

## 05-019 DataChannel

**仕組み：** DataChannelはWebRTCで任意のアプリデータをやり取りするためのAPI。一般にSCTP over DTLSなどを使い、順序保証や再送条件を設定できる。

**実務上の注意：** ゲームの位置情報と確実に届ける必要がある操作イベントなどで信頼性要件を分ける。bufferedAmountなどを確認し過剰な送信を避ける。

## 05-020 RTP

**仕組み：** RTPはリアルタイムの音声や映像などを運ぶためのプロトコル。シーケンス番号やタイムスタンプを使ってパケットの順序や再生時刻に関する情報を伝える。

**実務上の注意：** RTP単独では配送や遅延上限を保証しない。コーデック、暗号化、RTCPなどと組み合わせる。

## 05-021 RTCP

**仕組み：** RTCPはRTP通信に関する受信品質や時刻対応などの制御情報を伝えるプロトコル。パケット損失やジッターなどの情報を共有できる。

**実務上の注意：** 音声や映像そのものを運ぶRTPと区別する。品質制御は単一の指標ではなく複数の統計を利用する。

## 05-022 SRTP

**仕組み：** SRTPはRTPに暗号化や認証などの保護を加える仕組み。WebRTCではDTLS-SRTPによる鍵確立と組み合わせる。

**実務上の注意：** サーバー中継を含む構成でメディアがどこまで復号されないかは実装次第。トランスポート暗号化とエンドツーエンド暗号化を混同しない。

## 05-023 DTLS

**仕組み：** DTLSはデータグラム通信上でTLSに類似したセキュリティ機能を提供するプロトコル。WebRTCでメディア鍵の確立やDataChannelの保護に関わる。

**実務上の注意：** UDP上で動くためハンドシェイクの再送などに対応する。通常のTCP上のTLSとは転送条件が異なる。

## 05-024 Trickle ICE

**仕組み：** Trickle ICEはすべてのICE候補の収集完了を待たず、得られた候補を順次相手へ通知する方式。接続確認を早く始められる。

**実務上の注意：** 候補が後から届くため、シグナリング側で順序、世代、収集完了通知を適切に処理する。

## 05-025 SFU

**仕組み：** SFUはSelective Forwarding Unit。参加者から受信したメディアストリームを選択して他の参加者へ転送する構成。一般に映像の合成や再エンコードを必須としない。

**実務上の注意：** 参加者側の送信本数を抑えやすいが、サーバーの帯域や受信側のデコード能力が必要。E2EEの要件も別途設計する。

## 05-026 MCU

**仕組み：** MCUはMultipoint Control Unit。複数参加者の音声や映像をサーバーで合成して配信する構成。

**実務上の注意：** 受信側の負荷や通信本数を抑えられる場合がある一方、サーバー側の処理負荷や合成遅延が増える。SFUと目的を比較する。

## 05-027 WebTransport

**仕組み：** WebTransportはブラウザとサーバー間で信頼性のあるストリームや信頼性を保証しないデータグラムなどを扱うAPI。HTTP/3を用いる方式などがある。

**実務上の注意：** WebSocketと同じAPIや通信契約ではない。クライアントとサーバーの対応状況、フォールバック、ストリームの流量制御を確認する。

## 05-028 Socket.IO

**仕組み：** Socket.IOはイベント通信、再接続、ルームなどを提供するライブラリと独自プロトコル。WebSocketやHTTPロングポーリングを通信手段に利用する。

**実務上の注意：** 標準WebSocketクライアントだけではSocket.IOサーバーと直接互換にならない。クラスタ構成のアダプターやセッション管理を確認する。

## 05-030 Push API

**仕組み：** Push APIはWebアプリがプッシュメッセージを受信するためのブラウザAPI。購読情報の取得・管理とService Workerへのpushイベント配信を提供する。

**実務上の注意：** Notifications APIは表示通知のための別のAPI。購読許可、失効、ブラウザ固有の条件を確認する。

## 05-031 WebSub

**仕組み：** WebSubはWeb上の更新をPublisher、Hub、Subscriberの役割に分けて配信する仕組み。SubscriberはHubに購読を登録し、更新時に通知を受ける。

**実務上の注意：** 購読の有効期限、確認要求、通知の真正性、重複を扱う。ブラウザ向けWeb Pushとは別の仕組み。

## 05-032 WebSocketのOrigin検証

**仕組み：** WebSocketのOrigin検証はブラウザがハンドシェイク時に送るOriginをサーバー側で確認し、許可したWebサイトからの接続に制限する対策。

**実務上の注意：** Cookie認証と組み合わせる場合に重要。非ブラウザクライアントはOriginを任意設定できるため認証・認可の代わりにはならない。

## 05-033 WebSocketのバックプレッシャー

**仕組み：** WebSocketのバックプレッシャーは送信側の生成速度が相手や通信路の処理能力を超えないよう制御する考え方。

**実務上の注意：** 標準WebSocket APIには受信側の自動的なバックプレッシャー機構がない。送信側のbufferedAmountやアプリのキュー上限、低速クライアントへの方針を設計する。

## 05-034 WebSocket接続のスケーリング

**仕組み：** WebSocket接続のスケーリングは長寿命の接続を複数のサーバーへ分散し、異なるサーバーに接続する利用者へもイベントを配信する設計。

**実務上の注意：** Pub/Subなどによるサーバー間連携、接続先の偏り、デプロイ時の切断、再接続集中を考慮する。HTTPの要求数だけで容量を見積もらない。

## 05-035 SSE再接続間隔

**仕組み：** SSE再接続間隔はEventSourceが接続失敗後に再接続を試みるまでの待機時間。イベントストリームのretryフィールドでミリ秒単位の値を通知できる。

**実務上の注意：** ブラウザや通信状態により実際のタイミングは変わりうる。永久に再接続すべきでない場合の終了方針も設計する。

## 05-036 SSEのプロキシバッファリング

**仕組み：** SSEのプロキシバッファリングは中継装置が小さな応答データを一時的にまとめて転送する処理。イベント配信の遅延につながることがある。

**実務上の注意：** プロキシ、圧縮、アプリのフラッシュ処理、アイドルタイムアウトを区別して調べる。SSE用の経路で実測する。

## 05-037 ICE Candidate

**仕組み：** ICE CandidateはICEで接続確認に用いる通信候補。ローカルアドレス、STUNで得たアドレス、TURNの中継アドレスなどがある。

**実務上の注意：** 候補の情報を公開する範囲に注意する。候補が得られたことと相手との通信が成立したことは異なる。

## 05-038 ICE Restart

**仕組み：** ICE Restartは新しいICE資格情報などを使って接続候補の収集と確認をやり直す処理。ネットワーク変更やICE接続失敗への回復に利用できる。

**実務上の注意：** 相手との再ネゴシエーションや候補交換が必要。すべての通信障害をICE Restartだけで解決できるわけではない。

## 05-039 Simulcast

**仕組み：** Simulcastは同じ映像を異なる解像度やビットレートなどの複数ストリームとして送信する方式。SFUは受信者に合うストリームを選択できる。

**実務上の注意：** 送信側の帯域とエンコード負荷が増える。受信側の画面サイズや回線に応じた選択制御が必要。

## 05-040 Scalable Video Coding

**仕組み：** Scalable Video Codingは映像データを依存関係のある複数のレイヤーとして符号化し、一部のレイヤーで低い品質などの再生を可能にする方式。

**実務上の注意：** 独立した複数の符号化ストリームを用いるSimulcastと区別する。コーデックと中継装置の対応が必要。

## 05-041 Jitter Buffer

**仕組み：** Jitter Bufferは到着間隔のばらつきを吸収して音声・映像を滑らかに再生するためのバッファ。パケットの到着を一定時間待つことがある。

**実務上の注意：** バッファが大きいほど遅延が増える可能性がある。遅延と欠落のバランスを考えて品質を評価する。

## 05-042 WebRTC統計情報

**仕組み：** WebRTC統計情報はgetStatsなどから取得する通信品質、送受信、コーデック、接続経路などの測定情報。

**実務上の注意：** 累積値と一定期間の差分を区別する。パケット損失、RTT、ビットレート、フレームの停止などを組み合わせて原因を調べる。

## 05-043 permessage-deflate

**仕組み：** permessage-deflateはWebSocketメッセージの圧縮をハンドシェイクで交渉する拡張。圧縮コンテキストの扱いなども設定できる。

**実務上の注意：** 通信量を減らせる一方でCPUやメモリを消費する。秘密情報と外部入力が混ざる圧縮による情報漏えいリスクも考慮する。

## 関連図解

### WebSocketの開始と接続確認

```mermaid
sequenceDiagram
participant C as Client
participant S as Server
C->>S: HTTP Upgrade と Origin
S-->>C: 101 Switching Protocols
S->>C: Ping
C-->>S: Pong
C->>S: アプリメッセージ
```

### 再接続と状態復元

```mermaid
flowchart TD
A[接続中] --> B[切断を検出]
B --> C[バックオフとジッター]
C --> D[再接続・認証]
D --> E[欠落イベント取得または再同期]
E --> A
```

### ポーリングとSSE

```mermaid
sequenceDiagram
participant C as Client
participant S as Server
C->>S: 通常ポーリング
S-->>C: 現在の状態
C->>S: ロングポーリング
Note over S: 更新または期限まで待つ
S-->>C: 更新
C->>S: SSE接続
S-->>C: イベント1
S-->>C: イベント2
```

### ICEの経路選択

```mermaid
flowchart TD
A[端末A・端末B] --> G[候補収集]
G --> H[ローカル候補]
G --> S[STUNで観測した候補]
G --> T[TURN中継候補]
H --> C[候補ペアの接続確認]
S --> C
T --> C
C --> R[利用可能な経路を選択]
```

### WebRTCのシグナリングとメディア

```mermaid
sequenceDiagram
participant A as 端末A
participant S as Signaling Server
participant B as 端末B
A->>S: SDP Offer
S->>B: SDP Offer
B->>S: SDP Answer
S->>A: SDP Answer
A->>S: ICE Candidate
S->>B: ICE Candidate
Note over A,B: 候補交換と接続確認を双方で実施
A->>B: 確立した経路でメディア通信
```

### SFUとMCU

```mermaid
flowchart TD
A[参加者A] --> S[SFU: 選択転送]
B[参加者B] --> S
S --> C[個別ストリームを受信]
D[参加者D] --> M[MCU: 合成]
E[参加者E] --> M
M --> F[合成ストリームを受信]
```

### WebSocketの水平分散

```mermaid
flowchart TD
C1[Client A] --> N1[接続サーバー1]
C2[Client B] --> N2[接続サーバー2]
N1 <--> P[PubSub等の共有配信基盤]
N2 <--> P
```

### Web Pushの配信経路

```mermaid
flowchart LR
B[ブラウザ] -->|購読情報| A[アプリサーバー]
A --> P[Push Service]
P --> W[Service Worker]
W --> N[必要に応じ通知表示]
```

## 参考資料（確認候補）

- https://www.rfc-editor.org/rfc/rfc6455.html
- https://www.rfc-editor.org/rfc/rfc8441.html
- https://www.rfc-editor.org/rfc/rfc9220.html
- https://www.rfc-editor.org/rfc/rfc8445.html
- https://www.rfc-editor.org/rfc/rfc8489.html
- https://www.rfc-editor.org/rfc/rfc8656.html
- https://www.rfc-editor.org/rfc/rfc8866.html
- https://www.rfc-editor.org/rfc/rfc8831.html
- https://www.rfc-editor.org/rfc/rfc3550.html
- https://www.rfc-editor.org/rfc/rfc3711.html
- https://www.rfc-editor.org/rfc/rfc5764.html
- https://www.rfc-editor.org/rfc/rfc9147.html
- https://www.rfc-editor.org/rfc/rfc8838.html
- https://www.rfc-editor.org/rfc/rfc7692.html
- https://www.rfc-editor.org/rfc/rfc9297.html
- https://www.rfc-editor.org/rfc/rfc9000.html
- https://www.w3.org/TR/webrtc/
- https://www.w3.org/TR/webrtc-stats/
- https://html.spec.whatwg.org/multipage/server-sent-events.html
- https://websockets.spec.whatwg.org/
- https://www.w3.org/TR/webtransport/
- https://www.w3.org/TR/push-api/
- https://www.w3.org/TR/websub/
- https://socket.io/docs/v4/
