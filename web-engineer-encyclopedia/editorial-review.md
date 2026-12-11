# 編集レビュー：重複と掲載優先度

候補IDは初版の調査・レビューと照合できるよう残す。実務上の差がある場合は削除せず、説明の起点を一つに定める。名称が同じでも規格と実装が異なるものは別項目とする。

## 章をまたぐ同義・親子・応用

| 先に読む項目 | 別名・応用先 | 編集判断 |
|---|---|---|
| [27-004 バックプレッシャー](entries/27.md#term-27-004) | [05-033 WebSocketのバックプレッシャー](entries/11-realtime-expanded.md) | 一般原則とWebSocket APIでの制約。 |
| [27-004 バックプレッシャー](entries/27.md#term-27-004) | [41-019 バックプレッシャーと過負荷](entries/41.md#term-41-019) | 用語の定義は非同期処理に集約。障害対策側では過負荷時の選択に集中。 |
| [27-003 冪等性](entries/04-backend.md) | [03-008 HTTPメソッドの冪等性](entries/09-http-expanded.md) | 一般原則とHTTPメソッドの意味論。再試行の実装には別の条件がある。 |
| [27-003 冪等性](entries/04-backend.md) | [41-015 冪等な再試行](entries/41.md#term-41-015) | 一般原則と障害からの再試行における適用。 |
| [26-009 Idempotency Key](entries/32-api.md) | [61-001 決済の冪等性](entries/61.md#term-61-001) | キーの契約はAPI章で説明し、決済章では二重課金防止と照合に集中。 |
| [26-009 Idempotency Key](entries/32-api.md) | [61-021 Refund Idempotency](entries/61.md#term-61-021) | 既存のキー概念を再利用し、返金では部分返金・返金総額の制約に集中。 |
| [16-011 Stale While Revalidate](entries/22-pwa.md) | [34-019 stale-while-revalidate](entries/34.md#term-34-019) | 共通の更新パターン。PWA側の戦略とHTTPのCache-Control拡張は別の契約として併記。 |
| [04-017 TLS終端](entries/10-tls-expanded.md) | [44-013 ロードバランサーのTLS終端](entries/44.md#term-44-013) | 定義はTLS章に集約し、負荷分散章では再暗号化と後段の信頼境界に集中。 |
| [26-004 Webhook](entries/04-backend.md) | [61-017 決済Webhooks](entries/61.md#term-61-017) | 配信方式はAPI章に集約し、決済では注文状態・重複イベント・照合に集中。 |
| [26-033 Webhook再送](entries/32-api.md) | [61-019 決済のWebhook再送](entries/61.md#term-61-019) | 共通の再送規則はAPI章に集約し、決済章では状態の再取得との組み合わせを示す。 |
| [44-008 ヘルスチェック](entries/44.md#term-44-008) | [44-015 HTTPヘルスチェック](entries/44.md#term-44-015) | ヘルスチェックの総論とHTTP固有の判定。 |
| [44-008 ヘルスチェック](entries/44.md#term-44-008) | [44-016 TCPヘルスチェック](entries/44.md#term-44-016) | ヘルスチェックの総論とTCP接続だけで判定する例。 |
| [41-003 指数バックオフ](entries/41.md#term-41-003) | [41-027 Exponential Backoff with Jitter](entries/41.md#term-41-027) | 指数バックオフを親とし、ジッター付きは同時再試行の分散として扱う。 |
| [54-015 エラーバジェット](entries/54.md#term-54-015) | [48-018 エラーバジェットによる変更制御](entries/48.md#term-48-018) | 予算の定義は監視章、変更凍結などの運用判断は可用性章。 |

## 優先度を見直した項目

| 項目 | 変更 | 理由 |
|---|---|---|
| [26-005 OpenAPI](entries/32-api.md) | B → A | 仕様と実装を分けてAPIを学ぶため。 |
| [26-009 Idempotency Key](entries/32-api.md) | B → A | 再送と二重更新を区別する入口。 |
| [27-002 メッセージキュー](entries/27.md#term-27-002) | B → A | 受付と処理完了の違いを読む出発点。 |
| [27-004 バックプレッシャー](entries/27.md#term-27-004) | B → A | 滞留量・拒否・待機の判断が非同期処理全体につながる。 |
| [34-012 キャッシュ無効化](entries/34.md#term-34-012) | B → A | 正本と保存済みデータがずれる条件を説明する起点。 |
| [41-001 タイムアウト](entries/41.md#term-41-001) | B → A | 依存先を待ち続けない設計の起点。 |
| [41-002 リトライ](entries/41.md#term-41-002) | B → A | 安全な再実行と負荷増加を考える起点。 |
| [44-008 ヘルスチェック](entries/44.md#term-44-008) | B → A | 負荷分散と切替判断で共通の入口。 |
| [49-001 Rebase](entries/49.md#term-49-001) | B → A | Gitの変更単位を理解する出発点。 |
| [51-006 ロールバック](entries/51.md#term-51-006) | B → A | 変更を戻す条件をリリース前に設計する。 |
| [54-033 p95/p99](entries/54.md#term-54-033) | B → A | 平均では見えない応答の遅れを測る。 |
| [55-001 Core Web Vitals](entries/55.md#term-55-001) | B → A | 利用者の違和感を計測に結びつける。 |
| [58-001 ARIA](entries/58.md#term-58-001) | B → A | 要件・実装・評価の前提として読む。 |
| [61-001 決済の冪等性](entries/61.md#term-61-001) | B → A | 二重課金を防ぐ条件を理解する。 |
| [62-001 テナント分離](entries/62.md#term-62-001) | B → A | 認可やストレージの設計を分ける前提。 |

分類はWeb実務での前提度を示す。IPAの本文に現れないことを理由に優先度を上げない。最終的な掲載判断・印刷時の圧縮は別レビュー。

## 定義の共通化を原稿に反映した項目

両IDは索引に残し、別の章では適用上の違いだけを説明する。

| 応用側 | 定義を置く側 |
|---|---|
| [38-026 Circuit Breaker Patternと実装](entries/38.md#term-38-026) | [41-007 サーキットブレーカー](entries/41.md#term-41-007) |
| [34-041 Varyによるキャッシュ分離](entries/34.md#term-34-041) | [03-028 Vary](entries/09-http-expanded.md#03-028-vary) |
| [41-027 Exponential Backoff with Jitter](entries/41.md#term-41-027) | [41-003 指数バックオフ](entries/41.md#term-41-003) |
| [44-013 ロードバランサーのTLS終端](entries/44.md#term-44-013) | [04-017 TLS終端](entries/10-tls-expanded.md#04-017-tls終端) |
| [41-019 バックプレッシャーと過負荷](entries/41.md#term-41-019) | [27-004 バックプレッシャー](entries/27.md#term-27-004) |
