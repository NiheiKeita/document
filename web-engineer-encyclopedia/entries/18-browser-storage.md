# 第12章 ブラウザストレージ：補足用語の個別初稿

関連用語で図を共有。出典の逐条照合・対応バージョン・描画検証は未完了。

## 12-003 SessionStorage

**仕組み：** SessionStorageはオリジンとトップレベルの閲覧コンテキストに関連付けられた文字列型の保存領域。

**実務上の注意：** 再読み込み後も残りうるがタブ間の共有を前提にしない。秘密情報の保存にはXSSの影響を考慮する。

## 12-004 IndexedDB

**仕組み：** IndexedDBはブラウザ内で構造化データを非同期に保存・検索するデータベース。

**実務上の注意：** 大規模なデータやオフライン処理に向く。スキーマ変更、トランザクション、容量制限を扱う。

## 12-005 Cache API

**仕組み：** Cache APIはRequestとResponseの組を明示的に保存・取得するAPI。

**実務上の注意：** HTTPキャッシュとは独立している。保存期限や更新、削除をアプリで設計する。

## 12-006 Storage API

**仕組み：** Storage APIはオリジンなどに関連するストレージの使用量推定や永続化の要求等を提供する。

**実務上の注意：** estimateの値は厳密な空き容量ではない。利用環境による違いを考慮する。

## 12-007 Storage Quota

**仕組み：** Storage Quotaはブラウザがストレージの利用量に課す制限。

**実務上の注意：** 固定容量を全ブラウザに仮定しない。書き込み失敗を処理し、不要データを削除する。

## 12-008 Storage Eviction

**仕組み：** Storage Evictionは容量不足等の際にブラウザが保存データを削除する処理。

**実務上の注意：** ローカルデータを唯一の恒久的な記録にしない。再取得や同期を設計する。

## 12-009 Storage Partitioning

**仕組み：** Storage Partitioningはトップレベルサイト等の条件を追加してストレージや関連状態を分離する仕組み。

**実務上の注意：** 同一オリジンのiframeでも埋め込み元によって状態が共有されないことがある。

## 12-010 Origin Private File System

**仕組み：** Origin Private File Systemはオリジンに関連付けられた非公開のファイル保存領域。

**実務上の注意：** 利用者の通常のファイルシステムとは別。容量、削除、同期アクセスハンドルの利用条件を確認する。

## 12-011 永続ストレージ

**仕組み：** 永続ストレージは通常の自動削除から保護されるようブラウザに要求できるストレージの区分。

**実務上の注意：** persistの成功は無制限容量や利用者による削除への耐性を保証しない。

## 12-012 HTTPキャッシュとCache APIの違い

**仕組み：** HTTPキャッシュはHTTPの鮮度・再検証規則に基づいて動作し、Cache APIはアプリが応答を明示管理する。

**実務上の注意：** Cache APIで保存した応答はCache-Controlだけで自動更新されるわけではない。

## 12-013 Cookieのサイズ制限

**仕組み：** Cookieのサイズ制限はCookie単体や個数、ヘッダー等に関する実装上の制約。

**実務上の注意：** 大きなデータ保存には不向き。要求ごとの送信量やブラウザ、中継機器の上限を考慮する。

## 12-014 IndexedDB Transaction

**仕組み：** IndexedDB Transactionは対象ストアに対する操作をまとめて成功または中止させる単位。

**実務上の注意：** 任意の外部I/Oをawaitするとトランザクションが非アクティブになることがある。

## 12-015 IndexedDB Object Store

**仕組み：** IndexedDB Object Storeはキーによってレコードを管理するデータの集合。

**実務上の注意：** キーの設計やスキーマの更新はバージョン変更トランザクションを考慮する。

## 12-016 IndexedDB Index

**仕組み：** IndexedDB Indexはオブジェクトストアの値から抽出したキーで効率的にレコードを検索する構造。

**実務上の注意：** 複合キーやunique等の制約を確認する。索引追加には更新コストもある。

## 12-017 Storage Access API

**仕組み：** Storage Access APIは埋め込まれた文書が制限された非分割ストレージへのアクセス等を要求する機能。

**実務上の注意：** 権限や利用者操作、ブラウザの方針に依存する。追跡防止を無条件に解除できない。

## 12-018 Storage Buckets

**仕組み：** Storage Bucketsはストレージを名前付きの区分に分け、データの管理方針を整理するための機能。

**実務上の注意：** 仕様や実装の対応状況を確認する。バケット単位の永続性や削除条件を保証と誤解しない。

## 12-019 タブ間のストレージイベント

**仕組み：** タブ間のstorageイベントはWeb Storageが別の関連文書から変更された際に通知される仕組み。

**実務上の注意：** 変更元の文書自身には通常通知されない。原子的な分散更新や信頼性のあるイベント履歴ではない。

## 関連図解

### ストレージの選択

```mermaid
flowchart TD
A[保存したいデータ] --> B[小さな文字列: Web Storage]
A --> C[構造化データ: IndexedDB]
A --> D[HTTP応答: Cache API]
A --> E[バイナリファイル: OPFS]
A --> F[HTTPで送信する状態: Cookie]
```

### IndexedDBの構造

```mermaid
flowchart TD
D[Database] --> T[Transaction]
T --> S[Object Store]
S --> R[Recordと主キー]
S --> I[Index]
I --> R
```

### 分割ストレージ

```mermaid
flowchart TD
A[トップレベルサイトA] --> X[埋め込みXの保存領域A]
B[トップレベルサイトB] --> Y[埋め込みXの保存領域B]
```

## 参考資料（確認候補）

- https://storage.spec.whatwg.org/
- https://w3c.github.io/IndexedDB/
- https://html.spec.whatwg.org/multipage/webstorage.html
- https://fs.spec.whatwg.org/
- https://w3c.github.io/ServiceWorker/
- https://privacycg.github.io/storage-access/
