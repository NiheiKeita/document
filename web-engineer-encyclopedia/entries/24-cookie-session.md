# 第18章 Cookie・セッション：補足用語の個別初稿

防御の役割と信頼境界を区別する。関連用語で図を共有。出典の逐条照合・対応環境・描画検証は未完了。

## 18-004 Domain属性

**仕組み：** Domain属性はCookieを送信する対象ドメインの範囲を指定する。適切な親ドメインを指定するとそのサブドメインにも送信されうる。

**実務上の注意：** 公開サフィックスなどには制約がある。共有不要なCookieではDomainを省略し対象ホストに限定する。

## 18-005 Path属性

**仕組み：** Path属性はCookieを送信する要求パスの範囲を指定する。

**実務上の注意：** 同一オリジンのJavaScript等からのアクセスを完全に隔離するセキュリティ境界ではない。異なるアプリ間の分離にはオリジン等を検討する。

## 18-006 Expires

**仕組み：** ExpiresはCookieの有効期限を日時で指定する属性。

**実務上の注意：** クライアントの時刻やブラウザの保存方針の影響がある。サーバー側セッションの期限とは独立している。

## 18-007 Max-Age

**仕組み：** Max-AgeはCookieの有効期間を秒で指定する属性。Expiresと併記された場合は通常Max-Ageが優先される。

**実務上の注意：** ゼロ以下は削除に使われる。削除時は対象Cookieの名前、ドメイン、パスなどを一致させる。

## 18-008 First-Party Cookie

**仕組み：** First-Party Cookieは閲覧中のトップレベルサイトとの関係で第一者の文脈にあるCookieを指す。

**実務上の注意：** Cookie固有の固定分類ではなく利用文脈に依存する。同一サイトと同一オリジンを区別する。

## 18-009 Third-Party Cookie

**仕組み：** Third-Party Cookieは異なるサイトの埋め込み等、第三者の文脈で送受信されるCookieを指す。

**実務上の注意：** ブラウザの追跡防止や利用者設定による制限がある。埋め込み認証や決済の代替経路を検証する。

## 18-010 Partitioned Cookie

**仕組み：** Partitioned Cookieはトップレベルサイトなどの分割キーと関連付けて保存するCookie。異なる埋め込み元の状態を分離できる。

**実務上の注意：** 同一オリジンの埋め込みでも親サイト間で共有できるとは限らない。Secure等の利用条件を確認する。

## 18-011 CHIPS

**仕組み：** CHIPSはCookies Having Independent Partitioned State。第三者の文脈等でCookieをトップレベルサイトごとに分割する仕組み。

**実務上の注意：** Partitioned属性に関する項目と統合候補。利用環境の対応状況と既存の認証設計への影響を確認する。

## 18-012 Host-only Cookie

**仕組み：** Host-only CookieはDomain属性を省略した場合などに、設定元のホストと一致する要求だけを送信対象にするCookie。

**実務上の注意：** サブドメイン間の共有が不要なセッションCookieに適する。ポート番号によるCookie分離は保証されない。

## 18-013 Cookie Prefix

**仕組み：** Cookie Prefixは__Secure-や__Host-などの名前の接頭辞に応じ、一定の属性条件をブラウザに要求する仕組み。

**実務上の注意：** 接頭辞だけでは十分ではない。Secure、HttpOnly、SameSiteなどの用途別設定とサーバー認可を組み合わせる。

## 18-014 セッションID

**仕組み：** セッションIDはサーバーが利用者のセッション状態を識別するための値。通常は十分に予測困難なランダム値などを使用する。

**実務上の注意：** 取得したIDが本人性の根拠になる場合があるため、URLやログへ露出させない。サーバー側で状態と期限を検証する。

## 18-015 セッションローテーション

**仕組み：** セッションローテーションはログインや権限変更等の際にセッションIDを新しい値へ切り替える処理。

**実務上の注意：** 古いIDを無効化し、必要な状態だけ安全に移行する。複数タブや同時要求での動作も検証する。

## 18-016 セッションストア

**仕組み：** セッションストアはセッションIDに対応する利用者情報、期限等を保持する保存先。DBやRedis等が利用される。

**実務上の注意：** 複数のアプリサーバーでの共有、障害時の処理、容量、期限削除を設計する。機密情報を必要以上に保存しない。

## 18-017 セッション有効期限

**仕組み：** セッション有効期限は認証済み状態を維持できる期間を定める。アイドル期限と絶対期限などを組み合わせる場合がある。

**実務上の注意：** CookieのExpiresだけに依存せず、サーバーで期限を検証する。高リスク操作には再認証も検討する。

## 18-018 CSRFトークン

**仕組み：** CSRFトークンは要求が正当な利用文脈で生成されたことを確認するための予測困難な値等を用いる対策。

**実務上の注意：** セッションとの関連付けや適切な検証が重要。URLへの露出を避け、SameSiteやOrigin検証と組み合わせる。

## 18-019 Double Submit Cookie

**仕組み：** Double Submit CookieはCookie側と要求側のトークンを照合するCSRF対策の方式。

**実務上の注意：** 単純な一致確認だけではCookie注入等に弱い場合がある。セッションと結び付けた署名付き方式など検証済みの実装を利用する。

## 18-020 Cookieの送信条件

**仕組み：** Cookieの送信条件はドメイン、パス、Secure、SameSite、期限、分割条件、Fetchのcredentials、ブラウザ方針などで決まる。

**実務上の注意：** オリジンが同じことだけで全Cookieの送信は決まらない。DevToolsで対象要求と除外理由を確認する。

## 18-021 SameSite LaxとStrictとNone

**仕組み：** SameSiteのStrictはクロスサイト文脈の送信を厳しく制限し、Laxは一定のトップレベル遷移等を許容する。Noneはクロスサイト利用を許容する指定で通常Secureが必要。

**実務上の注意：** 属性省略時の既定値や例外は実装差がある。外部認証やリンク遷移を実際に試験する。

## 18-022 Cookieの__Host-接頭辞

**仕組み：** __Host-接頭辞は対応ブラウザでSecure、Path=/、Domain属性なし等の条件を満たすCookieに限定する仕組み。

**実務上の注意：** サブドメインによるCookie上書き等への防御に役立つ。HttpOnlyやSameSiteは別に設定する。

## 18-023 セッションの失効

**仕組み：** セッションの失効はログアウト、期限切れ、権限変更、漏えい対応等で認証状態を無効にする処理。

**実務上の注意：** クライアントのCookie削除だけでは盗まれたIDの再利用を防げない。サーバー側の失効を行う。

## 18-024 セッションのアイドルタイムアウト

**仕組み：** アイドルタイムアウトは一定時間利用されなかったセッションを終了する制御。

**実務上の注意：** 定期ポーリング等を利用者の活動とみなすかを明確にする。絶対期限や再認証と組み合わせる。

## 関連図解

### Cookie送信条件

```mermaid
flowchart TD
A[要求を送信] --> D{ドメイン・パス・期限の条件}
D -->|満たす| S{Secure・SameSite等の条件}
S -->|満たす| C{資格情報モード・分割・ブラウザ方針}
C -->|満たす| Y[対象Cookieを送信]
D -->|不成立| N[送信しない]
S -->|不成立| N
C -->|不成立| N
```

### サーバーセッション

```mermaid
sequenceDiagram
participant B as Browser
participant A as App
participant S as Session Store
B->>A: ログイン
A->>S: セッション生成
A-->>B: Set-CookieでIDを発行
B->>A: Cookie付き要求
A->>S: IDと期限等を検証
S-->>A: セッション情報
```

### セッションの更新と失効

```mermaid
flowchart LR
A[認証前ID] -->|ログイン| B[新しいID]
A --> X[旧ID失効]
B -->|ログアウト・期限等| Z[失効]
```

### CSRF対策の考え方

```mermaid
flowchart TD
R[状態を変更する要求] --> A[セッション認証]
A --> C[CSRF対策の検証]
C --> P[対象資源の認可]
P --> V[入力・業務ルールの検証]
V --> S[更新]
```

## 参考資料（確認候補）

- https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html
- https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie
- https://privacysandbox.google.com/cookies/chips
- https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html
- https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html
