# 第6章 HTML：個別初稿

ブラウザがHTMLを解釈する仕組みと、Web開発での利用・注意点を中心に整理する。関連用語で図を共有。参考資料の逐条照合・図の描画検証は未完了。

## 06-001 HTMLパーサー

**仕組み：** HTMLパーサーはHTMLのバイト列から文字列を得て、トークン化とツリー構築によってDOMを形成する処理。読み込み途中でも処理が進み、文法上の誤りには仕様で定めた回復処理を行う。

**実務上の注意：** HTMLソースと実際のDOMは一致するとは限らない。開発者ツールのElementsとページのソースを比較して調べる。

## 06-002 DOCTYPE

**仕組み：** DOCTYPEはHTML文書の先頭に置かれる宣言。現代のHTMLでは<!doctype html>が標準モードでの表示を促す短い宣言として利用される。

**実務上の注意：** 現在のブラウザではDOCTYPEをDTD取得のための指定と考えない。宣言の欠落や古い形式により互換モードが選ばれる場合がある。

## 06-003 Quirks Mode

**仕組み：** Quirks Modeは古いWebページとの互換性を保つため、ブラウザが一部のCSSやレイアウトを標準モードとは異なる規則で処理する表示モード。

**実務上の注意：** 意図せず有効になると寸法などが想定と異なることがある。document.compatModeでBackCompatかCSS1Compatかを確認できるが、限定互換モードの詳細までは判別できない。

## 06-004 セマンティックHTML

**仕組み：** セマンティックHTMLは要素が持つ意味や役割に従って文書を構成する考え方。見出し、ナビゲーション、ボタン、フォームなどに適切な標準要素を使う。

**実務上の注意：** 見た目が同じでもbuttonとdivでは標準のキーボード操作や支援技術への情報提供が異なる。CSSで見た目を調整し、必要に応じアクセシブルネームも確認する。

## 06-005 DOMツリー

**仕組み：** DOMツリーはDocument、Element、Textなどのノードが親子関係によって構成される木構造。JavaScriptなどでノードの検索や追加、削除を行える。

**実務上の注意：** DOMツリーとレイアウト・アクセシビリティの各ツリーは別物。非表示要素や疑似要素、Shadow DOMによって対応関係が変わる。

## 06-006 フォーム送信

**仕組み：** フォーム送信はフォーム内の送信対象となるコントロールからエントリーリストを作り、method、action、enctypeなどの設定に従って送信する処理。

**実務上の注意：** ボタンごとのformactionなどで設定が変わる場合がある。クライアント側の制約検証に加え、サーバー側で入力と操作権限を検証する。

## 06-007 FormData

**仕組み：** FormDataはフォームの項目名と文字列・Blobなどの値を扱うWeb API。フォームから生成したりappendなどで値を追加したりできる。

**実務上の注意：** 同じ名前の複数値を保持できる。fetchでFormDataを本文に送る際はmultipart境界の生成をブラウザに任せる。JSON化するとファイルや重複値を適切に扱えない場合がある。

## 06-008 Constraint Validation

**仕組み：** Constraint Validationはrequired、pattern、minなどの制約に基づき入力値の妥当性をブラウザが確認する仕組み。checkValidity、reportValidityなどのAPIもある。

**実務上の注意：** セキュリティ境界ではなく入力支援である。プログラムによる送信方法などで検証が行われない場合があるため、サーバー側でも必ず検証する。

## 06-009 HTML Sanitizer

**仕組み：** HTML Sanitizerは信頼できないHTMLから危険な要素や属性などを除去し、安全なDOMへの挿入を支援する仕組み。標準APIやDOMPurifyなどのライブラリが利用候補となる。

**実務上の注意：** HTMLの除去処理と、単なるテキスト表示のためのエスケープを区別する。APIの対応状況と利用するコンテキストを確認し、独自の正規表現だけでHTMLを安全化しない。

## 06-010 Custom Elements

**仕組み：** Custom Elementsは開発者がHTML要素を定義できる仕組み。CustomElementRegistryへの登録と、要素が接続・切断された際のライフサイクルコールバックなどを利用する。

**実務上の注意：** 要素名や登録タイミング、属性変更と内部状態の同期に注意する。すべてのフレームワークでイベントやプロパティの扱いが同じとは限らない。

## 06-011 Shadow DOM

**仕組み：** Shadow DOMは通常のDOMとは分けられた部分木を要素に関連付け、コンポーネント内部の構造やスタイルをカプセル化する仕組み。

**実務上の注意：** CSSカスタムプロパティの継承や公開されたpartなど、境界を越える情報もある。closedモードであってもセキュリティ上の機密保護境界ではない。

## 06-012 Web Components

**仕組み：** Web Componentsは再利用可能なWeb標準コンポーネントを実現する技術群の総称。主にCustom Elements、Shadow DOM、templateやslotなどを組み合わせる。

**実務上の注意：** 各技術は独立して利用できる。フレームワークを必ず置き換えるものではなく、利用側へのAPI設計やアクセシビリティが必要。

## 06-013 Slot

**仕組み：** slotはShadow DOM内でホスト要素の子ノードを表示する位置を指定する要素。名前付きslotと既定slotなどを利用できる。

**実務上の注意：** 割り当てられたノードがShadow DOMへ物理的に移動するわけではない。assignedNodesやslotchangeなどで割り当て状態を確認できる。

## 06-014 Template

**仕組み：** template要素はすぐには通常のページ内容として描画されないHTMLの断片を保持する。contentプロパティでDocumentFragmentを取得し、複製などに利用できる。

**実務上の注意：** template内の内容をページに挿入すれば実行や表示に関する条件が変わりうる。信頼できないHTMLを保存しても自動で安全化されるわけではない。

## 06-015 iframe

**仕組み：** iframeは現在の文書内に別の文書を表示するための埋め込み要素。独立したナビゲーションやオリジンなどを持つ環境を作る。

**実務上の注意：** 別オリジンのDOMへ通常は自由にアクセスできない。sandbox、allow、frame-ancestors、postMessageの送受信元検証を用途に応じて設計する。

## 06-016 srcdoc

**仕組み：** srcdocはiframe内に表示するHTMLを属性として直接指定する機能。別のページURLを用意せず埋め込み文書を構成できる。

**実務上の注意：** 信頼できないHTMLを代入するとスクリプト実行などの危険がある。sandboxによる制約や適切な安全化を行い、同一オリジンになる条件も確認する。

## 06-017 dialog

**仕組み：** dialogはダイアログを表現するHTML要素。showModalでモーダルとして表示するとトップレイヤーや背景の操作制限などブラウザの機能を利用できる。

**実務上の注意：** open属性を直接設定するだけではshowModalと同じ動作にならない。見出し、初期フォーカス、閉じる操作、閉じた後のフォーカス復元を検証する。

## 06-018 Popover API

**仕組み：** Popover APIは補助的なUIを通常のレイアウトの外側のトップレイヤーなどに表示するための仕組み。popover属性と対応APIによって表示状態を制御できる。

**実務上の注意：** popoverは既定でモーダルダイアログではない。メニューのキーボード操作や意味付け、autoとmanualなどの挙動を用途に応じて設計する。

## 06-019 inert

**仕組み：** inertは要素とその対象となる子孫をユーザー操作やフォーカスなどから除外するHTMLの機能。非アクティブな画面領域に利用される。

**実務上の注意：** 単にCSSでクリックを無効化することとは異なる。要素を見えなくする属性ではないため、無効状態が視覚的にも分かるようにする。

## 06-020 ContentEditable

**仕組み：** contenteditableは要素の内容をブラウザ上で編集可能にする属性。リッチテキストやプレーンテキストの編集領域に利用される。

**実務上の注意：** 貼り付け内容、IME、選択範囲、Undo、アクセシビリティ、保存形式の検証が必要。ブラウザ生成のHTMLをそのまま信頼しない。

## 06-021 Responsive Images

**仕組み：** Responsive Imagesは画面や表示領域、画素密度などに応じて適切な画像を選択・表示する仕組み。srcset、sizes、pictureなどを利用する。

**実務上の注意：** CSSで画像を縮小するだけでは転送量を削減できない。画像の縦横寸法を指定して読み込み時のレイアウト変動を抑える。

## 06-022 srcset

**仕組み：** srcsetは画像候補と幅記述子または画素密度記述子を指定するHTML属性。ブラウザは表示条件などを考慮して候補を選ぶ。

**実務上の注意：** 幅記述子wと密度記述子xを混在させない。ブラウザが特定の候補を必ず選択するとは限らず、実際のcurrentSrcを確認する。

## 06-023 sizes

**仕組み：** sizesはsrcsetに幅記述子を指定する場合などに、想定する画像の表示幅をブラウザへ伝える属性。メディア条件に応じた値などを指定できる。

**実務上の注意：** CSSの実際の表示幅と大きくずれると、不必要に大きな画像や低解像度の画像が選ばれることがある。

## 06-024 picture

**仕組み：** pictureは条件別に画像ソースを指定する要素。sourceのmediaやtypeなどを利用して異なる構図や画像形式を選択でき、imgが実際の画像要素となる。

**実務上の注意：** 単に解像度を変える場合はimgのsrcsetで足りることも多い。代替テキストは通常imgに設定し、全候補で内容の意味が一致するようにする。

## 06-025 HTMLメタデータ

**仕組み：** HTMLメタデータは文書のタイトル、文字エンコーディング、ビューポート条件など、文書を説明・制御する情報。主にhead内のtitle、meta、linkなどで表現する。

**実務上の注意：** 設定項目ごとに役割と利用するブラウザ・検索サービスが異なる。descriptionやOGPの設定が検索順位や表示内容を保証するわけではない。

## 06-026 HTMLトークナイザ

**仕組み：** HTMLトークナイザはHTML文字列を状態機械に従って開始タグ、終了タグ、文字、コメントなどのトークンへ変換する処理。

**実務上の注意：** scriptなどでは通常のテキストと異なる解析規則が適用される。文字列の置換だけで任意のHTML構造を正しく解析しない。

## 06-027 HTMLツリー構築

**仕組み：** HTMLツリー構築はトークン列を挿入モードや開いている要素の情報に従ってDOMへ変換する処理。省略された要素の補完や不正な入れ子の修正なども行う。

**実務上の注意：** table内の不正な要素などがソースで記述した位置とは異なる場所に移動する場合がある。DOMを直接調べて不具合を切り分ける。

## 06-028 scriptのasyncとdefer

**仕組み：** scriptのasyncとdeferは外部クラシックスクリプトの読み込み・実行タイミングを変える属性。asyncは取得完了後に実行可能になり、deferは通常パース完了後に文書順で実行する。

**実務上の注意：** async同士の実行順序は保証されない。deferはDOMContentLoadedとの関係を持つ。インラインやモジュールでは規則が異なる。

## 06-029 Module Script

**仕組み：** Module Scriptはtype=moduleで指定するJavaScriptモジュール。importで参照する依存関係を読み込み、モジュールのスコープと評価規則に従って実行する。

**実務上の注意：** 一般にstrict modeで動作し、通常の外部クラシックスクリプトと取得条件や実行順が異なる。適切なMIMEタイプとクロスオリジン条件を確認する。

## 06-030 Import Maps

**仕組み：** Import MapsはブラウザがJavaScriptモジュールの指定子を実際のURLなどに解決するための対応表。bare specifierをURLに結び付ける用途などがある。

**実務上の注意：** パッケージマネージャーやバンドラーの全機能を提供するわけではない。マップの適用順序、スコープ、対象ブラウザを確認する。

## 06-031 フォームのsuccessful controls

**仕組み：** フォームのsuccessful controlsはフォーム送信データに含まれる条件を満たすコントロールを指す従来の用語。現在のHTML仕様ではエントリーリストの構築アルゴリズムなどで規定する。

**実務上の注意：** nameのない項目やdisabledの項目、未選択のチェックボックスなどは一般に送信されない。readonlyとの違い、押した送信ボタンの値、重複名の扱いを確認する。

## 06-032 DOM属性とプロパティ

**仕組み：** DOM属性とプロパティはHTML上の属性値とJavaScriptから操作するオブジェクトのプロパティという異なる概念。一部は反映関係を持つが常に一致するとは限らない。

**実務上の注意：** inputのvalue属性と現在のvalueプロパティ、checked属性とcheckedプロパティを区別する。Boolean属性は文字列falseを指定しても存在すれば真として扱われるものがある。

## 06-033 HTML Entity

**仕組み：** HTML Entityは文字参照の通称。&amp;や&lt;のような名前付き文字参照、数値文字参照などによって文字をHTML構文内で表現する。

**実務上の注意：** HTMLの文字参照はURLエンコードやJavaScriptのエスケープとは別。属性値やスクリプトなど出力コンテキストに応じた処理が必要。

## 関連図解

### HTMLの解析とDOM構築

```mermaid
flowchart LR
A[HTMLバイト列] --> B[文字列]
B --> T[トークナイザ]
T --> C[ツリー構築]
C --> D[DOM]
D --> R[後続のスタイル計算・レイアウト等]
```

### フォーム送信の流れ

```mermaid
flowchart TD
A[利用者の送信操作] --> V{制約検証を行う場合は成功か}
V -->|いいえ| E[入力エラー表示]
V -->|はい| F[フォームのエントリーリスト構築]
F --> M[method・action・enctypeに従う送信]
M --> S[サーバーで再検証・認可]
```

### Web Componentsの構造

```mermaid
flowchart TD
H[カスタム要素のホスト] --> L[Light DOMの子要素]
H --> S[Shadow Root]
S --> I[内部要素とスタイル]
S --> T[slot]
L -.->|割り当て| T
```

### 埋め込み文書とオリジン

```mermaid
flowchart LR
A[親文書] --> F[iframeの別文書]
A <-->|許可条件を検証するpostMessage| F
A -.->|別オリジンのDOM直接操作は制限| F
```

### レスポンシブ画像の候補選択

```mermaid
flowchart TD
P[picture / img] --> M[media・type条件など]
M --> S[srcsetとsizesの候補]
S --> B[表示幅・画素密度などをブラウザが評価]
B --> I[画像を選択して取得]
```

### クラシックスクリプトの取得・実行

```mermaid
flowchart TD
P[HTML解析中にscriptを発見] --> A[通常: 取得と実行で解析を待たせる場合]
P --> B[async: 並行取得し準備後に実行]
P --> C[defer: 並行取得し解析完了後に文書順で実行]
```

## 参考資料（確認候補）

- https://html.spec.whatwg.org/multipage/parsing.html
- https://html.spec.whatwg.org/multipage/forms.html
- https://html.spec.whatwg.org/multipage/form-control-infrastructure.html
- https://html.spec.whatwg.org/multipage/custom-elements.html
- https://html.spec.whatwg.org/multipage/scripting.html
- https://html.spec.whatwg.org/multipage/images.html
- https://html.spec.whatwg.org/multipage/interactive-elements.html
- https://dom.spec.whatwg.org/
- https://wicg.github.io/sanitizer-api/
- https://www.w3.org/WAI/ARIA/apg/
- https://developer.mozilla.org/en-US/docs/Web/API/FormData
- https://developer.mozilla.org/en-US/docs/Web/API/Document/compatMode
