# 第7章 CSS：個別初稿

CSSの仕様上の処理と、実装・設計上の手法を区別して記載する。関連用語で図を共有。参考資料の逐条照合・図の描画検証は未完了。

## 07-001 詳細度

**仕組み：** 詳細度は同じ優先順位の宣言同士を比較するためのセレクターの重み。ID、クラス等、型セレクター等の個数を順に比較し、:where()の詳細度はゼロになる。

**実務上の注意：** !importantやレイヤーの順位を先に評価するため、IDを増やしても必ず勝つわけではない。

## 07-002 カスケード

**仕組み：** カスケードは同じプロパティに複数の宣言が適用される場合に、出所・重要度、レイヤー、詳細度、スコープの近さ、記述順などで採用する値を決める処理。

**実務上の注意：** 開発者ツールで打ち消された宣言と採用理由を確認し、無秩序な!importantの追加を避ける。

## 07-003 継承

**仕組み：** 継承は親要素の算出値などを子要素が受け取る仕組み。colorなどは通常継承し、marginなどは通常継承しない。inheritで明示指定もできる。

**実務上の注意：** 継承とセレクターの適用は別。unsetは継承されるプロパティかどうかで挙動が変わる。

## 07-004 Cascade Layers

**仕組み：** Cascade Layersは@layerで宣言群のカスケード上の順位を設計する機能。通常宣言では後のレイヤーが優先され、レイヤー外の通常宣言はレイヤー内より優先される。

**実務上の注意：** 重要宣言ではレイヤー順位が逆転する。ライブラリやリセット、アプリのスタイルの順序を初期段階で定義する。

## 07-005 CSS Variables

**仕組み：** CSS VariablesはCSSカスタムプロパティを指す通称。--colorなどで宣言しvar()で参照する。通常は継承し、@propertyで型や初期値、継承の有無を定義できる。

**実務上の注意：** 通常の変数のような単純な文字列置換とみなさない。未定義時のフォールバックと算出値の段階での無効化を区別する。

## 07-006 Computed Value

**仕組み：** Computed Valueはカスケード・継承等を経てプロパティごとの規則で算出された値。相対値の一部を解決するが、レイアウト依存の値が残ることもある。

**実務上の注意：** getComputedStyleが返すのは仕様上のresolved valueであり、すべてが厳密なcomputed valueとは限らない。

## 07-007 Used Value

**仕組み：** Used Valueはレイアウト等に必要な情報を使って算出値から決定される実際の処理に用いる値。例えば利用可能な幅から具体的な寸法が決まる。

**実務上の注意：** 端末上の丸め等を経たactual valueとも区別する。CSSの指定値と見た目の寸法が違う理由を調べる助けになる。

## 07-008 Box Model

**仕組み：** Box Modelは要素のボックスを内容領域、padding、border、marginに分けて扱うモデル。

**実務上の注意：** 背景や境界、占有する空間の範囲を区別する。marginの相殺やインラインボックスなど単純な矩形の足し算にならない場合もある。

## 07-009 Box Sizing

**仕組み：** Box Sizingはwidthやheightがどの領域の寸法を指定するかを決める。content-boxは内容領域、border-boxは通常paddingとborderを含む。

**実務上の注意：** marginはどちらにも含まれない。共通のbox-sizing設定と外部コンポーネントの差に注意する。

## 07-010 Containing Block

**仕組み：** Containing Blockはボックスの位置や寸法を計算する基準となる矩形。position、transformなどの条件に応じてどの祖先が基準になるかが変わる。

**実務上の注意：** absoluteやfixedが必ず直近の親や画面を基準にするわけではない。祖先のtransform等も調べる。

## 07-011 Stacking Context

**仕組み：** Stacking Contextは重なり順を独立して計算する単位。positionとz-indexの組み合わせ、opacity、transformなどにより生成される。

**実務上の注意：** 子のz-indexを大きくしても祖先のスタッキングコンテキストを越えられない。トップレイヤーも別に考える。

## 07-012 BFC

**仕組み：** BFCはBlock Formatting Context。ブロックボックスの配置やfloatの影響範囲などを扱う独立した整形文脈。display:flow-rootなどで確立できる。

**実務上の注意：** floatを内包させるためにoverflow:hiddenを使うとクリッピング等の副作用がある。目的に適した指定を選ぶ。

## 07-013 Formatting Context

**仕組み：** Formatting Contextはボックスがどのレイアウト規則に従って配置されるかを表す概念。ブロック、インライン、フレックス、グリッドなどの文脈がある。

**実務上の注意：** 同じdisplayでも外側と内側の表示型を区別する。マージンや伸縮の規則は文脈によって異なる。

## 07-014 Margin Collapsing

**仕組み：** Margin Collapsingは一定条件を満たすブロックの隣接する縦方向のマージンが一つにまとめられる現象。親子間や空のブロックでも発生しうる。

**実務上の注意：** 常に二つの値の最大になるわけではなく負の値も考慮する。フレックス・グリッドのアイテム間では通常相殺しない。

## 07-015 Flexbox

**仕組み：** Flexboxは主軸と交差軸を基準とするレイアウトモデル。flex-basis、grow、shrinkなどから利用可能な空間の配分を決める。

**実務上の注意：** 既定の最小サイズが要素の縮小を妨げることがある。長い文字列で崩れる場合はmin-width:0などが適切か確認する。

## 07-016 Grid

**仕組み：** Gridは行と列のトラックを持つ二次元レイアウトモデル。明示的・暗黙的なトラックやfr、minmaxなどを利用して配置と寸法を決める。

**実務上の注意：** frは単純に親幅を等分する単位ではない。最小サイズやgap、固定トラック等の制約を含めて配分される。

## 07-017 Subgrid

**仕組み：** Subgridは子グリッドが親グリッドの行または列のトラック構造を利用する機能。複数のカード内部の見出し位置などを揃えられる。

**実務上の注意：** ネストした独立グリッドとはサイズ決定の関係が異なる。対象の軸、gap、暗黙トラックの扱いを確認する。

## 07-018 Container Queries

**仕組み：** Container Queriesは祖先のクエリコンテナのサイズや条件に応じてスタイルを変更する機能。サイズクエリではcontainer-typeなどを使って対象を指定する。

**実務上の注意：** 画面全体ではなくコンポーネントの利用可能領域に応じた設計ができる。コンテナ自体のサイズ指定と子のクエリ条件を区別する。

## 07-019 Media Queries

**仕組み：** Media Queriesはビューポート寸法、出力媒体、利用者の設定などの条件によってスタイルを切り替える機能。

**実務上の注意：** 端末機種を決め打ちせずレイアウトが崩れる境界を選ぶ。prefers-reduced-motionなどの利用者設定にも対応する。

## 07-020 Logical Properties

**仕組み：** Logical Propertiesはinline-size、margin-block-startなど、文字の進行方向を基準に寸法や余白を指定する機能。

**実務上の注意：** left/rightの物理方向指定と混在すると意図しない上書きが起こる場合がある。RTLや縦書きでも確認する。

## 07-021 Writing Mode

**仕組み：** Writing Modeはテキストの行方向・ブロック進行方向を定める機能。writing-mode、direction、text-orientationなどが関係する。

**実務上の注意：** 横書き前提で固定幅や左右の余白を決めると縦書きやRTLで問題が起こる。論理プロパティを検討する。

## 07-022 Intrinsic Sizing

**仕組み：** Intrinsic Sizingは内容自体の寸法特性を利用してボックスのサイズを決める考え方。min-contentやmax-content、fit-contentなどで指定できる。

**実務上の注意：** 長い改行不能文字列や画像の自然寸法がレイアウトを押し広げる場合がある。利用可能幅と内容由来の制約を分ける。

## 07-023 Viewport Units

**仕組み：** Viewport Unitsはvw、vhなどビューポートの寸法に対する割合で長さを指定する単位。論理方向のvi、vbもある。

**実務上の注意：** 100vwはスクロールバー等の条件により横方向のはみ出しを招く場合がある。スマートフォンではブラウザUIによる高さの変化にも注意する。

## 07-024 Dynamic Viewport Units

**仕組み：** Dynamic Viewport Unitsはdvh、dvwなど動的なビューポート寸法を基準とする単位。小・大ビューポートに対応するsvh、lvhなどもある。

**実務上の注意：** 動的単位はブラウザUIの変化に応じてレイアウトが変わりうる。常に画面に収めたいUIと高さを安定させたいUIで使い分ける。

## 07-025 Scroll Snap

**仕組み：** Scroll Snapはスクロール操作の終了位置を指定した位置に吸着させる仕組み。scroll-snap-type、scroll-snap-align等を利用する。

**実務上の注意：** 強制吸着により長いコンテンツの途中が読みにくくならないよう、キーボード操作や拡大表示も検証する。

## 07-026 Scroll Anchoring

**仕組み：** Scroll Anchoringは画面上部の内容のサイズが変化した際などに、閲覧中の位置が不意にずれないようスクロール位置を調整する仕組み。

**実務上の注意：** overflow-anchorで対象を制御できる場合がある。チャットの末尾固定など独自のスクロール制御との競合を調べる。

## 07-027 Scroll-driven Animations

**仕組み：** Scroll-driven Animationsはスクロール進捗や要素が表示領域を通過する進捗をアニメーションの時間軸として利用する仕組み。

**実務上の注意：** スクロールイベントごとにJavaScriptで全要素を更新する必要を減らせる場合がある。対応状況と動きの軽減設定を考慮する。

## 07-028 View Transitions

**仕組み：** View Transitionsは画面状態の変更前後の見た目を利用して視覚的な遷移を作る仕組み。同一文書内と文書間の遷移に関する機能がある。

**実務上の注意：** 実DOMの移動や状態保存を自動的に保証しない。対応ブラウザ、遷移名、操作性、reduced motionへの対応を確認する。

## 07-029 CSS Houdini

**仕組み：** CSS HoudiniはCSSエンジンの一部の機能を拡張・利用するAPI群の総称。Properties and Values APIやPaint APIなどがある。

**実務上の注意：** すべての構想・APIが同じ対応状況ではない。通常のCSSで実現できる場合と拡張が必要な場合を分ける。

## 07-030 CSS Modules

**仕組み：** CSS ModulesはCSSクラス名などをモジュール単位で局所化するビルドツール等の仕組み。ソース上の名前を生成された名前へ対応付けて利用する。

**実務上の注意：** Shadow DOMによる完全なスタイル境界とは異なる。継承、グローバルルール、ビルド環境ごとの設定が影響する。

## 07-031 CSS-in-JS

**仕組み：** CSS-in-JSはJavaScript等のコードとスタイル定義を組み合わせる手法の総称。実行時のCSS生成やビルド時抽出など複数の実装方式がある。

**実務上の注意：** 実行時コスト、SSR時のスタイル挿入、CSP、キャッシュ、型チェックをライブラリごとに比較する。

## 07-032 Utility-first CSS

**仕組み：** Utility-first CSSは余白、色、表示形式など小さな役割を持つクラスを組み合わせてUIを構築する手法。

**実務上の注意：** クラスの再利用とデザイン規約を整える。動的に組み立てたクラス名がビルド時の抽出対象になるか確認する。

## 07-033 Design Tokens

**仕組み：** Design Tokensは色、余白、文字サイズなどのデザイン判断を再利用可能な名前付きデータとして管理する考え方。

**実務上の注意：** 値そのものを表す原始トークンと用途を表す意味的トークンを分けるとテーマ変更に対応しやすい。第15章のデザイントークンと統合候補。

## 07-034 CSS Containment

**仕組み：** CSS Containmentは要素のサイズ、レイアウト、スタイル、ペイントに関する影響範囲を限定する仕組み。ブラウザの最適化やコンテナクエリの前提に関係する。

**実務上の注意：** 指定によって寸法計算やはみ出し、位置の基準などが変わりうる。性能のために無条件で全要素へ指定しない。

## 07-035 content-visibility

**仕組み：** content-visibilityは要素の内容のレンダリングを必要に応じて省略できるようにするプロパティ。autoでは画面外の処理を省略しやすくする。

**実務上の注意：** DOMから削除する機能ではない。スクロール時の位置ずれを抑えるためcontain-intrinsic-sizeなども検討し、実際の性能を測る。

## 07-036 CSS Nesting

**仕組み：** CSS NestingはCSSルールの内部に関連するセレクターやルールを入れ子に記述できる標準機能。&で親セレクターとの関係を表現できる。

**実務上の注意：** Sassなどのプリプロセッサーとすべて同じ構文・詳細度になるわけではない。深い入れ子による保守性低下にも注意する。

## 07-037 CSS Scope

**仕組み：** CSS Scopeは@scopeでスタイルルールの適用対象となるDOMの範囲を指定する機能。スコープの開始点や必要に応じ終了境界を定義する。

**実務上の注意：** Shadow DOMのような完全な隔離ではなく、通常のカスケード規則と組み合わせて作用する。対応状況と優先度を確認する。

## 07-038 CSS Anchor Positioning

**仕組み：** CSS Anchor Positioningはある要素をアンカーとして、別の位置指定要素を関連付けて配置する仕組み。吹き出しやメニューの位置決定などに利用できる。

**実務上の注意：** 画面端での代替位置、スクロール、トップレイヤー、非対応環境でのフォールバックを検証する。

## 07-039 CSS AnimationとTransition

**仕組み：** CSS Animationはキーフレームなどによる時間経過に沿った変化、Transitionはプロパティ値の変化に対する補間を扱う。

**実務上の注意：** 補間可能なプロパティや描画負荷は異なる。transform等でも必ず低負荷になるとは限らず、実測と動きの軽減設定が必要。

## 07-040 CSS Reset

**仕組み：** CSS Resetはブラウザ既定のスタイル差を減らすために、余白などの初期表示を明示的に変更する手法。

**実務上の注意：** 有用なフォーカス表示やリストの意味などを無条件に失わせない。変更範囲とアクセシビリティを確認する。

## 07-041 CSS Normalization

**仕組み：** CSS Normalizationはブラウザ間の既定スタイルの差を調整しつつ、有用な既定値をなるべく保持する手法。

**実務上の注意：** 全ブラウザの表示を完全に同一にするものではない。リセットと組み合わせる場合は重複する宣言やレイヤー順を整理する。

## 07-042 CSS Typed OM

**仕組み：** CSS Typed OMはCSSの値を単なる文字列でなく型付きのオブジェクトとして操作するAPI群。単位付きの数値やスタイルマップなどを扱える。

**実務上の注意：** 利用可能なプロパティやAPIの対応状況を確認する。従来のstyleやgetComputedStyleとの違いを把握する。

## 関連図解

### カスケードの比較順（概略）

```mermaid
flowchart TD
A[適用条件に合う宣言] --> B[出所・重要度・レイヤー等]
B --> C[詳細度]
C --> D[スコープの近さ]
D --> E[記述順]
E --> F[カスケードで選ばれた値]
```

### 値が決まる段階

```mermaid
flowchart LR
A[宣言値] --> B[カスケード値]
B --> C[指定値]
C --> D[算出値]
D --> E[使用値]
E --> F[実際値]
```

### ボックスモデル

```mermaid
flowchart TD
M[Margin: 外側の余白] --> B[Border: 境界]
B --> P[Padding: 内側の余白]
P --> C[Content: 内容]
C -.-> X[content-boxの幅]
B -.-> Y[border-boxの幅]
```

### 重なり順の境界

```mermaid
flowchart TD
R[親コンテキスト] --> A[Context A: z-index 1]
R --> B[Context B: z-index 2]
A --> A1[子: z-index 9999]
B --> B1[子: z-index 0]
A1 -.-> N[子の値だけではAとBの順序を越えない]
```

### FlexboxとGrid

```mermaid
flowchart LR
F[Flexbox] --> A[主軸上の空間配分]
G[Grid] --> B[行・列トラックの寸法決定]
A --> P[アイテム配置]
B --> P
```

### Media QueriesとContainer Queries

```mermaid
flowchart TD
V[ビューポートや利用者設定] --> M[Media Queries]
C[クエリコンテナ] --> Q[Container Queries]
M --> S[条件に応じたスタイル]
Q --> S
```

### デザイントークンの利用

```mermaid
flowchart LR
P[原始トークン: 色や寸法] --> S[意味的トークン: 背景や本文色]
S --> C[コンポーネント]
T[テーマ] --> S
```

## 参考資料（確認候補）

- https://drafts.csswg.org/css-cascade-5/
- https://drafts.csswg.org/css-cascade-6/
- https://drafts.csswg.org/css-values-4/
- https://drafts.csswg.org/css-box-4/
- https://drafts.csswg.org/css-sizing-3/
- https://drafts.csswg.org/css-position-3/
- https://drafts.csswg.org/css-display-3/
- https://drafts.csswg.org/css-flexbox-1/
- https://drafts.csswg.org/css-grid-2/
- https://drafts.csswg.org/css-contain-3/
- https://drafts.csswg.org/mediaqueries-5/
- https://drafts.csswg.org/css-logical-1/
- https://drafts.csswg.org/css-writing-modes-3/
- https://drafts.csswg.org/css-scroll-snap-1/
- https://drafts.csswg.org/css-scroll-anchoring-1/
- https://drafts.csswg.org/scroll-animations-1/
- https://drafts.csswg.org/css-view-transitions-1/
- https://drafts.csswg.org/css-nesting-1/
- https://drafts.csswg.org/css-anchor-position-1/
- https://drafts.csswg.org/css-typed-om-1/
- https://drafts.csswg.org/css-animations-1/
- https://drafts.csswg.org/css-transitions-1/
- https://drafts.csswg.org/css-variables-1/
- https://github.com/css-modules/css-modules
- https://www.designtokens.org/
