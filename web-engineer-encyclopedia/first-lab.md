# はじめての手元実験：通信、画面、データに何が起きるか

基本情報を学んだあと、知識をWebアプリに結び付けたいときの練習。予約サイトを作る前に、**いつ、誰が、何を確定するのか**を三つの短い実験で確かめる。使うのは架空のデータだけ。Webサービスへの登録やライブラリの追加は不要だ。

## 1. HTTP：応答が成功しても、本文がないことがある

ブラウザが「イベント情報を見せて」と要求するとき、HTTPの要求で場所と操作を伝える。最初は `GET /events/42` とだけ考えればよい。次の応答には、ステータス、ヘッダー、空行、本文がある。

```http
HTTP/1.1 200 OK
Content-Type: application/json
Content-Length: 10
ETag: "event-v1"
Cache-Control: no-cache

{"id": 42}
```

`ETag` は、受け取った表現の版を照合する目印。次の要求で `If-None-Match: "event-v1"` を送り、サーバー側の値も同じなら、`304 Not Modified` で「保存した本文を使ってよい」と返せる。304には本文がない。ここでの `no-cache` は「保存するな」ではなく、「保存済みの応答を再利用する前に確かめて」という指定だ。

**実験：** Python 3のある環境で、次を `event_server.py` に保存し、`python3 event_server.py` を実行する。実験用なので、自分の端末（`127.0.0.1`）からしか接続を受けない。

```python
from http.server import BaseHTTPRequestHandler, HTTPServer

class EventHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def do_GET(self):
        if self.path != "/events/42":
            self.send_error(404)
            return

        body = b'{"id": 42}'
        tag = '"event-v1"'
        unchanged = self.headers.get("If-None-Match") == tag
        self.send_response(304 if unchanged else 200)
        self.send_header("ETag", tag)
        self.send_header("Cache-Control", "no-cache")
        if not unchanged:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if not unchanged:
            self.wfile.write(body)

HTTPServer(("127.0.0.1", 8765), EventHandler).serve_forever()
```

別のターミナルを開いて次の二つを実行する。シェルでの引用符の扱いが異なる場合は、`If-None-Match` の値が二重引用符込みで送られるようにする。

```sh
curl -i http://127.0.0.1:8765/events/42
curl -i -H 'If-None-Match: "event-v1"' http://127.0.0.1:8765/events/42
```

1回目は **200・本文あり**、2回目は **304・本文なし**。2回目を `"event-v0"` に変えると、本文付きの200へ戻る。実験後はサーバーを起動したターミナルで Ctrl+C を押す。このコードは比較するタグを一つに固定した教材で、実際のHTTPサーバーはタグの一覧なども仕様に従って処理する。curlはここで前回の本文を保存していないので、304の後に本文は表示されない。ブラウザのキャッシュは保存済みの本文を組み合わせる。

詳しくは[第3章 HTTP](walkthroughs/03.md)と[RFC 9111 §4.3 Validation](https://www.rfc-editor.org/rfc/rfc9111.html#section-4.3)。

## 2. JavaScript：「先に登録」と「先に実行」は違う

画面のボタンで実行する処理を、ログを出すだけに置き換える。まず四つの文字がどの順で出るかを予想してから、空のページの開発者ツールのコンソールで実行する。

```js
console.log("A: 開始");
setTimeout(() => console.log("B: タイマー"), 0);
Promise.resolve().then(() => console.log("C: Promise の結果"));
console.log("D: 現在の処理を終了");
```

答えは **A → D → C → B**。AとDは現在の仕事の中でその場で実行する。Cはその仕事を抜けてから確認されるマイクロタスク、Bはタイマーの待ち時間を過ぎた後で実行候補になるタスク。先に書いたBがCより後になるのは、両方が同じ待ち行列に並ぶわけではないからだ。コンソールによっては、入力の評価結果として `undefined` などが別に表示される。

**次の一歩：** Cの中に重い計算を移すだけでは、入力や描画を担当するスレッドを空けられない。非同期は「結果を後から受け取る」こと。別の場所で処理が同時に走ることとは区別する。[第9章 JavaScript内部](walkthroughs/09.md)と[HTML標準のイベントループ](https://html.spec.whatwg.org/multipage/webappapis.html#event-loops)へ。

## 3. SQL：残り1枠を見た人が二人いても、配れるのは1枠

「空き1」という表示と、DBが予約枠を割り当てた結果は別。AとBが同じ画面を開いたあと、順番にDBへ枠を頼むとする。次はSQLiteで、同じ更新を二度試す例。Python 3に付属する `sqlite3` を使う。保存先はメモリで、実行が終われば消える。

```python
import sqlite3

db = sqlite3.connect(":memory:")
db.execute("CREATE TABLE slots (id INTEGER PRIMARY KEY, remaining INTEGER NOT NULL)")
db.execute("INSERT INTO slots VALUES (42, 1)")
db.commit()

for person in ("A", "B"):
    with db:
        result = db.execute(
            "UPDATE slots SET remaining = remaining - 1 "
            "WHERE id = ? AND remaining > 0",
            (42,),
        )
        print(person, "確保" if result.rowcount == 1 else "空きなし")

print("残り", db.execute("SELECT remaining FROM slots WHERE id = 42").fetchone()[0])
```

出力は **A 確保 → B 空きなし → 残り 0**。条件が付いているのは、値を画面に表示するときではなく、DBで減らすときだ。`AND remaining > 0` を外すと二人とも確保と出て、残りはマイナスになる。違いを確認したら、条件を戻そう。

この実験は同時実行そのものではなく、**古い表示を持つ二人の要求を同じDBが順に処理するケース**を再現している。本番では、予約行を作る処理も在庫の変更と同じトランザクションに入れ、DBが競合時にどう待つか、エラー時に何を再試行するかを製品・分離レベルに合わせて確認する。

詳しくは[第29章 並行処理](entries/29.md#基礎から順に理解する)、[第31章 RDB](entries/31.md#基礎から順に理解する)、[SQLiteのUPDATE仕様](https://www.sqlite.org/lang_update.html)。

## 三つをつなげる

- **通信**：200や304は、そのHTTP要求に対する結果。
- **画面**：見た目の更新は、JavaScriptの処理順と描画の機会にも左右される。
- **データ**：最後の1枠が残っているかは、画面の表示ではなくDBの確定結果で判断する。

この区別を使って[予約サイトの通し例](reading-path.md)を読むと、「ボタンを押したが応答が途切れた」「画面では失敗だが決済が済んだ」ときに、どこを調べればよいか見えてくる。
