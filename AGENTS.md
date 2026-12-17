# AGENTS.md

このファイルは AI エージェントがこのリポジトリで作業する際の指示書である。
`CLAUDE.md` は本ファイルを import するだけの薄いファイルである。

---

## プロジェクト概要

**hokora** は、単一組織向けのミニマルな秘匿情報管理サーバー。Go 製、単一バイナリ。

**目的:** アプリケーションが秘匿情報の設定ファイルを必要としない状態にし、
アプリケーションサーバーが持つ長期的な秘密を、N 個の secret から
1 個の失効可能な machine credential に置き換える。

**hokora が解決しないこと:**

- **secret zero problem** — アプリユーザー権限を取得した攻撃者は、
  当該 machine に grant された secret を取得できる。Infisical も Vault も同じ
- **アプリサーバー側のディスク漏洩** — swap / core dump / kdump は hokora の管理外
- **revoke は「今後の取得」しか止めない** — 既に取得された secret は
  個別にローテーションが必要

**過大な防御を主張する実装・記述をしないこと。**

**module path:** `github.com/kan/hokora`

---

## 必読ドキュメント

| ファイル | 内容 |
|---------|------|
| `docs/THREAT_MODEL.md` | 何から守り、何を守らないか。**全ての設計判断の根拠** |
| `docs/DESIGN.md` | アーキテクチャ、データモデル、暗号設計、API 仕様 |
| `docs/ROADMAP.md` | マイルストーン分割と各段階の完了条件 |

**迷ったら THREAT_MODEL.md に戻ること。**

---

## この設計は 3 巡の外部レビューを経ている

初期設計は 3 巡・計 6 件の外部レビューを受けた。
**発見された問題と教訓を、同じ種類の誤りを繰り返さないために記録する。**

| 発見された問題 | 教訓 |
|---------------|------|
| `LoadCredential=` はサービス実行 UID から読めるため、T1 防御が成立していなかった | **仕組みの挙動を確認せずに防御を主張しない** |
| **`/proc/self/environ` はファイルであり、パストラバーサルで読める。`hokora run` では T1-a で secret 値そのものが漏れる** | **「メモリ上だから安全」は経路を確認してから言う** |
| Machine API と Web UI が同一 listener だった | **信頼境界は実装で強制する。文書に書くだけでは境界ではない** |
| listener を分けても、同じ mux を渡せば両方のポートで両方のパスが応答する | **分離は最後まで貫かないと意味がない** |
| レート制限のキーが攻撃者制御値で、argon2 が DoS 増幅器になっていた | **レート制限のキーは攻撃者が変えられない値を第一段に** |
| セッショントークンが平文保存され、T3 の穴になっていた | **bearer credential は全てハッシュで保存する** |
| CSRF トークンをハッシュ保存する設計は、**実装できなかった** | **保存方式を決める前に、使う側のフローを確認する** |
| swap / core dump / kdump が考慮されていなかった | **メモリ上の秘密はディスクに漏れる経路がある** |
| **同じ経路がアプリサーバーにも存在することを見落としていた** | **ある場所で見つけた問題は、他の場所にもないか確認する** |
| `Cache-Control: no-store` による bfcache 対策は、**2025 年の Chrome の変更で無効になっていた** | **ブラウザ挙動の知識は古くなる。実機で確認する** |
| **`location.reload()` は POST 結果ページで再送確認ダイアログを招き、キャンセルされると平文が残る** | **対策が動く文脈まで確認する** |
| SQLite の PRAGMA は接続単位で、起動時 1 回では全接続に効かない | **「設定した」と「効いている」は違う。テストで確認する** |
| 監査の fail closed を seal に適用すると、DEK を消せなくなる | **セキュリティを上げる操作まで止めてはならない** |
| **同じ誤りが `machine.disable` / `grant.delete` にも残っていた** | **原則を立てたら、全ての適用箇所を点検する** |
| 型付き allowlist にしても、User-Agent は攻撃者制御の文字列だった | **型はフィールド名を制限するだけ。値の安全性は別問題** |
| **C6(トークン発行と seal の競合)を塞いだが、同型の競合が revoke 系に残っていた** | **競合を 1 つ見つけたら、同じ構造が他にないか探す** |

**最も重要な教訓:**

> このシステムで最初に壊れるのは暗号実装ではなく、
> 認証・ネットワーク境界・並行制御・運用手順の噛み合わせである。

---

## 実装中に見つかった問題も、同じ表に積む

上の表は設計レビューで見つかったものである。**実装に入ってからも同種の誤りは
出る。** 以下は M2 以降、コミット前の工程(`make all` → 品質レビュー →
別エージェントによるテスト追加)と CI が見つけたものである。

| 発見された問題 | 教訓 |
|---------------|------|
| `encoding/base64` のデコーダは入力中の CR / LF を黙って読み飛ばす(`Strict()` でも変わらない)。M2 で `DecodeMasterKey` に手当てしたのに、**M3 で書いた `DecodeToken` に同じ罠を再現させた** | **1 箇所直しても「同じ罠を次に書く自分」は止まらない。同種の入力を扱う関数を書くときは、既に手当てした関数を読み直す** |
| 品質レビューの指摘(引数が多すぎる)に従って `auditCtx` を導入した際、`entry` が呼び出し側の `AuditDetail` を破壊的に変更する実装にしてしまった | **リファクタリング自体が劣化を生む。レビューで直した後に、別の目でテストを足す工程(手順 3)を省かない** |
| `go-version-file: go.mod` は宣言どおりの版を入れるため、**宣言が古いと CI は既知の脆弱性を持つ処理系で走り続ける。** 2 回続けて踏んだ | **「CI が緑」は「安全な処理系で走っている」を意味しない。処理系のバージョンも依存であり、宣言が古いことは検出されない** |
| 脆弱性は自分が何も変更しなくても増えるのに、検査を push 契機の CI にだけ置いていた。M1 から存在した GO-2026-4341 は、リポジトリを作るまで一度も検出されなかった | **定期実行が要る検査を、変更起因の検査と同じトリガに縛らない。誰も push しない期間が、そのまま検出の空白になる** |
| 監査の allowlist に `ReasonForbidden` / `ReasonSealed` / `ReasonDisabled` / `ReasonExpired` を定義しながら、**実装から一度も使っていなかった。** これは「失敗した secret アクセスを監査していない」(ルール 22 違反)の兆候だった | **定義したのに使われていない定数・フィールド・エラーは、設計と実装のズレを指している。** 「まだ使っていないだけ」で片付ける前に、使うはずだった場所を探す |
| 3 つの mux が個別に正しいことはテストしていたが、**「どの mux をどの listener に渡したか」は誰も見ていなかった。** 冒頭の教訓(listener を分けても同じ mux を渡せば両方で応答する)が、そのまま再現しうる状態だった | **部品の単体テストは配線を検証しない。** 境界が「渡し方」で決まるものは、組み上がった状態で外から叩いて確かめる |
| `GenerateClientSecret` が生バイト列を、検証側が base64 文字列をハッシュしていた。**正しい credential でも認証が通らない** | **生成と検証は必ず往復でテストする。** 片側だけ見ると、どちらも「それらしく」動いて見える |
| bfcache 対策を `pageshow(persisted)` だけで書いたが、**Chrome は POST のレスポンスを bfcache に載せないため、reveal ページでは発火しない。** 実機の「戻る」で ERR_CACHE_MISS / フォーム再送信になった | **ブラウザ挙動に依存する対策は、単体テスト(属性の確認)では足りない。実機で全経路を踏む。** 「載る前提」の対策は「載らない経路」を取りこぼす。読み込み時の `history.replaceState` で履歴 URL を安全側に倒して補った |
| トークン改竄のテストが `strings.Replace(valid, valid[:1], "A", 1)` で先頭を "A" にしていたが、**先頭がたまたま "A" だと無置換になり有効なトークンのまま**残る。乱数由来の値なので約 1/64 で「改竄したはずが有効」になり、`make all` は当日通るのにマージ後の CI が別の値を引いて落ちた | **乱数由来のテストデータに改竄操作をかけるときは、その操作が no-op になりうるかを見る。** `-race` や `make all` を 1 回通しても確率的フレークは出ない。改竄は「必ず別の値になる」形(生バイトの `flipByte` 等)で作り、`-count=N` で確かめる |
| ルール 67 で「Vault.mu → tokenStore.mu」の順序は固定したが、**第 3 のロック(SQLite の書き込みロック)の順序は未規定だった。** `PutSecret`(新規 key)が「DB 書込ロック → Vault.RLock」、revoke 系が「Vault.WLock → DB 書込」で逆順になり、緊急遮断が SQLITE_BUSY で失敗しうる状態が C6/C8 を塞いだ後も残っていた(Fable 5 レビューで発見) | **順序を固定するロックの一覧に、DB トランザクションのような『暗黙のロック』を数え漏らさない。** mutex 同士だけ見て「順序は固定した」と言わない。DB tx を開いている間に別のロックを取る箇所を洗う |
| **サーバーに単一取得 `/v1/secrets/{key}` があるのに、SDK に単一取得メソッドが無く、`hokora-client get KEY` が bulk `Fetch()` で grant 内の全 key を read・監査していた**(Fable 5 レビューで発見)。端末確認 1 回ごとに全 key が「漏洩したかもしれない」監査記録(§10.5)になり、インシデント切り分けを汚す | **エンドポイントとクライアントの粒度を揃える。** サーバーが単一取得を用意しているのにクライアントが全件取得すると、監査精度(V4)が壊れる。監査に関わる操作は「何を read したか」がログと一致するようにする |
| `tool` ディレクティブは成果物に入らないので「本体の依存は増えていない」と書いていたが、**その indirect は root の go.mod に列挙されるため、SDK しか import していない利用側の module graph には 225 件として伝播していた** | **「成果物に入らない」と「利用側から見えない」は別である。** 依存の影響範囲は、リンクされるかどうかだけでなく **利用側が何を解決させられるか** で測る |
| SDK の依存を `go list -deps`(パッケージ単位)だけで検査していた。**module graph は誰も見ていなかった**ため、上の 225 件は不変条件をすり抜けていた。冒頭の「部品の単体テストは配線を検証しない」と同型 | **測る単位が対象と揃っているか確かめる。** 利用側が受け取るのは module であって、パッケージ依存グラフではない |
| 別 module 化の作業中、gopls の警告を消すため `go.work` を置いたら、**`go list -m all` が workspace 全体を返し、追加したばかりの module graph テストが誤った対象を測って落ちた。** ビルドも全 module の require を MVS でまとめた build list を使う | **開発の便宜で入れた設定が、検査と成果物の意味を変えることがある。** 「エディタのため」に入れるものでも、go コマンドの解決規則を変えるなら影響を追う |
| 外部レビュー(Codex)の「`ListEnvironments` が親 project の `deleted_at` を再検査していない(ルール 58)」という指摘どおりに直したら、**既存テストが逆の挙動(祖先検査は解決側の責務、行は残す)を意図として固定していた**ため落ちた | **外部レビューの指摘も鵜呑みにしない。** 直す前に、既存テストやコメントが逆を主張していないか見る。主張していたらまずその設計意図を確認し、指摘が既存の意図と衝突するなら「偽陽性」として扱う |
| tools を別 module に分離したとき、`dependabot.yml` は `directory: /` のままにした。**Dependabot は指定した directory の go.mod しか見ないため、`tools/` の更新 PR は一度も来なくなり、** golangci-lint は 2.12.2 で止まった。`toolchain` 行も Dependabot は上げないので go1.26.6 のまま 1.26.9 と 1.27 系を見送り、定期の govulncheck が 12 件で赤くなるまで誰も気付かなかった | **構成を変えたら、その構成を見張っている仕組みの設定も一緒に動かす。** 「更新 PR が来ていない」は「最新である」を意味しない。検知の対象から外れたものは、静かに古くなる |
| 時刻で全行を引く索引を外した(schema v3)直後に書いた刈り込みが、**対象の行が尽きると、書き込みロックを持ったまま表全体を読む**実装だった(446 万行で約 0.5 秒のロックが 2 回)。文書には「稼働中のサーバーを止めない」と書いていた。自分で書いた並行のテストは、残す行が 480 行しか無く、通っていた | **「待たせない」「止めない」は、小さなデータのテストでは検証されない。** 行数で効いてくる保証を書く前に、実行計画をテストで固定し、本番の大きさの表で測る。索引を外したら、その索引に暗に頼っていた問い合わせが他に無いかを探す |
| 上の実行計画のテストを、**本体の SQL を手で写した文字列**に対して書いた。本体の問い合わせを変えても、古い写しのまま通る | **検査の対象が、本体が実際に使うものと同じかを確かめる。** 写しを検査するテストは、書いた時点の本体しか守らない。文面を定数にして、本体とテストで共有する |
| リリースのために goreleaser を `tools/go.mod` に足したら、**MVS で golangci-lint の依存(viper、prometheus/client_golang、zap など)の版まで引き上げられた。** `go` 行も `go 1.27.3` に書き換わり、`toolchain` 行が消えた。lint は通ったので見落とすところだった(品質レビューで発見) | **同じ module に置いたツールは build list を共有する。** ツールを足すときは、既存のツールの依存版が動いていないかを go.mod の差分で見る。互いに関係の無いツールは module を分ける(`tools/release/`) |
| 同じコミットに `vX.Y.Z` と `sdk/vX.Y.Z` があるので、GoReleaser が sdk タグを版として拾わないよう `git.ignore_tags: ["sdk/*"]` を書いた。**v2.20.0 は `ignore_tags` を完全一致で比べるため、glob は HEAD のタグの選択に効いていなかった。** 手元で正しく動いたのは、版の並べ替えで `v…` が `sdk/v…` より先に来ていただけだった(コードレビューで発見) | **設定を書いたら、その値がどう比べられるかを実装で確かめる。** 試して期待どおりに動いても、別の理由で動いていることがある。版は `GORELEASER_CURRENT_TAG` で明示する |

**この表は増える前提で書かれている。** 同種の誤りを見つけたら追記すること。

## 絶対に守るルール

以下に違反する実装は、動作しても却下される。

### 暗号

1. **暗号アルゴリズムを自作しない**
2. **`math/rand` を暗号用途で使わない。** 鍵、nonce、トークン、セッション ID は
   全て `crypto/rand`
3. **nonce を再利用しない**
4. **生の秘密、および検証用 digest の直接比較は
   `crypto/subtle.ConstantTimeCompare` を使う。**
   ただし、**暗号学的ハッシュを map / DB の lookup key に使うのは別問題であり、
   これには適用されない**(`map[[32]byte]` の lookup、`WHERE token_hash = ?` 等)。
   lookup で候補を絞った後、秘密そのものの比較には ConstantTimeCompare を使う
5. **独自プロトコルを実装しない**
6. **AAD は固定幅バイナリで構築する。** 型変換(int64 → uint32)は
   範囲を検査し、範囲外はエラーにする
7. **argon2 は低エントロピーな秘密(人間のパスワード、MK)にのみ使う。**
   **未認証で高頻度に呼べる経路(Machine API の認証)で argon2 を使わない。**
   `client_secret` やトークンは `crypto/rand` 由来の高エントロピー値なので
   SHA-256 で十分であり、argon2 は DoS 増幅器にしかならない。
   **Web UI のログイン / unseal は VPN 内からのみ到達可能かつ semaphore で
   制限されるため、argon2 を使ってよい**
8. **`client_secret` はサーバーが `crypto/rand` で生成したものに限る。**
   **ユーザーによる指定・インポートを許す API / 画面を実装してはならない。**
   これはルール 7 が成立するための不変条件である

### マスターキーの取り扱い

9. **MK をコマンドライン引数から受け取らない**(`ps` で見える)
10. **MK を環境変数から受け取らない**(`/proc/<pid>/environ` に残る)
11. **MK をディスクに書かない**
12. MK は **stdin または HTTP リクエストボディからのみ** 受け取る
13. **MK の入力は「末尾の単一改行のみ除去 → 厳密な base64url →
    32 バイト確認」の順で正規化・検証する。** 前後の空白を trim しない
14. **unseal 後に MK と KEK をゼロクリアする。** unsealed 中に保持するのは DEK のみ
15. 使用後のバッファはゼロクリアする(best effort であることを認識した上で)
16. **ドキュメントに `echo -n "$KEY" | ...` を書かない。**
    `op read '...' | ssh vps 'sudo -n hokora unseal --stdin'` の形を使う
17. **ドキュメントで `sudo` を使う際は `-n` を付ける。**
    sudo がパスワードを要求すると stdin から MK を消費する
18. **`hokora rotate-master` は新 MK を生成しない。**
    生成は `hokora gen-key`(DB に触らない)。
    「生成 → DB 更新 → 1Password 保存前にクラッシュ」で全データが
    復旧不能になる事故を防ぐため

### ログ・エラー

19. **secret の値をログに出力しない**
20. **エラーメッセージに secret の値を含めない**
21. **認証エラーで情報を漏らさない。** 存在しない client_id / username でも
    dummy hash 計算を行う

### 監査

22. **secret へのアクセスは全て監査ログに記録する。** read も、失敗も
23. **bulk fetch は key ごとに 1 レコード、1 トランザクションで N 行 INSERT**
24. **監査ログには immutable ID を記録する。**
    slug / key は再利用可能なので、`target` 文字列だけでは追跡できない
25. **`actor` / `target` / `detail` に、攻撃者が制御できる生の入力を入れない。**
    存在しない client_id / username での認証失敗は `actor = "anonymous"` とし、
    相関が必要なら `detail.subject_digest`(`hex(SHA-256(input)[:8])`)を使う。
    **User-Agent は記録しない。**
    型付き allowlist はフィールド名を制限するだけで、値の安全性を保証しない
26. **fail closed は「セキュリティを下げる操作」のみ:**
    - secret の読み取り・書き込み・削除
    - unseal
    - 認証(成功・失敗とも。監査 DB 障害時も必ず拒否)
    - 各種 create
    - `master.rotate`
    - **`audit.prune`**(緊急の操作ではない。記録できなければ消さない)
    - **`machine.set_auth_rate` で上限を上げるとき**(レート制限を緩める)。
      **上げるか下げるかは、読んでから比べずに UPDATE の条件で決める**
      (間に入った変更で、上げる操作が fail open の経路を通るのを防ぐ)
27. **fail open は「セキュリティを上げる操作」:**
    - **`seal`**
    - **`machine.disable` / `user.disable` / `grant.delete`**
    - **`machine.rotate_secret` / `user.password_change`**
    - **`machine.set_auth_rate` で上限を下げるとき、既定値に戻すとき**
    - **token / session の失効**
    - **logout**
    **緊急遮断操作を監査障害で止めてはならない。**
    fail open の意味は「本体の処理が成功したのに監査 INSERT だけが失敗した場合、
    本体を rollback しない」であり、「DB 更新失敗を無視する」ではない。
    監査の失敗は非機密の運用ログに出す
28. **監査ログを消す口は、オフラインの刈り込み(`hokora audit-prune`)だけである**
    (THREAT_MODEL §10.7)。
    - **Web UI / Machine API / admin socket に、監査ログを消す機能を実装しない**
    - **刈り込みが消してよいのは、期間を過ぎた、実行者が machine の
      `secret.read` の成功と `auth.machine` の成功だけである。** 失敗の行、
      人の操作の行、`audit.prune` の行を消す実装をしてはならない。
      **対象の条件は allowlist にする**(操作を足しても、条件に足さない限り
      消えない)
    - **既定値や自動実行で行を消さない。** `--keep-days` は必須で、下限は 30 日。
      どこまで残すかは運用が決める。**下限は、消す関数が自分で検査する**
      (コマンドの引数の検査だけに置かない)
    - **記録してから消す。** `audit.prune` の行が書けなければ、1 行も消さない
    - **監査行を UPDATE しない。** 追記と、上の刈り込みだけである
    - **batch(`batch_id`)の途中で切らない**
    - **刈り込みの問い合わせで、表全体を読まない。** 稼働中のサーバーの
      書き込み(secret の読み取りの監査)を待たせる。実行計画をテストで固定する

### ネットワーク境界

29. **Machine API・Web UI・Admin socket に、それぞれ独立した `ServeMux` を渡す**
30. **Web UI の bind address のデフォルトは `127.0.0.1`。**
    `0.0.0.0` を指定されたら警告ログを出す
31. **`InsecureSkipVerify` 相当のオプションを実装しない**
32. **IP allowlist をアプリ層で実装しない**(firewalld の責務)
33. **`/healthz` はバージョン文字列を返さない**
34. **TLS のリロードに失敗したら、古い有効な証明書を維持する。**
    証明書と秘密鍵は versioned directory + symlink でペア単位に切り替える

### リソース制限

35. **レート制限の第一段は送信元 IP。**
    **第一段の上限を、リクエストの中身(client_id / username)から引いた値で
    変えない。設定項目にもしない。** machine ごとに変えられるのは第二段だけで、
    範囲は既定値以上、第一段の上限以下である(DESIGN §7.4)。
    キーが攻撃者制御の値でも、**上限は DB に保存された設定から引く**
36. **プロセス内の map には上限と TTL を設ける**
37. **HTTP サーバーの timeout を全て設定する**(ゼロは無制限)
38. **`http.MaxBytesReader` を全ての listener で使う**
39. **argon2 の同時実行数を semaphore で制限する**

### Web UI

40. **`template.HTML` / `template.JS` / `template.URL` を使わない**
41. **一覧 API / 画面で平文を返さない。** マスクは表示上の話ではなく、
    **サーバーが値を返さない**こと
42. **CDN から何も読み込まない**(CSP `default-src 'self'`)
43. **レスポンス圧縮を有効にしない。** CSRF トークンが全ページに埋まるため、
    圧縮 + 反射文字列は理論上 BREACH の対象になる
44. Cookie は `__Host-` prefix + `HttpOnly` + `Secure` + `SameSite=Strict`、
    `Domain` 属性なし
45. **ログイン成功時にセッション ID を再生成する**
46. **セッショントークンは SHA-256 ハッシュで DB 保存する**
47. **CSRF トークンは DB に保存しない。セッショントークンから導出する**
    (`SHA-256("hokora/csrf/v1" || rawSessionToken)`)。
    ハッシュ保存はフォーム描画時に埋め込む生値がなく、実装できない
48. **ログイン POST は Fetch Metadata / Origin で保護する。**
    Origin は **scheme / host / port の完全一致**を検証し、`Origin: null` は拒否。
    両方が欠けていたら拒否
49. **`Cache-Control: no-store` だけでは bfcache を防げない。**
    `static/bfcache.js` で `pageshow` の `persisted` を検出する。
    **平文ページ(`data-bfcache="replace"`)は、DOM を消してから
    `location.replace()` で安全な GET URL へ退避する。**
    **平文ページは、読み込み時に `history.replaceState` で履歴エントリの URL を
    安全な GET URL に書き換えておく。** Chrome は POST のレスポンスを bfcache に
    載せないため、`pageshow` だけでは「戻る」で発火せず、POST の再送になる。
    **`location.reload()` は POST 結果ページで再送確認を招くため使わない。**
    通常のページは `reload` でよい。
    **これは「JS は原則不要」の明示的な例外。** CSP を維持するため
    インラインにしない
50. **平文を含むページは reveal だけではない。**
    Machine 作成時と credential 再発行時の credential 表示も対象

### 認可・期限

51. **トークンは認証の証明であり、認可の証明ではない。**
    各リクエストで machine の `disabled`、grant、**祖先の `deleted_at`**、
    **トークンの有効期限**を再検査する
52. **期限判定を sweep に依存しない。** sweep はメモリ / DB の掃除であって、
    認証上の期限判定ではない。`Lookup()` で必ず期限を検査する。
    セッションは絶対期限と idle 期限の両方を各リクエストで検査する
53. **credential 再発行・無効化時に、当該 machine の全トークンを削除する。**
    **パスワード変更・ユーザー無効化時に、当該ユーザーの全セッションを削除する**
54. **論理削除された project / environment へのアクセスは、
    grant がない場合と同じく 403 を返す。** 区別すると存在情報を漏らす

### データ

55. **`item_versions` を通常の操作系から UPDATE しない。** 追記のみ。
    **例外は `hokora rotate-dek`(Phase 3)のみ**
56. **grant と session、および刈り込みの対象になる監査行を除き、物理削除を
    実装しない。**
    - project / environment / item: `deleted_at`
    - **user / machine: `disabled`**(`deleted_at` を持たない)
    - **grant / session: 物理 DELETE を許可**(例外)
    - **audit_logs: `hokora audit-prune` が、ルール 28 の範囲でだけ物理 DELETE
      する**(例外)
57. **外部キーは全て `ON DELETE RESTRICT`。** CASCADE を使わない。
    **`audit_logs` は FK を持たない**
58. **すべての取得クエリで、全祖先の `deleted_at IS NULL` を検査する。**
    project を論理削除しても配下の environment / item は残るため、
    これを怠ると削除した project の secret が取得可能になる
59. **SQLite の PRAGMA は DSN で全接続に適用する。**
    `foreign_keys` はデフォルト OFF かつ接続単位。起動時に 1 接続で
    実行しても、後からプールが開いた接続や再生成された接続では無効になる。
    **`SetMaxOpenConns(1)` だけでは不十分**(その接続に PRAGMA を適用する
    必要があり、接続は再生成されうる)
60. **secret 値は「有効な UTF-8、NUL バイトなし、64 KB 以下」を
    サーバー側で検証する**

### 並行制御

61. **`Seal()` は進行中の暗号操作の完了を待つ**(write lock)
62. **`Seal()` 時に machine token store を空にする**
63. **トークン発行処理全体(unsealed 確認 → 検証 → store への追加)を
    read lock 内で完結させる**(C6)
64. **`machine.rotate_secret` / `machine.disable` の
    「DB 更新 → トークン削除」を write lock 内で実行する**(C8)。
    **これは C6 と同型の競合である。** 塞がないと、旧 credential で作られた
    トークンが rotate 完了後に 15 分生き残る
65. **ログイン処理は、セッション INSERT と同一トランザクション内で
    `password_hash` を再読し、検証に使った値と一致することを確認する**(C9)。
    **argon2 の数百 ms が競合ウィンドウになる**
66. **`rotate-master` 全体を専用 mutex で直列化する**(C10)
67. **ロックの取得順序を固定する: Vault.mu → tokenStore.mu。**
    **さらに Vault.mu(read/write)→ SQLite 書き込みロックの順序も固定する。**
    DB のトランザクションを開いている間に Vault のロックを取ってはならない
    (逆順になり、新規 key の `PutSecret` と revoke 系の緊急遮断が
    SQLITE_BUSY で衝突する)。`PutSecret` は `WithDEK` で read lock を
    取ってから `withTx` を開く
68. **`go test -race` は意味上の競合を検出しない。**
    C6 / C8 / C9 / C10 のテストを明示的に書くこと
69. **`mlockall` に失敗したら起動を中止する**(`LimitMEMLOCK=infinity` が必要)

---

## 実装しないもの(スコープ厳守)

実装したくなったら、まず THREAT_MODEL.md の改訂を提案すること。

- マルチテナント / 複数組織
- Secret の自動ローテーション
- 外部サービス連携 / PKI / SSH キー管理 / Dynamic secrets / Honey tokens
- SSO / OIDC / SPA フロントエンド
- 冗長化 / クラスタリング
- MySQL / PostgreSQL 対応 / Redis
- クライアント側キャッシュ
- **`hokora export`(`.env` 出力)**
- **item のコメント / メモ欄**
- **viewer ロール**(admin 単一)
- **TLS 証明書の自動取得**(certbot、**別ホスト**に任せる)
- **Machine API の version パラメータ**
- **物理削除**(grant / session と、ルール 28 の監査行の刈り込みを除く)
- **監査ログの自動削除、Web UI / API からの削除、刈り込む行の書き出し**
  (残したいときは、刈り込みの前に `hokora backup` を取る)
- **IP allowlist 機能**(firewalld の責務)
- **`AuditDetail.UserAgent`**
- **レスポンス圧縮**

---

## 技術スタック

| 項目 | 選択 | 備考 |
|------|------|------|
| 言語 | Go(`go 1.27` + `toolchain go1.27.5`) | `go.mod` が正。**2 つの行を別の目的で使い分ける**(下記) |
| DB | SQLite | `modernc.org/sqlite`(CGO 不要) |
| DB アクセス | `database/sql` + 素の SQL | **ORM を使わない** |
| HTTP | `net/http` + `http.ServeMux` | **Web フレームワークを使わない** |
| テンプレート | `html/template` | |
| 暗号 | 標準ライブラリ + `golang.org/x/crypto` | |
| syscall | `golang.org/x/sys/unix` | **mlockall のみ**(DESIGN §4.2) |
| アセット同梱 | `embed` | |

### `go` ディレクティブと `toolchain` を分けて宣言する

```
go 1.27

toolchain go1.27.5
```

- **`go` 行は「利用側に要求する最低言語バージョン」**。Go 1.21 以降、依存
  module の `go` 行は利用側への強制であり、**patch まで書くと
  (`go 1.27.2`)、`go 1.27` と宣言している利用側の go.mod が
  `go mod tidy` で `go 1.27.2` に書き換えられ、その先の利用者へ伝播する。**
  SDK を配る module で patch を宣言しない
- **`toolchain` 行は「hokora 自身がビルド・検査に使う処理系」**。
  依存 module の `toolchain` は無視される(効くのは main module のみ)ため、
  **利用側のコストはゼロ**。hokora 側は `GOTOOLCHAIN=auto`(既定)で
  1.27.5 に切り替わり、`GOTOOLCHAIN=local` かつ古い処理系なら
  go コマンドがエラーになる(fail closed)
- **`toolchain` 行を省いてはならない。** `go 1.27` だけにすると、手元に
  go1.27.0 がある開発者は宣言を満たすため自動アップグレードが起きず、
  既知の脆弱性を持つ処理系でビルド・スキャンし続ける。上の教訓表
  (「宣言が古いと CI は脆弱な処理系で走り続ける」)が裏返しで再発する
- `toolchain` があれば **CI(`go-version-file: go.mod`)もその版を入れる**
  (actions/setup-go は toolchain があればそれを優先する)。
  「宣言した版でスキャンされる」性質が保たれ、`vuln.yml` の定期
  govulncheck が **宣言した版に脆弱性が公開されたこと**を検出できる
  (新しい版が出たこと自体の検出は `toolchain.yml`。下の節)
- 外部スキャナ(OSV-Scanner 等)は `toolchain` を見ずに `go` 行を stdlib
  版として扱う不具合があり誤警告しうるが、**`go` 行はスキャナの都合ではなく
  「利用側に要求する最低言語バージョン」として決める**

### root と tools は Go の最新に追随する

**root と `tools/` の go.mod は、最新の安定版 Go に追随させる。** この節の
`tools/` は `tools/release/` も含む(どちらもツール専用の module。「module は
4 つある」節)。

| 行 | root | `tools/` | `sdk/` |
|---|---|---|---|
| `toolchain` | 最新の安定版(patch まで) | root と同じ | root と同じ |
| `go` | 最新の minor(`go 1.27`) | 最新の minor | **追随させない**(1.24 のまま低く保つ) |

- **新しい Go が出たら、patch でも minor でも `toolchain` 行を上げる。**
  4 つの go.mod を同時に上げる(`make toolchain-check` がずれを弾く)
- **新しい minor が出たら、root と `tools/` の `go` 行も上げる。**
  root は利用側から import されない(利用側が import するのは `sdk/`)ので、
  `go` 行を上げても利用側への強制にならない
- **`sdk/` の `go` 行はこの方針の対象外である。** 上げるかどうかは
  「利用側に要求してよいか」で決める(「module は 4 つある」節)
- root と `tools/` の `go` 行は、依存が要求すれば `go 1.27.0` のように
  patch 付きへ書き換わる(依存の `go` 行は強制なので避けられない)。
  **これは root と `tools/` に限って許容する。** `sdk/` の `go` 行に patch を
  書かない規則は変わらない。`make toolchain-check` と `make toolchain-latest` は
  `go` 行を minor までで比べる
- **依存が `toolchain` と同じ版を `go` 行に要求すると、go コマンドは
  `toolchain` 行を消す**(`go 1.27.3` と `toolchain go1.27.3` は同じ意味になる
  ため)。goreleaser は `go` 行に patch まで要求することがあり、そのとき
  `tools/release/go.mod` から `toolchain` 行が消える。toolchain 行の無い module の
  処理系は `go` 行の版なので、`make toolchain-check` はそのとき `go` 行を
  toolchain として root と比べる。**root の `toolchain` 行を省いてよい理由には
  ならない**(上の節)。root の `toolchain` を上げたら、
  `go mod edit -C tools/release -toolchain=goX.Y.Z` で `toolchain` 行が戻る
- **minor を上げるときは `tools/` の依存も一緒に上げる。** 古い
  golangci-lint は新しい Go の export data を読めず、lint が typecheck で
  落ちる(go1.27 と golangci-lint 2.12.2 で発生した)
- 上げたら `make all` と `make vuln` を通し、版を書いている文書も直す
  (`CHANGELOG.md`、`README.md`、`CONTRIBUTING.md`、この節と「技術スタック」の表)

**追随の漏れは検査で検出する。規則を書いただけでは守られない。**

| 対象 | 検出する仕組み |
|---|---|
| `toolchain` 行、root / `tools/` の `go` 行 | `make toolchain-latest`(go.dev の最新の安定版と突き合わせる)。`.github/workflows/toolchain.yml` が週次と手動実行で回す |
| root の依存 | Dependabot(`directory: /`) |
| `tools/` のツール本体(golangci-lint / govulncheck) | Dependabot(`directory: /tools`、`allow` で `dependency-type: all`) |
| `tools/release/` のツール本体(goreleaser / gocredits) | Dependabot(`directory: /tools/release`、同上) |
| GitHub Actions(`uses:` と `actions.lock`) | Dependabot(`package-ecosystem: github-actions`) |

- **Dependabot は `toolchain` 行を上げない。** Go 本体の更新を Dependabot の
  PR として待たない
- `make toolchain-latest` は変更起因の検査ではないので `make all` に含めない。
  push / PR でも走らせない(新しい Go のリリースで無関係な PR が赤くなるため)
- **定期の govulncheck は「宣言した版に到達可能な脆弱性が公開された」ことを
  検出するのであって、「新しい版が出た」ことは検出しない。** 両者を混同しない
- **go.mod を増やしたら、`dependabot.yml` に `directory` を足す。**
  Dependabot は指定した directory の go.mod しか見ない
- **`tools/go.mod` と `tools/release/go.mod` の require は全て `// indirect` である。**
  Dependabot の既定は direct だけを更新するので、`allow` を外すと PR は来なくなる
- **新しい minor の直後は、対応する golangci-lint が出るまで追随できない
  ことがある。** その間 `toolchain.yml` は赤いままでよい(検出が働いている)。
  検査を緩めて緑にしない。`vuln.yml` と分けてあるのは、この赤で govulncheck の
  失敗を埋もれさせないためである
- **検査にも空白がある。** GitHub は 60 日間リポジトリに動きが無いと定期実行の
  workflow を無効化する。`/tools` の `allow` が効いていることも、次のツールの
  リリースで PR が来るまで確かめられていない。**「検査を置いた」を
  「検出できている」と書かない**

**依存の追加は原則禁止。**

許可されている外部依存:
- `modernc.org/sqlite`
- `golang.org/x/crypto`(argon2)
- `golang.org/x/sys`(mlockall)

**SDK(`sdk/`)は標準ライブラリのみ**(Phase 2 の `WithMlockall()` を除く)。

### ツール依存(`tools/go.mod` の `tool` ディレクティブ)

上記の禁止は **バイナリにリンクされる依存** の話である。開発ツールは
`tool` ディレクティブで宣言し、バージョンを **`tools/go.mod`** で固定する:

- `github.com/golangci/golangci-lint/v2/cmd/golangci-lint`
- `golang.org/x/vuln/cmd/govulncheck`

リリースに使う `github.com/goreleaser/goreleaser/v2` と
`github.com/Songmu/gocredits/cmd/gocredits` は、**`tools/release/go.mod`** で固定する。
repo root で `go tool -modfile=tools/release/go.mod <tool>` として呼ぶ(Makefile の
`RELEASE_TOOL`。`release.yml` と `tagpr.yml` も同じ形)。`-C tools/release` では呼ばない。
gocredits が tools/release の依存を読み、goreleaser が tools/release をビルドしようとするため。
**リリースのたびに版を固定しない goreleaser を取ってこない**(go.sum でハッシュを
確かめ、Dependabot に版を追わせるため)。**goreleaser を `tools/go.mod` に入れない。**
同じ module に置くと、goreleaser の依存が MVS で golangci-lint の依存版を引き上げ、
goreleaser の更新が lint を動かす(一度入れて、viper や prometheus の版が
動いた)。

**go.mod と go.sum は tidy にしておく。** リリースは tidy しない(`.goreleaser.yaml` の
`before.hooks` はタグの tree を書き換えない)。CI が `make tidy-check`(root / sdk /
tools)と `make goreleaser-check`(tools/release)で全 module を確かめる。

これらは `go build` の成果物には入らない。**しかし root の `go.mod` に置くと、
ツールの indirect(200 module 超)が root の go.mod に列挙され、SDK しか
import していない利用側の module graph にまで伝播する**(実測: 利用側の
`go list -m all` が 225 → 分離後 15)。成果物に入らないことと、利用側に
見えないことは別である。そのため `tools/` の別 module に分離してある。

`make lint` / `make vuln` は tools module からバイナリを `bin/` にビルドし、
**repo root で実行する**(`go tool -C tools` では `./...` が tools 側に
解決され、本体をスキャンしない)。

**go.mod が複数ある以上、片方だけ宣言が古くなる経路ができる。**
`make toolchain-check` が `tools/go.mod` などの `go` / `toolchain` 行を root と
突き合わせる(`Makefile` の `SUBMODULES`)。go.mod を増やしたらここに足す。

成果物に入る依存かどうかは `go list -deps .` で確認できる。
ツール依存を足すときも、**用途を説明できるものに限る**。

---

## リポジトリ構成

```
hokora/
├── main.go              # サブコマンドのディスパッチのみ
├── cmd_*.go
├── crypto.go            # KDF、AEAD、itemAAD、MK 正規化、ゼロクリア
├── keyring.go           # MK/KEK/DEK、seal/unseal、並行制御(C1-C10)
├── mlock.go             # mlockall
├── store.go             # SQLite。DSN での PRAGMA 適用
├── schema.sql           # embed。**schema v1 の内容で、書き換えない**
├── migrations/          # embed。v2 以降のスキーマ移行(NNNN_*.sql)。適用済みの SQL は書き換えない
├── migrate.go           # PRAGMA user_version。移行を順に適用する
├── model.go             # 構造体、バリデーション
├── audit.go             # action allowlist、AuditDetail、fail open/closed
├── token.go             # tokenStore
├── server.go            # 3 つの mux、2 つの listener、TLS リロード
├── api.go / admin.go / auth.go / session.go / ratelimit.go / ui.go / ui_audit.go
├── templates/           # embed
├── static/              # style.css, bfcache.js
├── cmd/hokora-client/   # クライアント専用バイナリ(get / run)。標準ライブラリ + sdk のみ
├── sdk/                 # 外部から import される Go SDK。**別 module**(依存ゼロ)
│                        # sdk/LICENSE は root の LICENSE の写し(license_files_test.go が一致を見る)
├── tools/               # 開発ツール専用の別 module(golangci-lint / govulncheck)
│   └── release/         # リリースのツール専用の別 module(goreleaser / gocredits)
├── CREDITS              # root module の依存(module graph 全体)のライセンス。リリース PR が作り直す(手で直さない)
├── scripts/tagpr/       # kan/tagpr-scripts の git subtree。**中を編集しない**(「scripts/tagpr」節)。
│                        # .tagpr の postVersionCommand(release-prepare.mjs)もここ
├── .tagpr               # tagpr の設定(「リリース手順」節)
└── docs/                # 設計文書と利用者向けマニュアル。**GitHub Pages の公開元**(下記)
```

**サーバー本体は root の `main` パッケージに集約する。** `internal/` を作らず、
サーバーロジックを複数パッケージに分割しない。

**例外: `cmd/<name>/` の追加バイナリは許可する。** これはサーバーロジックの
分割ではなく、**別バイナリの切り出し**である。現状は `cmd/hokora-client`
(アプリホストに置く get / run 専用バイナリ)のみ。目的は、アプリ群に配る
バイナリへ **サーバー本体の依存(`modernc.org/sqlite` / argon2 等)を
リンクさせない**ことであり、依存・脆弱性・攻撃面を減らす
(T1-a に対する新しい防御ではない。`sdk_deps_test.go` が「標準ライブラリ +
sdk のみ」を不変条件として検査する)。**`cmd/<name>/` を増やすときも
`package main` に限り、サーバーロジックはあくまで root に置く。**

### docs/ は GitHub Pages の公開元である

`docs/` は、GitHub Pages(Jekyll の標準ビルド)が <https://kan.github.io/hokora/>
として公開する(設定は `docs/_config.yml`)。

- **`docs/` に置いた Markdown は、front matter が無くても全て公開ページになる。**
  公開しない作業メモを `docs/` に置かない
- **`docs/` の Markdown に、波括弧 2 つ(Go のテンプレートの式)と、波括弧 +
  パーセントを書かない。コードブロックの中でも書かない。** Jekyll が Liquid として
  解釈し、前者は黙って空になり、後者はサイトのビルドごと落とす。
  `make docs-check`(`make all` に含まれる)が弾く
- **利用者向けの使い方は `docs/manual/` に、構築と運用の手順は
  `docs/OPERATIONS.md` に書く。** 同じ手順を両方に書かない(片方が古くなる)。
  マニュアルからは Runbook の節番号を参照する
- **Web UI の表示(ラベル、ボタン、画面の遷移)、コマンドのフラグ、SDK の公開 API を
  変えたら、`docs/manual/` の該当ページも同じコミットで直す**
- **`templates/` か `static/` を変えたら、
  `make docs-screenshots HOKORA_CHROME=<Chromium か Chrome の実行ファイル>` で
  スクリーンショット(`docs/assets/screenshots/`)を撮り直し、同じコミットに入れる。**
  撮るのは `docs_screenshots_test.go` が使い捨ての DB に入れた架空のデータである。
  **稼働中の hokora を撮った画像を `docs/` に置かない**(本物の secret、credential、
  マスターキー、実在のホスト名や IP アドレスが写る)。画面を足すときは、
  同じテストの一覧に足す。`make test` が見るのは、撮る画面、画像、文書からの参照が
  そろっていることと、**撮影した時点から `templates/` と `static/` が変わって
  いないこと**(`docs/assets/screenshots/sources.sha256`)である。画像の中身は
  見ていないので、撮り直した画像は目で確かめる
- **図は、本文に `mermaid` のコードブロックで書く。** GitHub はそのまま描き、
  公開ページは同梱の `docs/assets/vendor/mermaid.min.js` で描く(`docs/assets/mermaid-init.js`)。
  画像にして置かない(必読の文書の図が、本文を読むエージェントから見えなくなる)。
  ディレクトリのツリー、番号付きの手順、時系列は文字のコードブロックのままでよい
  - **mermaid を CDN から読み込む形に変えない。** 公開ページは外部から何も読み込まない
  - 同梱の JS を差し替えたら、`mermaid.min.js.sha256` も更新する(`make docs-check` が
    突き合わせる)。**この検査が見るのは取り違えや破損だけで、配布元と同じである
    こと、最新であることは見ていない。** Dependabot も見ないので、更新は手作業である
  - GitHub と公開ページでは mermaid の版が違う。図を足したら、両方で表示を確かめる
- ページを足したら、`docs/_config.yml` の `nav` に足す
- マニュアルは です・ます調で、一文ごとに改行する(行の途中で折り返すと、
  公開ページで日本語の途中に空白が入る)
- **サイトのビルドは GitHub 側で走り、CI では検証していない。**
  `make docs-check` が見るのは、Liquid の記法と、同梱の mermaid のハッシュだけである。レイアウトや
  `_config.yml` を変えたら、ローカルで `github-pages` gem を使ってビルドし、
  表示を確かめる

### module は 4 つある

| module | 目的 | go 行(利用側への最低要求) |
|---|---|---|
| root(`github.com/kan/hokora`) | サーバー本体・クライアントバイナリ | 1.27(最新の minor に追随) |
| `sdk/` | アプリに配る Go SDK。**依存ゼロ** | **1.24**(低く保つ) |
| `tools/` | 開発ツール(lint / vuln)。成果物に入らない | 1.27(root と揃える) |
| `tools/release/` | リリースのツール(goreleaser / gocredits)。成果物に入らない。lint と build list を共有させないため `tools/` と分ける | 1.27(root と揃える。goreleaser が patch まで要求すれば patch 付き) |

**分離の理由は、利用側の module graph と go 行の強制を切り離すことにある。**
単一 module だと、SDK しか import していないアプリにも
modernc.org/sqlite やツールの indirect が伝播し(実測 225 module)、
`go` 行もサーバーの都合で引き上げられる。分離後、SDK だけを使う利用側の
`go list -m all` は **1 件**である(`sdk/deps_test.go` が固定)。

- **root は常にツリー内の sdk をビルドする**(`replace ... => ./sdk`)。
  require の版と実際にビルドされる版がずれる経路を作らないための恒久措置で、
  代償として **`go install github.com/kan/hokora@version` は使えない**
  (インストールは Releases のバイナリか clone + `make build`)
- **`go.work` をコミットしない**(`.gitignore` 済み)。workspace が有効だと
  go コマンドは全 module の require を MVS でまとめた build list を使うため、
  **tools の依存版がサーバーのビルドに混ざり、`go list -m all` も利用側が
  見るものと別物になる。** module graph を測るテストは `GOWORK=off` を明示する
- **`make` は module ごとに回す**(`MODULES` / `SUBMODULES`)。root の
  `./...` に sdk は入らないので、**test / vet / lint を root だけで回すと
  sdk が素通しになる**
- sdk の `go` 行を上げない。SDK 本体は go1.21 でもビルドでき、1.24 という
  下限はテストの `t.Context` に由来する。**上げるときは「利用側に要求してよいか」
  で判断する**(`make toolchain-check` が root を超える宣言を弾く)

### リリースはタグが 2 系統になる

sdk が別 module なので、`go get github.com/kan/hokora/sdk` は **`sdk/vX.Y.Z`
タグ**で解決される。サーバーの `vX.Y.Z` タグとは別物である。

さらに、**root module のタグを打つと nested module である `sdk/` はその
module から除外される。** つまり sdk タグを打たずにサーバーだけリリースすると、
`go get github.com/kan/hokora/sdk` は解決先を失う。

**タグはワークフローが打つ。手で打たない**(下の「sdk タグが打たれなかったとき」と
「`vX.Y.Z` が annotated になっていないとき」を除く)。順序は次のとおりで、手順は
「リリース手順」節にある。

1. リリース PR をマージすると、`tagpr.yml` の `tagpr` ジョブ(kan/tagpr-scripts の
   共通の workflow)がマージコミットに **`vX.Y.Z`** を打ち、annotated に打ち直す
2. 同じ run の `sdk-tag` ジョブが、`vX.Y.Z` と同じコミットに
   **`sdk/vX.Y.Z`** を打つ(GitHub の API で作る。`contents: write`)
3. `sdk-tag` が成功したときだけ、`release` ジョブが `release.yml` を
   `vX.Y.Z` で起動する
4. `release.yml` は、同じ番号の sdk タグが同じコミットにあるかだけを検査し、
   無ければリリースを止める(打ち忘れを沈黙させない)

**tagpr は `vX.Y.Z` しか打てない。** 複数のタグを打つ設定は無い。
`tagpr.tagPrefix` は monorepo の各 project に**独立した版**を持たせる設定で、
リリース PR も別になるので、番号を連動させる下の方針と合わない。tagpr は
`sdk/v*` を版のタグとして数えない(版で始まるタグだけを読む)ので、
`sdk/vX.Y.Z` が次の版の計算に混ざることはない。

**`sdk-tag` は再実行してよい。** `sdk/vX.Y.Z` が既に同じコミットにあれば何もせず
成功する。別のコミットにあれば止まる。

#### sdk タグが打たれなかったとき

`sdk-tag` が失敗すると、`vX.Y.Z` だけがあり Release は作られていない状態で止まる。
**`release.yml` を手で起動しない**(sdk タグの検査で止まる)。次の順で直す。

1. ログを読む: `gh run view <run-id> --log-failed`
2. **API の一時的な失敗なら、マージコミットの run を再実行する:**
   `gh run rerun <run-id>`。tagpr(v1.22.0 から)は、マージコミットを指すタグが
   既にあれば受け入れて `tag` を出し直すので、`sdk-tag` と、それに続く `release` まで
   走り直す。**再実行した後、`sdk-tag` が飛ばされず成功したことを確かめる**
   (`gh run view <run-id>`)。飛ばされていたら `tagpr` ジョブのログを読む(タグが別の
   コミットを指していると tagpr は止まる)。再実行できないときは 4 に従う。
   **`release` ジョブが `release.yml` を起動し終えた run は
   再実行しない**(同じタグでもう一度起動する)。共通の workflow の再実行の扱いは、
   `scripts/tagpr/README.md` の「The tagpr workflow」にある
3. **`sdk/vX.Y.Z が別のコミットを指している` で止まったら、人が判断する。
   公開済みの `sdk/vX.Y.Z` を別のコミットへ打ち直さない。** proxy.golang.org と
   sum.golang.org が最初の内容を記録しているので、打ち直すと利用側の
   `go get` が checksum mismatch で落ちる。その版の Release は作らずに、
   次の版をリリースする
4. 再実行できないとき(GitHub が run の再実行を許す 30 日を過ぎたとき)は、手で打ってから
   `release.yml` を起動する。`sdk/v*` の push では `release.yml` は起動しない
   (`v*` は `/` を含むタグに一致しない)。`sdk/vX.Y.Z` は API で作るのと同じく
   lightweight で打つ

   ```bash
   git fetch --force origin tag vX.Y.Z
   git tag sdk/vX.Y.Z 'vX.Y.Z^{commit}'
   git push origin sdk/vX.Y.Z
   gh workflow run release.yml --ref vX.Y.Z
   ```

#### `vX.Y.Z` が annotated になっていないとき

`tagpr` ジョブが `vX.Y.Z` を打った後に落ちると(tagpr のステップがタグの push の
後で落ちたときも、annotated に打ち直すステップが落ちたときも)、`vX.Y.Z` は
lightweight のまま残り、`sdk-tag` と `release` は飛ばされる。
**マージコミットの run を再実行する**(`gh run rerun <run-id>`)。tagpr(v1.22.0 から)が
既にあるタグを受け入れて `tag` を出し直し、共通の workflow が annotated に打ち直してから、
`sdk-tag` と `release` が走る。タグが別のコミットを指していれば tagpr は止まる
(扱いは `scripts/tagpr/README.md` の「The tagpr workflow」)。

**手で打ち直すのは、run を再実行できないとき(30 日を過ぎたとき)だけである。**
確かめ方は `git fetch --force origin tag vX.Y.Z && git cat-file -t vX.Y.Z`
(`tag` なら annotated、`commit` なら lightweight)。lightweight なら、**先に
`sdk/vX.Y.Z` を打ってから** `vX.Y.Z` を打ち直す。`vX.Y.Z` の push が `push: tags` で
`release.yml` を起動するので、逆の順にすると sdk タグの検査で止まる。`gh workflow run`
は重ねない(同じタグで 2 回走る)。

```bash
git fetch --force origin tag vX.Y.Z
git tag sdk/vX.Y.Z 'vX.Y.Z^{commit}'
git push origin sdk/vX.Y.Z
git tag -a -f -m "Release vX.Y.Z" vX.Y.Z 'vX.Y.Z^{commit}'
git push -f origin vX.Y.Z
```

`sdk/vX.Y.Z` が既にあれば最初の 3 行は要らない(同じコミットを指していることは
確かめる)。annotated になっていて、`tagpr` ジョブが成功しているのに `release.yml` が
起動していないときは、`sdk-tag` か `release` のどちらかが落ちている。上の
「sdk タグが打たれなかったとき」の 2 に従う。マージコミットの run が cancelled なら、
「リリース手順」の 3 に従う(次の run が再実行する。しなかったときだけ手で再実行する)

番号の方針:

- **マイナー・パッチは連動させる。** 同一コミットに同じ番号を打つ。
  互換は `/v1` のパスで決まっており版番号は互換を語っていないので、
  情報量ではなく **打ち忘れを検査できること** を優先する。SDK に変更が
  無い回でも番号を揃えて打つ
- **メジャーは連動させない。** Go の module は v2 以降で import パスに
  接尾辞が付くため、**サーバー側の破壊的変更で `sdk/v2` に上げると、SDK に
  何の変更もないのに利用側が import を書き換えさせられる。** sdk の
  メジャーは Go API の破壊でのみ上げ、その時点で番号体系を分離する
- root は replace でツリー内の sdk を使うため、root の go.mod を
  sdk のタグに合わせて更新する必要はない

### リリース手順

**リリースは tagpr のリリース PR をマージして始める**(0.5.1 の次の版から)。
`CHANGELOG.md` の節の書き換えとタグは、リリース PR とワークフローが行う。
**「リリース準備: CHANGELOG を更新する」のコミットを手で作らない。タグも手で
打たない**(「sdk タグが打たれなかったとき」と「`vX.Y.Z` が annotated になって
いないとき」を除く)。設定は `.tagpr`、CHANGELOG の処理は `scripts/tagpr/`
(下の「scripts/tagpr」節)。

1. **変更を入れる PR で CHANGELOG を書く**

   利用者に届く変更は、その PR で `## [Unreleased]` に足す。**この節がそのまま
   GitHub のリリースノートになる。**
   - 項目の中のリンクはインラインで、**絶対 URL** で書く。参照形式のリンクの定義は
     節の外にあるのでリリースノートではリンクにならず、`docs/...` のような相対
     リンクは Release のページから解決されない
   - 末尾のリンク定義(`[X.Y.Z]: .../releases/tag/vX.Y.Z`)はリリース PR が
     版ごとに足すので、手で足さない。`[Unreleased]` のリンクは置かない
   - ほかの書式の規則(折り返し、節の終わりの判定など)は
     `scripts/tagpr/README.md`「What the CHANGELOG has to look like」に従う

2. **リリース PR を確かめる**

   ```bash
   gh pr list --label tagpr --state open --json number,title,headRefName
   gh run list --workflow tagpr.yml --branch master -L 3
   ```

   - **最新の tagpr の run が success であること。** 失敗した run はリリース PR を
     draft にする(draft と ready の扱いは `scripts/tagpr/README.md` の
     「The tagpr workflow」)。失敗していたら `scripts/tagpr/release-prepare.mjs`
     (`.tagpr` の `postVersionCommand`)の出力を読む
     - `--credits needs TAGPR_ARTIFACT_DIR to hold the generated CREDITS file` なら、共通の
       workflow の `Generate CREDITS` のジョブが落ちたか、artifact を受け取れていない。
       そのジョブのログを見て直すか、run を再実行する
     - それ以外は `release-prepare.mjs` が CHANGELOG を拒んでいる。`## [Unreleased]` が
       空のまま tagpr が走ると落ちる(手で `gh workflow run tagpr.yml` を起動したときは、
       出すものが無くても tagpr が走る)。CHANGELOG を書く PR を master にマージすると
       作り直される
   - **版(PR のタイトル)が正しいこと。** 既定は patch。前回のリリース以降に
     マージした PR が `enhancement` ラベルを持っていれば minor になる
     (`.tagpr` の `minorLabels`)。手で変えるときはリリース PR にラベルを付ける。
     `tagpr-label.yml` がリリース PR を draft にし、`tagpr.yml` を起動して作り直す。
     **ready に戻るまでマージしない**

     ```bash
     gh pr edit <番号> --add-label tagpr:minor
     ```

   - **PR のタイトルの版と CHANGELOG の見出しの版が一致していること。** タグの版は
     マージの時点のラベルで決まり、見出しは最後に作り直した時点の版のまま。
     食い違ったままマージすると、タグは打たれるが `release.yml` が節を見つけられずに
     止まる
   - Files changed が `CHANGELOG.md`(見出しとリンク定義)と `CREDITS` だけであること
     - `CREDITS` は `release-prepare.mjs --credits` が、共通の workflow が作った
       ものに差し替える(`tagpr.yml` の `go-credits`)。依存が変わっていなければ差分が無い
   - 節を直すときは、リリース PR のブランチではなく **master の `## [Unreleased]` を
     直す**(ブランチは tagpr が作り直すたびに master から作られる)
   - 見出しの日付は、tagpr が最後にリリース PR を作り直した日(日本時間)。マージする
     日と違えば `gh workflow run tagpr.yml --ref master` で作り直す
   - リリース PR の CI は承認待ち(`action_required`)で止まることがある
     (GITHUB_TOKEN が作った PR のため)。そのときは今の head の run を承認する
     (`gh api -X POST repos/kan/hokora/actions/runs/<id>/approve`)

3. **リリース PR をマージする**

   ```bash
   gh pr merge <番号> --squash --delete-branch
   git switch master && git pull --ff-only
   gh run list --workflow tagpr.yml --commit "$(git rev-parse HEAD)" -L 1
   gh run list --workflow release.yml -L 1
   ```

   マージの push で走る tagpr の run が、マージコミットに `vX.Y.Z` と
   `sdk/vX.Y.Z` を打ち、`release.yml` をそのタグで起動する(「リリースはタグが
   2 系統になる」節)。**タグが打たれるまで master へほかの PR をマージしない。**
   tagpr の run は前の run が終わるまで待ち、待っている run は新しい push の run に
   置き換えられる(cancelled になる)。置き換えられても、次の run がマージコミットの
   run を再実行してタグを打たせる(`sdk-tag` と `release` もその run で走る。
   `scripts/tagpr/README.md` の「The tagpr workflow」)。**次の run が再実行しなかった
   ときだけ**(マージや run が見つからないという warning が出て、タグが無いまま)、
   マージコミットの run を `gh run rerun <run-id>` で手で再実行する。どちらの場合も、
   `sdk-tag` が飛ばされず成功したことを確かめる。`sdk-tag` が失敗したときは
   「sdk タグが打たれなかったとき」に、`vX.Y.Z` が annotated でないときは
   「`vX.Y.Z` が annotated になっていないとき」に従う

   置き換えが起きると、版だけ上がったリリース PR が draft で残ることがある。
   **その PR はマージしない。** タグが打たれた後、成功した run が、コメントを付けて
   閉じる(同じ README の節)。開き直してマージしない

   リリースの直後は `## [Unreleased]` が空なので、次に CHANGELOG を書くまで、master
   への push の tagpr の run は tagpr を走らせず、notice を出して成功で終わる
   (リリース PR は作られない)。

4. **Release の成果物と本文を確かめる**

   `release.yml` は 3 つのジョブで動く。`build` と `release` は kan/tagpr-scripts の
   共通の workflow(`build-go.yml` / `release-go.yml`。kan/tagpr-scripts#17)を呼ぶ。
   動きと再実行の仕方は `scripts/tagpr/README.md` の「The Go release workflows」。
   **書き込み権限を持つジョブではビルドしない。**

   - `sdk-tag`(`contents: read` だけ): 同じ番号の sdk タグが同じコミットにあるかと、
     `make toolchain-check`(toolchain 行があり、走っている Go と SUBMODULES の go.mod が揃っているか)を
     確かめる
   - `build`(`build-go.yml`): `check` のジョブ(`contents: read` だけ)で、タグの形と
     master の上にあるか(`release-tag.mjs`。プレリリースかもここで決める)、CHANGELOG の節、
     `CREDITS` が最新か(`make credits-check` と同じ gocredits の呼び方)を確かめる。
     gocredits(依存のコード)は、attestation に署名できるジョブではなくここで走る。
     続く `build` のジョブで、走っている Go が go.mod の toolchain 行(無ければ go 行)と
     同じかを確かめ、GoReleaser で 4 つのアーカイブと `checksums.txt` を作り、build provenance の
     attestation を付ける。GoReleaser に token は渡さない
   - `release`(`release-go.yml`、`contents: write`): Release を draft で作り、アセットを
     載せてから公開する

   **attestation の署名元は `kan/tagpr-scripts/.github/workflows/build-go.yml`**。reusable workflow が
   署名した attestation は、`gh attestation verify` に `--signer-workflow`(か `--signer-repo`)を
   渡さないと通らない。0.5.4 までは hokora の `release.yml` が署名したので、`--repo` だけで確かめる。

   **immutable releases を有効にしてある。** 公開した Release のアセットとタグは変えられない
   (Release の削除はできる)。アセットを載せるのは draft の間だけである。**ビルドは
   再現可能にしてある**(`.goreleaser.yaml` の `-trimpath`、`mod_timestamp`、アーカイブ内の
   時刻と所有者)。再実行で同じアーカイブができる。GoReleaser の版を上げるとアーカイブの
   バイトが変わりうるので、上げるのはリリースの間にする。

   Release の本文は `node scripts/tagpr/release-notes.mjs vX.Y.Z` の出力と同じ。
   あわせて、sdk タグが解決できることと、attestation を確かめる

   ```bash
   GOPROXY=https://proxy.golang.org go list -m github.com/kan/hokora/sdk@vX.Y.Z
   gh attestation verify hokora_X.Y.Z_linux_amd64.tar.gz --repo kan/hokora \
     --signer-workflow kan/tagpr-scripts/.github/workflows/build-go.yml
   ```

   `release.yml` が失敗したら、`gh run rerun <run-id> --failed` で再実行する。
   `release` は前の試行が残した Release を見て、draft なら作り直し、公開済みなら何もしない
   (Release を手で消さない)。**`build` が渡すアーカイブと本文の artifact は 7 日で消える。**
   7 日を過ぎたら `--failed` を付けずに run の全体を再実行する。再現可能なビルドなので、
   同じアーカイブができる

### scripts/tagpr

[kan/tagpr-scripts](https://github.com/kan/tagpr-scripts) を git subtree で取り込んだもの。
使い方は同梱の README.md と AGENTS.md にある。

- **`scripts/tagpr/` の中は編集しない。** 足りないものや不具合は kan/tagpr-scripts を
  直し、こちらへは次で取り込む(subtree は `commit.gpgsign` が効かないので `-S` を付ける)

  ```bash
  git subtree pull -S --prefix=scripts/tagpr https://github.com/kan/tagpr-scripts.git main --squash
  ```

- **取り込む PR はマージコミットでマージする。** squash すると subtree が前回の取り込みを
  見つけられず、次の `git subtree pull` が壊れる
- **同じ PR で、`tagpr.yml`、`tagpr-label.yml`、`release.yml`(2 行)の
  `uses: kan/tagpr-scripts/...@<SHA>` の SHA を上げる。** 4 つの行は同じ SHA にする。
  上げ先は squash のコミットにある `git-subtree-split` の SHA
  (取り込んだ tagpr-scripts の commit)。hokora 側の squash やマージのコミットの
  SHA と取り違えない
- **`scripts/tagpr/` と呼ぶ行がそろっていることは、`ci.yml` の `test` ジョブが
  `node scripts/tagpr/verify-subtree.mjs` で確かめる。** `scripts/tagpr/` の tree と、
  呼ぶ行の commit の tree を比べる。落ちるのは次のとき
  - SHA の上げ忘れ
  - pull を伴わない SHA の変更
  - `scripts/tagpr/` の手での編集
  - 呼ぶ行どうしの SHA の食い違い
- 取り込みは CHANGELOG に書かない(利用者に届く変更ではない)
- Node は組み込みのモジュールだけで動く。tagpr のジョブでは、共通の workflow が
  setup-node で入れる Node 24 で動く。`release.yml`(`release-notes.mjs`)は
  ランナーの node で動く。`release.yml` に setup-node を足さない。ランナーの Node の入れ替わりで、
  2 つの版は食い違うことがある
- **`tagpr.yml` の `tagpr` ジョブは、kan/tagpr-scripts の共通の workflow を呼ぶ。**
  落ちた run での draft、成功した run で前のリリース PR を閉じること、`vX.Y.Z` を
  annotated に打ち直すことはそちらにある。動き、落ちたときの扱い、再実行での復旧は、
  `scripts/tagpr/README.md` の「The tagpr workflow」。**この文書に書き写さない**
  (tagpr の版が変わるたびにずれる)。共通の workflow についてここに書くのは、hokora に固有のこと
  (`sdk/vX.Y.Z` のタグ、`release-workflow` を空にしていること)だけである。
  `release-workflow` は空にして、`release.yml` の起動は hokora の `release` ジョブに
  残す(`sdk-tag` の後に起動するため)
- **呼ぶジョブには、権限を 4 つとも書く**(`actions: write` を含む)。run の開始時に、
  飛ばされるジョブの権限まで検査される
- **`tagpr-label.yml` は、リリース PR のラベルの付け外しで共通の `tagpr-label.yml` を呼ぶ。**
  `pull_request` で動き、何も checkout しない。**`pull_request_target` に戻さない**
  (GitHub は 2026-12-02 から public repo の `pull_request_target` を既定のポリシーで止め、
  run が `startup_failure` になる。共通の workflow も `pull_request` 以外の起動では落ちる。
  kan/tagpr-scripts#18)。`tagpr.yml` を名前と
  `workflow_dispatch` で起動するので、`tagpr.yml` の名前を変えず、`workflow_dispatch` を
  外さない。動くのは開いているリリース PR のラベルだけである。マージ済みの PR に後から
  `enhancement` を付けたときなどは動かないので、`gh workflow run tagpr.yml --ref master` で
  作り直す
- **`tagpr.yml` に `concurrency` を付けない。** run を並べるのは共通の workflow の
  tagpr のジョブ(`cancel-in-progress: false`、group は `tagpr-scripts-release-pr`)。
  呼ぶ側に同じ名前の group を付けると deadlock として止まる。別の名前でも、待っている
  run を置き換える場所が 2 つに増える

### GitHub Actions

- **action は `.github/workflows/actions.lock`(workflow lockfile)でコミットに
  固定する。** `uses:` は完全な版のタグ(`@v7.0.1`)で書く。SHA を直接書かない
  (例外は別の repo の reusable workflow を呼ぶ行で、lockfile が固定しないので SHA で
  書く。今あるのは `tagpr.yml` と `tagpr-label.yml` に 1 行ずつと、`release.yml` に 2 行。
  「scripts/tagpr」節)。tagpr など、共通の
  workflow の中の action は tagpr-scripts の `actions.lock` が固定する。
  Actions は lockfile にある commit で動かし、`verify-lockfile.yml` が PR と
  master への push で `gh actions-lock --verify` を走らせる
- `uses:` を足したり変えたりしたら `gh actions-lock` を再実行し、lockfile も
  一緒にコミットする。**lockfile は手で編集しない。** 拡張の版は、CI では
  `verify-lockfile.yml` の `--pin` で固定し、手元では固定しない(最新を使う)。
  `gh extension list` で手元の版を確かめ、CI の `--pin` より新しければ、
  lockfile を作り直すコミットで CI の `--pin` も同じ版に上げる(形式が変わると
  `--verify` が落ちる)
- **書き込み権限(`contents: write` など)は、要るジョブにだけ付ける。**
  ワークフローの既定は `contents: read`。**書き込み権限を持つジョブでビルドしない**
  (Go の依存やツールを取ってきて走らせない)。ビルドは `release.yml` の `build`
  (共通の `build-go.yml`。`contents: read` と attestation の権限)だけで行う。依存のコードを
  走らせる CREDITS の生成(`tagpr.yml` の `go-credits`)と検査(`build-go.yml` の `check`)は
  `contents: read` だけを持つ
- **`tagpr.yml` の `sdk-tag` と `release` の `if` から状態の関数(`!cancelled()`)を
  外さない。`sdk-tag` は `tagpr` の result ではなく `outputs.tag` で決める。** 共通の workflow の
  中の CREDITS の生成が落ちると、タグを打った run でも `tagpr` の result は failure になる。
  暗黙の `success()` がそれを見ると、sdk タグと Release が止まる

---

## コーディング規約

- `gofmt` / `goimports` は必須。`golangci-lint` を通すこと
- エラーは握りつぶさない。`_ = err` は禁止
- エラーは `fmt.Errorf("...: %w", err)` でラップする
- コメントは日本語で書いてよい。ただし **`sdk/` の godoc は英語**
- 暗号の AEAD 操作は `sealBytes` / `openBytes`、
  サーバー状態の操作は `Seal()` / `Unseal()`。混同しないこと

### テスト

- **テストは実装と同時に書く**
- `go test -race` を常に通す
- テーブル駆動テストを使う。`t.Helper()` を付ける
- 暗号レイヤーは特に手厚く(ラウンドトリップ、誤鍵、誤 AAD、nonce、境界値)
- **並行制御は race detector では足りない**(ルール 68)
- **「設定した」ではなく「効いている」をテストする**(PRAGMA、mux 分離)
- **ブラウザ挙動に依存する対策は実機で確認する**(bfcache)

### godoc(sdk/ のみ)

- **嘘をつかない。** `Zero()` が best effort ならそう書く
- **防御範囲を過大に書かない。** swap / core dump / secret zero problem に
  ついても明記し、脅威モデルへの参照を含める

---

## 作業の進め方

`docs/ROADMAP.md` に従う。M1(基盤)〜 M7(リリース準備)は完了した。
以降の作業は、ROADMAP の Phase 2 / Phase 3 に従う。

**認証・境界(M4)と Web UI(M5)の領域が最重要。**

### コミット

- 意味のある単位でコミットする。コミットメッセージは日本語でよい
- **secret や鍵を含むファイルをコミットしない**(`.gitignore` を整備)
- **master へ直接 push しない。ブランチを切って PR を作る。** tagpr はマージされた
  PR からリリース PR を組み立てるので、直接 push した変更はリリースの確認から漏れる
- 利用者に届く変更を入れる PR では、`CHANGELOG.md` の `## [Unreleased]` に項目を
  足す(「リリース手順」節)

#### コミット前に必ず実行すること

**1 → 2 → 3 の順に、直列で実行する。** 2 と 3 を並走させない
(品質レビューがソースを直す一方でテスト作成が同じソースを読むため、
編集が競合する)。

1. **`make all`**(`toolchain-check` → `fmt-check` → `tidy-check` → `docs-check` → `vet` → `lint` → `test` → `build`)を通す。
   `.github/workflows/ci.yml` の test / lint ジョブと同じ内容
   (test ジョブの `node scripts/tagpr/verify-subtree.mjs` を除く)なので、ここで落ちるものは push
   しても落ちる。**依存を足した / 更新したときは `make vuln` も回す**
   (脆弱性検査は `vuln.yml` に分離してあり、`make all` には含まれない)。
   **`.goreleaser.yaml` か `tools/release/` を変えたときは `make goreleaser-check` も回す**
   (ci.yml の goreleaser-check ジョブと同じ。`make all` には含まれない)
2. **コード品質レビュー**を変更差分に対して実行し、指摘を反映する。
   Claude Code なら `/simplify` スキル。他のエージェントでも、
   再利用性・簡潔性・効率・実装の深さを見る同等の工程であればよい
3. **テスト作成を別エージェントに委ねる。** 「テストを書く担当」として
   独立したエージェントを起動し、**2 の修正後のソースを前提に**
   テストの追加・修正をさせる(Claude Code なら Agent tool で
   `test-writer` 相当のサブエージェント)。実装した本人とは別の視点で
   カバレッジの穴を埋めるための工程である。追加されたテストを取り込んだら、
   **1 をもう一度通してから** commit する

**2 と 3 を省略しない。** このリポジトリで最初に壊れるのは暗号実装ではなく、
認証・境界・並行制御・運用手順の噛み合わせである(冒頭の教訓)。
噛み合わせの綻びは単体のテストを通り抜けるため、差分全体を読み直す工程と、
書いた本人以外がテストを足す工程を機械的に挟む。

なお、**3 は「テストは実装と同時に書く」の代わりではない**。実装時に自分で
テストを書いたうえで、コミット前にもう一度別の目で穴を探す、という順序である。

lint の指摘は原則として**実装側を直して解消する**。`//nolint` で抑制するのは、
抑制する理由をコメントで説明できる場合に限る。

---

## 未解決の設計課題

**現在、未解決の課題は無い。** 新しい課題が出たら、ここに表で足す。
**未解決の課題を勝手に決めないこと。**

確定済み: Q1(TLS、certbot は別ホスト)、**Q2(slug / key の文字種。M1 で確定。
DESIGN §14)**、Q3(初期 admin パスワード)、Q4(監査ログ保持期間)、
**Q5(バックアップ手順。M6 で確定。online は `hokora backup`、offline 手順は
フォールバック。OPERATIONS §9)**、**Q6(Web UI の DNS レコード。M6 で確定。
OPERATIONS §6)**

---

## 質問すべきとき

- THREAT_MODEL.md に根拠のない機能を実装したくなったとき
- 「絶対に守るルール」に反する必要が生じたとき
- 新しい外部依存を追加したくなったとき
- 暗号設計を変更したくなったとき
- **防御の主張を書きたくなったとき**(その仕組みが実際にどう動くか確認する)
- **ブラウザや OS の挙動に依存する対策を書くとき**(知識が古い可能性がある)
- **並行処理を書くとき**(C6 / C8 / C9 / C10 と同型の競合を作っていないか)
- 上記の未解決課題に触れるとき

**動くものを早く作るより、正しいものを作ることを優先する。**
これは秘匿情報を扱うプロダクトである。
