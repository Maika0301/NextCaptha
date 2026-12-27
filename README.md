# NextCaptha

GitHub Pagesのコンソール・JavaScript SDKと、Cloudflare Workersの検証APIを組み合わせたCAPTCHAサービスの初期版です。

## 構成
- `docs/`: GitHub Pages 管理画面とSDK
- `worker/index.js`: Cloudflare Turnstileの検証、サイト登録、キー発行、短命の使い捨てトークン
- Cloudflare Durable Objects (SQLite): サイトとトークンの保管

## デプロイ
1. GitHub → Settings → Pages → Deploy from a branch → main /docs を選択。
2. Cloudflareのアカウントにログインできる環境で、このリポジトリをクローン。
3. `npx wrangler login` → `npx wrangler deploy`。
4. `npx wrangler secret put ADMIN_TOKEN` を実行し、十分長いランダムな管理トークン（32文字以上）を設定する。GitHubにコミットしない。
5. Turnstileのダッシュボードで、対象サイトのホスト名に限定したウィジェットを作成する。
6. Pages管理画面でWorker URLと管理トークンを入力し、対象サイトとTurnstileキーのペアを登録。

## API
- POST /admin/sites: 管理者が登録。Authorization: Bearer ADMIN_TOKEN。name, origin, turnstileSiteKey, turnstileSecret。サイトキーと秘密キーは発行時に返る。
- GET /admin/sites: サイト一覧。
- POST /admin/revoke: sitekeyを指定して無効化。
- POST /widget: sitekey。許可オリジンからウィジェット設定を取得。
- POST /token: sitekey, response (Turnstileトークン)。成功時にNextCapthaトークンを返す。
- POST /siteverify: sitekey, secret, response (NextCapthaトークン)。サーバー側からJSONで呼び出す。success=true の場合のみフォーム送信を許可する。

トークンは120秒間有効で一度限り使用できます。NextCapthaの秘密キーと管理トークンはブラウザー公開コードに含めないでください。

## 注意
独自の画像認証エンジンではなく、Cloudflare Turnstileを使用するラッパーです。認証画面の挙動はTurnstile側が選択します。初期版であり、公開本番で使用する前に負荷試験、監査、レート制限強化、秘密情報の運用・ローテーションを行ってください。管理画面は単一管理者向けです。Cloudflareへのデプロイ設定は別途必要です。
