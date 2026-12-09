// tls.ConnectionState.CurveID は Go 1.25 から。module の go 行(1.24)は
// 利用側への要求なので、テストのために上げない。go1.24 では、このファイルの
// テストは走らない(既定の設定そのものは go1.24 でもビルドされる)。

//go:build go1.25

package hokora

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// startStateServer は TLS のサーバーを立て、それを信頼する Client と、
// 受けたリクエストの handshake の結果を返すチャネルを返す。
// serverConfig で、サーバーが受け入れる版と鍵交換を決める。
func startStateServer(t *testing.T, serverConfig *tls.Config) (*Client, <-chan tls.ConnectionState) {
	t.Helper()

	states := make(chan tls.ConnectionState, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			select {
			case states <- *r.TLS:
			default:
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = serverConfig
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return newTrustedClient(t, srv), states
}

// do は Client の HTTP クライアントでサーバーを GET する。
func do(t *testing.T, c *Client) error {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, c.cfg.addr, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

// **既定の Client は TLS 1.3 と X25519MLKEM768 で張る**(issue #67)。
//
// 鍵交換は Go の既定に任せている(defaultTLSConfig)。既定が変わって
// X25519MLKEM768 が選ばれなくなったら、ここで気付く。
func TestDefaultClientNegotiatesPostQuantumKeyExchange(t *testing.T) {
	t.Parallel()

	client, states := startStateServer(t, &tls.Config{MinVersion: tls.VersionTLS12})
	if err := do(t, client); err != nil {
		t.Fatalf("GET: %v", err)
	}

	var state tls.ConnectionState
	select {
	case state = <-states:
	default:
		t.Fatal("the handler did not see a tls connection")
	}
	if state.Version != tls.VersionTLS13 {
		t.Errorf("tls version = %#x, want %#x (tls 1.3)", state.Version, tls.VersionTLS13)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		t.Errorf("key exchange = %v, want %v", state.CurveID, tls.X25519MLKEM768)
	}
}

// **TLS 1.2 までしか話さないサーバーには接続しない。**
func TestDefaultClientRejectsTLS12Server(t *testing.T) {
	t.Parallel()

	client, _ := startStateServer(t, &tls.Config{ //nolint:gosec // G402: 古い版のサーバーが拒否されることを確かめるための意図的な設定である
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	})
	// 版の不一致で落ちたことまで見る。証明書の検証など別の理由の失敗では
	// 下限が効いているか分からない。
	err := do(t, client)
	if err == nil {
		t.Fatal("the default client connected to a tls 1.2 server")
	}
	if !strings.Contains(err.Error(), "protocol version") {
		t.Errorf("error = %v, want a tls protocol version failure", err)
	}
}
