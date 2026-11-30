package netutil

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// 对抗测试：主机头覆盖。net/http 在 NewRequest 时就把 req.Host 填好了，
// 所以"req.Host == \"\" 才改"的写法永远不生效 —— 这正是 replay 的
// --header 'Host: x' 语义，默认头必须也能覆盖它。
func TestDefaultHostHeaderOverrides(t *testing.T) {
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	SetDefaultHeaders(map[string]string{"Host": "vhost.internal.example"})
	defer SetDefaultHeaders(nil)

	if r := Fetch(srv.URL, FetchOpt{Timeout: 5e9}); !r.OK {
		t.Fatalf("fetch 失败: %s", r.Err)
	}
	if gotHost != "vhost.internal.example" {
		t.Errorf("Host 未被覆盖: %q（应 vhost.internal.example）", gotHost)
	}
}

// 显式 Host（FetchOpt.Headers）仍要压过默认 Host。
func TestExplicitHostWinsOverDefault(t *testing.T) {
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	SetDefaultHeaders(map[string]string{"Host": "default.example"})
	defer SetDefaultHeaders(nil)

	_ = Fetch(srv.URL, FetchOpt{Timeout: 5e9, Headers: map[string]string{"Host": "explicit.example"}})
	if gotHost != "explicit.example" {
		t.Errorf("显式 Host 未优先: %q", gotHost)
	}
}

// 空值默认头不该把请求搞坏（Cookie: "" 之类）。
func TestEmptyDefaultHeaderIgnored(t *testing.T) {
	var gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	SetDefaultHeaders(map[string]string{"Cookie": "", "X-Blank": ""})
	defer SetDefaultHeaders(nil)

	_ = Fetch(srv.URL, FetchOpt{Timeout: 5e9})
	if gotCookie != "" {
		t.Errorf("空 Cookie 被送出去了: %q", gotCookie)
	}
}
