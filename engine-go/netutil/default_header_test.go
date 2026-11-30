package netutil

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// 认证态默认头：设一次，Fetch 自动带；显式头优先；清空后不再带。
func TestDefaultHeadersApplied(t *testing.T) {
	var gotCookie, gotAuth, gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		gotAuth = r.Header.Get("Authorization")
		gotUA = r.Header.Get("User-Agent")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	SetDefaultHeaders(map[string]string{
		"Cookie":        "JSESSIONID=abc123",
		"Authorization": "Bearer tok",
	})
	defer SetDefaultHeaders(nil)

	r := Fetch(srv.URL, FetchOpt{Timeout: 5e9})
	if !r.OK {
		t.Fatalf("fetch 失败: %s", r.Err)
	}
	if gotCookie != "JSESSIONID=abc123" {
		t.Errorf("Cookie 未带上: %q", gotCookie)
	}
	if gotAuth != "Bearer tok" {
		t.Errorf("Authorization 未带上: %q", gotAuth)
	}
	if gotUA != DefaultUA {
		t.Errorf("UA 被改坏: %q", gotUA)
	}
}

// 显式头必须盖过全局默认头（调用方永远有最终决定权）。
func TestDefaultHeadersExplicitWins(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	SetDefaultHeaders(map[string]string{"Authorization": "Bearer default"})
	defer SetDefaultHeaders(nil)

	_ = Fetch(srv.URL, FetchOpt{Timeout: 5e9, Headers: map[string]string{"Authorization": "Bearer explicit"}})
	if gotAuth != "Bearer explicit" {
		t.Errorf("显式头未优先: %q", gotAuth)
	}
}

// 清空后回归未认证扫描（不能把上一次会话漏给下一个目标）。
func TestDefaultHeadersCleared(t *testing.T) {
	var gotCookie string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCookie = r.Header.Get("Cookie")
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	SetDefaultHeaders(map[string]string{"Cookie": "leak=1"})
	SetDefaultHeaders(nil)
	_ = Fetch(srv.URL, FetchOpt{Timeout: 5e9})
	if gotCookie != "" {
		t.Errorf("清空后仍带 Cookie: %q", gotCookie)
	}
}

func TestParseHeaderLines(t *testing.T) {
	h := ParseHeaderLines([]string{"Cookie: a=1; b=2", "X-Token:xyz", "坏的没有冒号", "  "})
	if h["Cookie"] != "a=1; b=2" {
		t.Errorf("Cookie 解析错: %q", h["Cookie"])
	}
	if h["X-Token"] != "xyz" {
		t.Errorf("值未 trim: %q", h["X-Token"])
	}
	if len(h) != 2 {
		t.Errorf("非法行不该进表: %v", h)
	}
}
