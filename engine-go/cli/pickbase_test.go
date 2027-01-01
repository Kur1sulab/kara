package cli

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 2026-12-22：首页 500、http-only 的目标（前海 mh 172.30.250.207）曾经被 PickBase 兜底成 https://host，
// 后续全部探测打 443（拒连）→ 整个 all 流程被 600s 超时掐死。这里锁死行为：
// 5xx 也算这个 scheme 活着，必须选它而不是兜底 https。
func TestPickBaseAccepts5xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_, _ = w.Write([]byte("err"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	if got := PickBase(host); got != srv.URL {
		t.Fatalf("PickBase(%s) = %s, want %s", host, got, srv.URL)
	}
}

func TestPickBasePrefers2xx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	if got := PickBase(host); got != srv.URL {
		t.Fatalf("PickBase(%s) = %s, want %s", host, got, srv.URL)
	}
}
