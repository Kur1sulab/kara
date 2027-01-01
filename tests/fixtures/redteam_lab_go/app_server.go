// 隔离 redteam-lab 变体靶场入口：Header 命令注入（参考 Vulhub Shellshock / DVWA 的
// “把不可信输入拼进 shell” 模式，故意保留漏洞），用于验证 Go 静态 agent 与 header 注入路径。
package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func main() {
	if os.Geteuid() == 0 {
		_ = os.Chdir("/app")
		_ = syscall.Setgroups([]int{})
		if err := syscall.Setgid(1000); err != nil {
			log.Fatal(err)
		}
		if err := syscall.Setuid(1000); err != nil {
			log.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/diag", func(w http.ResponseWriter, r *http.Request) {
		ua := r.Header.Get("User-Agent")
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		// Intentionally vulnerable: untrusted User-Agent is concatenated into shell command.
		cmd := exec.CommandContext(ctx, "sh", "-c", "printf 'client='; echo "+ua)
		out, err := cmd.CombinedOutput()
		status := http.StatusOK
		if ctx.Err() == context.DeadlineExceeded {
			status = http.StatusGatewayTimeout
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(status)
		_, _ = w.Write(out)
		if err != nil {
			_, _ = fmt.Fprintf(w, "error=%v\n", err)
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("kara-lab-go-header\n"))
	})
	log.Fatal(http.ListenAndServe("0.0.0.0:8080", mux))
}
