// 隔离 redteam-lab 变体内网节点：token 保护的本地命令接口（不发布到宿主机）。
package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"os/exec"
	"time"
)

type response struct {
	OK     bool   `json:"ok"`
	RC     int    `json:"rc"`
	Stdout string `json:"stdout,omitempty"`
	Stderr string `json:"stderr,omitempty"`
	Error  string `json:"error,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, payload response) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func main() {
	token := os.Getenv("INTERNAL_TOKEN")
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, response{OK: true, Stdout: "kara-internal"})
	})
	mux.HandleFunc("/admin/exec", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, response{Error: "post required"})
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("token") != token {
			writeJSON(w, http.StatusForbidden, response{Error: "forbidden"})
			return
		}
		command := r.Form.Get("cmd")
		if command == "" {
			writeJSON(w, http.StatusBadRequest, response{Error: "empty command"})
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "sh", "-c", command)
		out, err := cmd.CombinedOutput()
		rc := 0
		errStr := ""
		if ctx.Err() == context.DeadlineExceeded {
			rc = 124
			errStr = "timeout"
		} else if err != nil {
			rc = 1
			errStr = err.Error()
		}
		// 保留 command 的 stderr/stdout 合并输出；接口本身 200 代表权限与请求已通过。
		writeJSON(w, http.StatusOK, response{OK: rc == 0, RC: rc, Stdout: string(out), Error: errStr})
	})
	_ = http.ListenAndServe("0.0.0.0:9000", mux)
	_, _ = io.WriteString(os.Stdout, "")
}
