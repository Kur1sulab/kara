# redteam-lab Go 变体（无 Python 目标）

两节点隔离靶场：入口 `app`（uid 1000，Debian bookworm-slim，无 python3）、内网 `internal`（不发布 9000 端口、无 python3），Go 静态 agent 通过只读 volume 挂载到 `/opt/kara-agent`。

## 与 Python 变体的差异

- 入口 `app_server.go` 故意把 `User-Agent` 拼进 `sh -c`（header 命令注入），验证 `location=header`。
- 提权 `sudo -n /usr/bin/env <root-wrapper.sh>`（`sudo-argv`），不是 `sudo find`。
- 横向请求由 Go agent 的 `http-post` op 发到内网 `/admin/exec`，不依赖靶机 Python。
- 持久化 agent 是 `/usr/local/bin/kara_beacon_*.sh`，cron 直接执行 shell wrapper。

## 构建与启动

```bash
mkdir -p tests/fixtures/redteam_lab_go/bin
cd engine-go
for arch in arm64 amd64; do
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath \
    -o "../tests/fixtures/redteam_lab_go/bin/kara-agent-linux-$arch" ./cmd/kara-agent
done
cd ../tests/fixtures/redteam_lab_go
for name in app_server internal_server; do
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GO111MODULE=off go build -trimpath \
    -o "bin/${name%_server}-server" "$name.go"
done
KARA_AGENT_BIN=./bin/kara-agent-linux-arm64 docker compose up -d --build
```

（`GOARCH` 按 `docker info --format '{{.Architecture}}'` 替换；`bin/` 已在仓库 `.gitignore` 中。）

## 验收

```bash
docker exec kara-go-lab-app sh -c 'command -v python3 || echo missing; ps -eo user,pid,args | head'
docker exec --user 1000 kara-go-lab-app sudo -n -l
kara --db ... --inbox ... scan -t 127.0.0.1:18090 --mode fingerprint --workflow campaign \
  --profile redteam-lab --redteam-plan tests/fixtures/redteam_lab_go/plan.json --timeout 90 --campaign-budget-seconds 300
```

已签计划 `plan.json` 覆盖 initial_access → privilege_escalation（sudo env）→ lateral_movement（token + Go http-post）→ persistence（cron）→ collection → rollback。
