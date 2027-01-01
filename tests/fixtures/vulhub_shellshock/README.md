# Vulhub Shellshock (CVE-2014-6271) 本地靶场衍生

参考开源项目：`vulhub/vulhub` 的 `bash/CVE-2014-6271` 与 `base/bash/4.3.0/with-httpd`。

- `victim.cgi` / `safe.cgi`：来自 Vulhub 对应目录，分别由 Bash 4.3.0 与系统 Bash 执行，构成注入正负对照。
- `Dockerfile`：按 Vulhub base 的同一流程从 GNU Bash 4.3.0 源码编译，运行时安装 Apache CGI。本机 Docker Hub 拉取旧 `vulhub/bash` 镜像长时间卡住，因此改为本地构建同一漏洞组件；镜像仍以 `debian:bookworm-slim` 作为基础，不是旧 Jessie 原镜像。
- 目标仅在 `127.0.0.1:18089` 暴露，Go agent 通过只读 volume 挂到 `/opt/kara-agent` 用于隔离验收；不含 Python。
- 计划：`plan.json` 只做 initial_access + collection（无 sudo/cron，靶场入口 Apache 以 www-data 运行）。

## 构建

```bash
curl -fL 'https://ftp.gnu.org/gnu/bash/bash-4.3.tar.gz' -o bash-4.3.tar.gz
# sha256: afc687a28e0e24dc21b988fa159ff9dbcf6b7caa92ade8645cc6d5605cd024d4
docker compose up -d --build
```

注意：

- `Shellshock` 注入命令在 Bash 初始化 `PATH` 之前执行；Go agent 启动时若 `PATH` 为空会回填默认值，bootstrap 命令使用绝对路径 `/usr/bin/nohup`。
- 容器重启时 Apache 会残留 `/var/run/apache2/socks/cgisock.*`，`entrypoint.sh` 启动前清理，避免 `cgid` 初始化失败导致 503。
- 手工验证正对照时若命令产生 stdout，会破坏 CGI 响应头得到 500；自动化 bootstrap 命令静默后台执行，返回 200。
