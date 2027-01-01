# DVWA (Damn Vulnerable Web Application) 本地靶场

参考开源项目：`digininja/DVWA`（https://github.com/digininja/DVWA）。

本 fixture 使用其官方 `Dockerfile` 构建，并用环境变量开启：

- `DEFAULT_SECURITY_LEVEL=low`：低难度命令注入页无需 CSRF token。
- `DISABLE_AUTHENTICATION=true`：便于隔离自动化直接访问 DVWA 页面（DVWA 官方支持的配置开关）。
- `DB_SERVER=db`：配套 `mariadb:10` 容器。

准备源码：

```bash
HTTPS_PROXY=http://127.0.0.1:7897 git clone --depth 1 https://github.com/digininja/DVWA.git ~/.hermes/cache/scratch/dvwa-src
DVWA_SRC=~/.hermes/cache/scratch/dvwa-src docker compose -f tests/fixtures/dvwa_lab/docker-compose.yml up -d --build
```

目标只在 `127.0.0.1:18091` 暴露，Go agent 只读挂载到 `/opt/kara-agent`。构建完成后需访问 `/setup.php` 点击/提交创建数据库，然后 `/vulnerabilities/exec/` 的表单 `ip` 参数支持命令注入（low.php 用 `shell_exec('ping -c 4 ' . $target)`）。

第二份已签计划 `plan-upload.json` 覆盖 `initial_access.kind=http-file-upload`：向 `/vulnerabilities/upload/` 上传 PHP webshell，经 `/hackable/uploads/kara_upload_20261224.php` 触发 C2 会话，采集后回滚删除远端 webshell 并验证消失。DVWA low 的 `upload/source/low.php` 仅调用 `move_uploaded_file()`，无扩展名/类型校验。
