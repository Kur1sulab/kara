# 空境 · Kara 的 Go 扫描内核（engine-go）

`engine-go` 是空境（Kara）真正干活的那一层：扫端口、验子域、识指纹、探 API 和路径、
匹配 CVE、做深度验证。它编译成一个单文件二进制，拷到目标机就能跑。

和 Python 那边的关系一句话说清：终端入口 `kara`（`python3 -m vc.cli`）负责下发任务、
把产物收进库、跑三层复验、出报告；扫描动作交给这个 Go 内核。内核只管扫，写自己的产物
目录，不碰 `~/.kara/vuln.db`，也不渲染报告。两边用「产物文件」对接，谁都不依赖谁的运行时。

- **单文件产出**：`go build` 出来就是一个可执行文件，目标机不用装 Go、Python 或任何运行时。
- **依赖极少**：除 `gopkg.in/yaml.v3`（只有 `poc` 子命令解析 YAML 时用到）之外全是标准库。
  `go mod download` 只需要这一个模块，断网机器可以提前把模块缓存好。
- **零外联**：扫描请求只发给命令行指定的目标。子域枚举只查 DNS，不碰 crt.sh / certspotter
  这类公网服务；也不查备案、FOFA/Hunter、WHOIS。内网和只进不出的环境里这是硬指标。

> 名字沿革：引擎早期沿用过谛听项目的旧产品名，并入空境后统一改成 Kara。旧入口和旧
> 二进制名都已不存在，现在的正式入口是 `cmd/sweep`，二进制叫 `sweep`。旧文档里
> 「对齐某 Python 文件第几行」这类引用也一并作废——那份 Python 引擎已经不在仓库里。

## 构建

```bash
cd engine-go

go build ./cmd/sweep                      # 当前目录生成 sweep
go build -o ../engine/sweep ./cmd/sweep   # 放到 Kara 默认查找的位置（推荐）
```

- `cmd/sweep/main.go` 是正式入口，只是个薄壳：`os.Exit(cli.Run(os.Args[1:]))`，
  逻辑都在同仓库的 `cli` 包。
- 根目录还有一个 `main.go`，是早期 `go build .` 验收方式的兼容薄壳，行为跟 `cmd/sweep`
  完全一致。新脚本请直接用 `./cmd/sweep`，兼容入口迟早会删。
- 版本号靠 ldflags 注入：
  `go build -ldflags "-X github.com/Kur1sulab/kara/engine-go/cli.Version=v3.0.0" ./cmd/sweep`。
  不注入就是 `dev`，不会伪装成正式版。
- `go build ./...` 只做全仓编译检查，不产出二进制。

## 子命令对照

内置 19 个子命令，注册表在 `cli/cli.go` 的 `knownCmds`。下面这张表跟注册表由
`cli/readme_test.go` 双向对账：README 多写一个、或者代码里多出一个没写进来，
`go test` 都会直接红。

| 子命令 | 用途 |
|---|---|
| `all -t <target>` | 一键全流程：目标自动识别 IP / 域名，按 10 步串起来跑 |
| `subdomain -d <domain>` | 本地 DNS 字典爆破子域（断网可用，不查证书日志） |
| `verify -d <domain>` | 子域存活验证：DNS 全量解析，再对前 120 个做 HTTP 探活 |
| `fingerprint -u <url>` | Web 指纹识别，header / body 双通道匹配 |
| `api -u <url>` | API 文档暴露与未授权探测（带取证模式） |
| `paths -u <url>` | 敏感路径探测，软 404 基线过滤 + 命中复验 |
| `jsintel -u <url>` | 外链 JS 情报：端点、敏感线索、域名三条通道 |
| `portscan -t <target>` | 端口扫描：内置 96 个常用端口，并发不超过 32 |
| `brute -t <host>` | 内网弱口令验证：ftp / mysql / postgres / redis / telnet / http-basic |
| `cve -u <url>` | 离线 CVE 匹配：版本指纹对内置规则库，只给「可能受影响」（L1） |
| `baseline -d <domain>` | 域名暴露面基线：secheaders / webfiles / sslchain 三项检查 |
| `strike -t <target>` | 深度验证：内建 litmus 内核，真发请求确认漏洞 |
| `poc -t <target> -p <file>` | YAML POC 引擎，按模板打单点 |
| `replay -u <url>` | 单次精确请求，落 `replay.json`，给复验流水线当传输层；不探测、不做基线 |
| `patchdiff -r <repo>` | 补丁差分 → 变种狩猎：只读本地 git 仓库，零外联 |
| `identifier <file>` | 结构化标识符检测：身份证 / 银行卡 / 手机号 / 信用代码，校验位通过才报 |
| `report -t <target>` | 资产档案 + 证据包 zip |
| `bench --inbox <dir> --case <dir>` | 案件包证据工作台：纯本地整理，不联网 |
| `version` | 版本与构建平台自省，不发请求、不写产物 |

`-h/--help` 打印全局帮助，`-v/--version` 等价于 `version`。它们是解析阶段的开关，
不算独立子命令，所以没进注册表，也不在这张表里。

## 全局参数

写在子命令之前：

```bash
sweep --progress-file /tmp/scan.jsonl all -t example.com
```

- `--progress-file <path>`：按 JSONL 写进度事件，键序 `{ts,event,module,detail}`，
  事件序列 `pipeline_start → start → done|fail → pipeline_end`。Kara 的控制台靠它驱动
  任务状态，而不是去猜 stdout。环境变量 `RECON_PROGRESS_FILE` 可以兜底。
- `--cookie 'SESSION=<会话值>; token=<令牌>'`、`--header 'K: V'`：认证态请求头，任意位置
  都能写，全部子命令自动带上。也可以走环境变量 `KARA_COOKIE` / `KARA_HEADER`
  （多个头用 `;;` 分隔）。

## 常用组合

```bash
# 一个域名从子域一路扫到报告
sweep all -t corp.example.com

# 内网单机：端口 → 弱口令 → 指纹 → 路径
sweep portscan -t 10.0.0.5
sweep brute -t 10.0.0.5 -p 22,3306,6379
sweep fingerprint -u http://10.0.0.5
sweep paths -u http://10.0.0.5

# 登录墙后面：先带会话，再扫
sweep --cookie 'SESSION=<会话值>; token=<令牌>' api -u https://portal.example.com

# 只做一次精确请求，留证据
sweep replay -u https://target/api/user?id=1 --no-redirect
```

## 目录结构

```
engine-go/
├── cmd/sweep/        # 正式入口（薄壳）
├── main.go           # 早期 go build . 的兼容薄壳，等价 cmd/sweep
├── cli/              # 子命令分发（knownCmds）、全局参数、进度事件、各命令门面
├── netutil/          # HTTP 底座 fetch、SSRF 边界、安全落盘、软 404 基线
├── subdomain/        # 子域枚举（本地 DNS 字典）+ 存活验证
├── fingerprint/      # Web 指纹规则
├── apiunauth/        # API 暴露 / 未授权
├── paths/            # 敏感路径
├── jsintel/          # 外链 JS 情报
├── portscan/         # 端口扫描
├── brute/            # 弱口令验证
├── cve/              # 离线 CVE 规则（rules.json）
├── baseline/         # 暴露面基线（secheaders / webfiles / sslchain）
├── litmus/           # 深度验证内核，strike 子命令用
├── poc/              # YAML POC 引擎
├── patchdiff/        # 补丁差分 → 变种狩猎
├── replay/           # 单次精确请求 → replay.json
├── identifier/       # 结构化标识符
├── bench/            # 案件包证据工作台
├── report/           # 资产档案 + 证据包
├── mockweb/          # httptest 本地靶站，跟 tests/mock_server.py 对齐
├── jsonx/            # JSON 序列化小工具
├── internal/parity/  # 离线 JSONL golden 对拍（含缺记录/字段漂移反向用例）
├── docs/             # 历史评审记录（REVIEW-c*.md）与 parity 样本
└── testdata/         # 测试 fixture
```

## 测试

```bash
cd engine-go
go test ./...     # 全部单测
go vet ./...
go build ./...    # 编译检查
```

单测全程零外网：所有 HTTP 交互打 `httptest` 本地靶站，DNS 查询用注入的解析器桩或
`127.0.0.1` 字面量，不会真的发出去。

关于 Python↔Go 对照（parity）：CI 使用 `internal/parity/testdata/` 中的离线 JSONL
golden fixture，逐条比较记录、字段和顺序；测试同时覆盖完全一致、缺记录和字段漂移，
因此反向用例不会把断言写成假绿。

- **golden 从哪来**：`docs/parity-samples/` 的历史留证，经 `go generate ./internal/parity`
  解析成 JSONL（转换口径在 `normalize.go`，生成器在 `internal/parity/gen/`）。
  `TestParityFixturesAreDerivedFromArchive` 逐字节回放留证，手改 fixture 即红。
- **现跑对什么**：`TestParityGoMatchesArchivedPython` 用 mockweb 回环重放 7 个场景，
  把当前 Go 的 api / paths 判定行与 2026-10-07 的 Python 留证逐条比对。不联网、不启动
  Python 进程。
- **边界**：golden 是历史存档，不是本次重新执行 Python 的产物。它证明「Go 当前输出 =
  当年 Python 输出」，**不能**证明某个外部 Python 实现今天仍一致。新增行为先补双方留证，
  再重新生成 fixture。
- 包里已经没有跑 Python 的入口（`RunPy` 已删除）；`netutil` 的私网全集真值、
  `mockweb` 的常量存档也都是离线文件，不依赖解释器。

只跑某一块：

```bash
go test ./cli -run Readme        # 只跑 README 对账
go test ./baseline ./paths       # 只跑基线 / 路径
go test -v ./bench               # 案件包工作台，带每条用例名
```

## 写新子命令时

1. 在 `cli/cli.go` 的 `knownCmds` 里登记名字；
2. 在 `dispatch` 里加分支（实现放 `cli/<name>_cmd.go`）；
3. 更新本 README 的「子命令对照」表；
4. `go test ./cli` —— 忘了第 3 步，`readme_test.go` 会告诉你代码里有、文档里没有。
