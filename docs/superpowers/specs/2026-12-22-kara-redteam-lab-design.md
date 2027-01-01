# Kara 红队靶场闭环设计

- 日期：2026-12-22
- 状态：按用户“继续升级 Kara，让他把红队靶场打通”直接执行
- 入口：`kara scan --workflow campaign --profile local-lab --lab-plan PLAN.json`

## 目标

把现有 Kara 活体链路（本地回连、凭据、越权/业务逻辑、CVE 验证）接入案件状态机，形成可复盘的靶场闭环：

```text
loopback lab plan
  -> intake/recon
  -> lab-post adapter
  -> synthetic findings + evidence/lab-results.json
  -> attack-path refresh
  -> report
```

## 硬边界

- 仅接受 `kara.lab-plan/v1`、`data_nature=synthetic_lab`、`source=kara-lab-adapter`、canonical `plan_sha256`。
- 计划中的目标必须是 `localhost`、`127.0.0.0/8` 或 `::1` 的 HTTP(S) 地址；不允许公网、内网、域名目标。
- 只允许有限步骤：`request`（GET/HEAD/OPTIONS）、`login`、`idor`、`logic`、`cve`；禁止 command/shell/script/C2/persistence/download 等字段。
- 所有请求复用 Kara 现有 Go `replay` 引擎；Python adapter 不直接建外联 HTTP client。
- 结果写入案件 `evidence/lab-results.json`，逐步 findings 带 `data_nature=synthetic_lab` 与 `lab_plan=true`；报告明确“非真实目标后渗透结果”。
- 不执行远程命令、不落地 shell、不建立 C2、不做持久化；该切片是红队靶场验证与证据闭环，不是生产后渗透执行器。

## 契约

```json
{
  "schema": "kara.lab-plan/v1",
  "data_nature": "synthetic_lab",
  "source": "kara-lab-adapter",
  "plan_id": "lab-chain-20261222",
  "plan_sha256": "<sha256(canonical JSON excluding plan_sha256)>…",
  "targets": ["http://127.0.0.1:18099"],
  "steps": [
    {"kind":"request", "name":"首页基线", "url":"http://127.0.0.1:18099/", "method":"GET"},
    {"kind":"login", "name":"实验室登录", "url":"http://127.0.0.1:18099/login", "user":"alice", "password":"Alice@2026"},
    {"kind":"idor", "name":"订单越权", "url":"http://127.0.0.1:18099/api/order?id={v}", "own":"1", "ids":["2","3"]},
    {"kind":"logic", "name":"负数金额", "url":"http://127.0.0.1:18099/api/price", "method":"POST", "body":"amount={v}", "param":"amount", "normal":"1"}
  ]
}
```

## 验收

1. `lab-plan` 正例真实走 `MockChain + engine/sweep`，产出每一步 verdict、synthetic findings、`evidence/lab-results.json`、manifest hash、attack-path refresh、report lab section。
2. 反例：坏 hash、非 loopback、POST request、forbidden command 字段、`data_nature=real_target`、计划目标不在 campaign scope，全部 fail-closed。
3. 全量 Kara Python、离网守门、engine-go tests/vet；现有 bench dirty WIP 失败单独归因，不放宽校验。
