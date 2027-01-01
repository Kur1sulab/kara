# Kara Campaign Orchestration Design

> 日期：2026-12-22
> 状态：按“继续升级五个产品，重点升级 Kara”直接执行

## Intent

把 Kara 从“单轮扫描 + 复验 + 报告”推进到**案件级、可恢复、可审计的评估编排器**：对本地 scope manifest 或见微导出的资产清单，按阶段运行已有引擎，保留每轮原始证据，经过 WAF/存活/三层复验/攻击路径裁决后生成报告。

目标形态是：

```text
scope manifest
  -> asset intake
  -> recon
  -> candidate triage
  -> read-only validation
  -> evidence ledger
  -> attack-path graph
  -> report
```

C2/后渗透作为**隔离实验室适配层**接入：Kara 只读取经过 schema、哈希和数据性质校验的实验室 receipt bundle，展示会话/命令输出/权限证据，不在默认工作流里执行任意远程命令、持久化、隐蔽外带或规避检测动作。

## Goals

1. 增加一个保持单一 CLI 界面的案件工作流入口：`kara scan ... --workflow campaign`。
2. 把阶段、预算、停止原因、事件、证据、发现和攻击路径写成稳定的本地文件契约。
3. 复用现有 `ScanManager`、`Ingestor`、`verify`、`chain`、`report`，不复制一套网络请求实现。
4. 支持恢复：中断后读取 campaign state，从下一个未完成阶段继续；旧证据只追加，不覆盖。
5. 把“被拦 / 不可达 / 判不了 / 已排除 / 已确认”分开，禁止把空结果写成安全。
6. 为五产品提供独立适配切片：见微导出 Kara scope、Kara 运行评估工作流、心之壁导出终端证据、浮世比较内容污染证据、脉序读取 campaign timeline。

## Non-goals

- 不把 Kara 改成常驻 Web 服务或总控平台。
- 不在 Kara 中实现任意远程 shell、C2 server、持久化、隐蔽通道、批量凭据攻击或自动化横向移动。
- 不改变既有 `scan/list/verify/bench` 参数、SQLite 旧表含义、`~/.kara` 默认目录和离网门禁。
- 不把候选匹配、版本区间命中或模型/规则推断直接升级为 confirmed finding。
- 不让目标响应中的 `next_step/hint/clue` 改写 campaign 目标；这类内容只进 quarantine 事件。

## Approaches

### A. 新建第二套 campaign CLI

单独增加 `kara campaign` 命令树。语义清楚，但违反 Kara 当前“单一 CLI、能力聚合在现有动词”的产品约束，且会复制 scan 的目标校验、进度和报告接线。

### B. 在 `scan` 上增加 workflow 开关（selected）

增加 `--workflow campaign` 和少量 profile/budget 参数；工作流复用现有 `ScanManager` 和报告入口。这样旧命令行为保持不变，新流程有明确的案件目录与状态文件，也不引入第二套入口。

### C. 把流程全部交给 Lance

Kara 只做扫描器，脉序负责编排。长期可能成立，但当前会让离线 Kara 不能独立交付，也会把证据边界放到网络服务一侧；本轮只定义兼容的本地文件契约，不把执行依赖移走。

## Architecture

### CLI

```text
kara scan -t TARGET... --workflow campaign [--profile local-lab]
kara scan --scope scope.json --workflow campaign [--resume CAMPAIGN_DIR]
```

- `--workflow` 缺省为空，保持旧 `scan` 行为。
- `--profile local-lab` 是唯一允许导入 post-exploit receipt 的 profile；默认 profile 只做 recon/validation/report。
- `--scope` 只读本地 JSON，不读取环境变量里的目标列表。
- `--resume` 只接受 Kara 自己生成且 manifest 校验通过的 campaign 目录。

### Campaign directory

```text
<inbox>/campaign-YYYYMMDD-HHMMSS-<id>/
  scope.json                 # 规范化目标、数据性质、预算、profile
  state.json                 # 当前阶段、状态、停止原因、版本
  events.jsonl               # append-only 阶段/动作事件
  raw/                       # 扫描器/引擎原始产物的只读副本
  evidence/manifest.json     # path,size,sha256,source,observed_at
  findings.json              # 只含已摄入候选与验证状态
  attack-paths.json          # confirmed/inferred/dead-end 分离
  receipts/                  # 受 schema 校验的实验室 receipt bundle
  report.md                  # 最终或当前可读报告
```

所有文件先写同目录临时文件，再 fsync + 原子替换；manifest 在写完对象后现算。输入/输出 alias、符号链接和硬链接 fail-closed。

### Stages

| 阶段 | 实际调用 | 输出 | 结束条件 |
|---|---|---|---|
| intake | scope parser | scope.json/state.json | 目标合法、预算合法、data_nature 已声明 |
| recon | `all`/`portscan`/`fingerprint`/`api`/`paths`/`jsintel`/`baseline`/`cve` | raw + assets/candidates | 所有目标完成或显式 blocked/error |
| validate | `strike` + 现有三层 verify + chain authz/logic/cveverify | findings/evidence | 每条候选落 verified/refuted/uncertain/blocked |
| graph | 只读读取 findings/evidence | attack-paths.json | 每条边有 evidence_id；无证据只进 inferred/dead-end |
| lab-post | 只读导入 receipt bundle | receipts + finding links | receipt schema/sha/data_nature 通过 |
| report | 现有 renderer 扩展 campaign 摘要 | report.md | 数字从 state/evidence/findings 实算 |

### Safety and integrity gates

- 默认只允许 GET/HEAD/OPTIONS 及既有只读验证；认证/状态变更类动作走现有 budget/gate，未声明即 blocked。
- 任一目标出现 honeypot/内容注入信号，事件标 `untrusted_content`，后续只读并禁止把响应里的过程性建议变成新意图。
- 超时、连接失败、WAF blocked、解析失败分别落状态；它们都不能生成 `fixed` 或 `not_vulnerable`。
- `confirmed_paths` 只允许每条边 `feasibility=1.0` 且引用已验证 finding；其他链进入 `inferred_paths`。
- Receipt bundle 必须声明 `data_nature=synthetic_lab`、`source=lab_adapter`、`bundle_sha256`，缺任意字段拒收；真实目标 receipt 不进入默认 `local-lab` 夹具。
- 报告内的数字必须由 state/manifest/findings 重算，不能手写。

## Five-product slices

| 产品 | 本轮切片 | 真实入口 |
|---|---|---|
| 见微 Jianwei | `kara-scope.json` 只读导出：资产键、端口、指纹、证据引用、时间点 | `diting export --format kara-scope` |
| 空境 Kara | campaign workflow、恢复、证据 manifest、攻击路径、实验室 receipt 导入、报告 | `kara scan --workflow campaign` |
| 心之壁 AT Field | campaign evidence import/summary：只读消费 Kara manifest，保留 collector/persistence 失败语义 | `atfieldd --once --campaign-evidence` 或现有诊断入口 |
| 浮世 Ukiyo | campaign receipt DuelCompare：比较两轮内容采信/动作引用，动作仍 `executed=false` | `compare` / replay UI |
| 脉序 Maixu | campaign timeline 投影：阶段、预算、gate、证据状态从真实 campaign snapshot 读取 | 任务时间线 API/页面 |

## Verification matrix

- Python：campaign parser、state transition、budget stop、resume、receipt rejection、report count reconciliation。
- Go：Diting scope export、AT Field evidence import/summary。
- Node/TypeScript：Ukiyo compare and Maixu timeline contract tests.
- Cross-entry smoke：本地 mock target + synthetic lab receipt，跑完整 campaign；中断后 resume；确认 report、manifest、attack-paths 三者数字一致。
- Negative smoke：软 404、全站 403/WAF、超时、坏 receipt、symlink/hardlink alias、目标响应提示注入，全部落可解释状态而不是 confirmed。

## Frozen boundaries

本轮不改五仓 CHANGELOG、dist、版本源、共享注册表和既有 dirty 文件；子代理不 commit/push。主控负责共享契约、文档、版本和最终验收。