# 空境 KARA 报告 / 裁定册 · Apple Glass 视觉语言

> 2026-12-17：Wing / 纸本套色语言（v1.2）已整层 superseded。空境的生成物只剩一处视觉语言：
> **Apple Glass**。旧语言的 token、刻线窄带、套色偏移与对应图形资产不得与玻璃 blur 混用；
> 旧截图（`assets/`、`engine-go/out/report-sample/`、`engine-go/.qa/`）是历史样张，只作档案保留，不是现行规范。

现行实现只有两个文件：

| 产物 | 生成入口 | 模板 |
|---|---|---|
| `report.html`（litmus 报告） | `litmus/report.RenderHTML` / `WriteReports` | `engine-go/litmus/report/report.go` 的 `htmlHead` / `htmlTail` |
| `report/rulings.html`（案件裁定册） | `bench.WriteCase` → `bench.RenderRulingBook` | `engine-go/bench/rulings.go` |

## 1. 语义令牌（唯一固定值，R6）

深色为默认主题（`<html data-theme="dark">`）；浅色只在 `:root[data-theme="light"]` 覆盖同名的结构令牌。
两个入口各自内嵌同一套值，不在组件规则里写裸色值。

| token | dark | light |
|---|---|---|
| `--glass-bg` | `#0B0D12` | `#F6F7F9` |
| `--glass-panel` | `rgba(22,25,32,.68)` | `rgba(255,255,255,.72)` |
| `--glass-panel-strong` | `rgba(28,32,41,.82)` | `rgba(255,255,255,.90)` |
| `--glass-panel-solid` | `#171B24` | `#FFFFFF` |
| `--glass-line` | `rgba(242,244,248,.14)` | `rgba(17,24,39,.16)` |
| `--glass-line-strong` | `rgba(242,244,248,.28)` | `rgba(17,24,39,.30)` |
| `--glass-text` | `#F2F4F8` | `#111827` |
| `--glass-muted` | `#A8B0BE` | `#4B5563` |
| `--glass-faint` | `#7B8492` | `#5B6472` |
| `--glass-accent` | `#5AA9FF` | `#0B5CCC` |
| `--glass-accent-hover` | `#8BC4FF` | `#08479D` |
| `--glass-inverse-text` | `#FFFFFF` | `#FFFFFF` |

语义色只做小面积：`--glass-ok` / `--glass-warn` / `--glass-danger` 只出现在 6px 状态点、
2px 严重度左沿或短标签上，不铺底色块。结构令牌：`--radius-panel:16px`、`--radius-control:10px`、
`--radius-tag:8px`、`--row:34px`、`--row-head:28px`。

## 2. 玻璃面板

```css
.panel,.card{background:var(--glass-panel);-webkit-backdrop-filter:blur(20px);backdrop-filter:blur(20px);
 border:1px solid var(--glass-line);border-radius:16px;box-shadow:inset 0 1px 0 var(--glass-inset)}
```

- 厚度只来自 1px inset 内高光与半透明面板，**禁**渐变（无 `linear-gradient` / `radial-gradient`）、
  **禁** `text-shadow` / 发光投影 / 假光斑。
- 底是纯色 `--glass-bg`，没有第二层纹理或点阵。
- 面板内长 token（URL、UUID、hash、路径）一律 `overflow-wrap:anywhere`；数字 `tabular-nums`。

## 3. 品牌位 = KARA 纯文本

- 报告与裁定册的品牌位都是 `<span class="brand-name">KARA</span>`：只换字号/字距，
  不套色、不加副本、不画图形。**报告与裁定册里没有 `<svg>` / `<img>` / 任何外部资产。**
- 反向断言（不删除，只跟随语言反转）：`report_brand_test.go` 与 `bench/rulings_test.go`
  卡住 `wing.svg`、`--wing-`、`.wing`、`brand-rule`、`brand-word`、`fringe`、`--plate`、
  `mix-blend-mode`、`color-dodge` 不得回到模板里；品牌位必须是 KARA 文本。

## 4. 主题切换是真实交互

- `report.html`：`#theme-toggle` 切换 `document.documentElement[data-theme]`，写入
  `localStorage` 键 `kara-report-theme`；刷新后脚本先读回该键。
- `report/rulings.html`：同一个按钮与逻辑，键为 `kara-rulings-theme`。
- 默认（无存储）是 dark；两套主题共用同一结构令牌，只换值。打印走 `@media print`：
  白底黑字、关掉玻璃与切换按钮。

## 5. 信息结构与桌面密度不变

换的是表达层，不是字段：`sev`（6px 点 + 2px 左沿）、`badge`、`tag`、`kv`、`card`、
表头 28px / 行 34px、等宽数字右对齐、`overflow-wrap:anywhere` 全部保留；
裁定册逐条显示 `id / 断言 / 选择 / 署名 / 时间 / 理由 / 原始行证据`（`file 第 N 行` + 原文）。
无裁定时输出 `data-state="empty"` 的可读空态，并把未裁定的矛盾断言列在「待裁定矛盾」一节，
**未裁定不渲染成安全**。

## 6. 克制排版与可读性（litmus `report.html`）

- 封面是紧凑抬头，不是整屏空场：`.cover` 不设 `min-height` / `100vh`，没有 `.spacer`，也去掉了单独的 kicker 行；
  封面字标 24px、`h1` 28px/1.2、`h2` 上边距 34px。桌面密度仍是 `--row:34px` / `--row-head:28px`、`14px/1.55` 正文。
- 正文 / 发现 / 覆盖 / 证据不靠 faint 撑层级：`.kv`、`pre` 与表格正文用 `--glass-text`；表头、`.tag`、
  `.meta`、`footer` 与 `sev.s-info` / `badge.info` 用 `--glass-muted`。深/浅两主题的 token 值不变。
- 段落节奏：`.kv` 13px/1.65、5px 段距；`pre` 12.5px/1.68；单元格行高 1.55；卡片内边距 18px 22px。
- 打印：`@media print` 11pt/1.6 白纸黑字，`--glass-muted:#374151`、`--glass-faint:#4B5563`；
  封面不再强制单独分页（`break-after:auto`），表头跨页重复，`pre` / `.kv` / `tr` 避免页内截断，并移除 backdrop blur。
- `KARA` 字标、主题切换、PoC / 原始证据引用与覆盖三态点样式保持不变。

## 不做

- 不出现 Wings 图形或其剪影、描边、单色、旋转改写，也不保留套色偏移。
- 不用渐变做面、不用发光、不引外部字体或外部资源。
- 不为报告另起 Web 服务：产物仍是断网双击可开的自包含 HTML。