"""扫描报告：每条漏洞都带「怎么发现的 + 证据 + 复现」。

为什么单独一个模块而不是塞进 cli：
  * 报告是要交给别人看的（客户/同事/留档），格式必须稳定、可 diff；
  * 用户明确要求「扫完自动出的报告要有证据、写清干了什么」——那就不该只是把表格
    抄一遍，每条都要能回答三个问题：哪一步发现的、凭什么算、怎么自己复现一遍。

三块内容固定：
  1) 本次做了什么（模式、目标、引擎、耗时、各模式产出多少条）
  2) 漏洞明细（发现方式 / 位置 / 判据 / 证据 / 复现 / 原始产物）
  3) 未验证与边界（跳过的检查、L1 与 L2 的区别、产物目录）
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any, Dict, Iterable, List, Optional

from . import waf as wafmod

SEV_ORDER = ("critical", "high", "medium", "low", "info")
SEV_CN = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}

# 来源 → 「这一步干了什么」的人话。报告里必须写清方法论，不能只给个编号。
SOURCE_CN = [
    ("sweep-strike", "深度验证内核：对该端点真实发请求（端口/服务识别、未授权、注入、敏感路径），判定到 L1/L2"),
    ("sweep-cve", "离线 CVE 匹配：从响应头/正文提取产品与版本，比对内置规则库的受影响版本区间"),
    ("sweep-brute", "弱口令验证：按协议握手（FTP/MySQL/PostgreSQL/Redis/Telnet/HTTP-Basic），命中即停"),
    ("sweep-paths", "敏感路径探测：内置 19 条字典逐条请求，先做软 404 基线过滤，命中后存活复验"),
    ("sweep-api", "API 未授权探测：28 个候选端点（Swagger/Actuator/Druid/GraphQL/Nacos/pprof/heapdump…），"
                  "软 404 基线过滤 + 命中后取证"),
    ("sweep-jsintel", "JS 情报：抓目标页与外链 JS，提取接口线索与密钥线索（值打码）"),
    ("sweep-baseline", "暴露面基线：安全响应头 / 网站文件 / TLS 证书链（只请求目标本身）"),
    ("sweep-fingerprint", "指纹识别：响应头 + 正文双通道规则匹配"),
    ("sweep-portscan", "端口扫描：内置常用端口表 TCP connect + banner 服务识别"),
    ("sweep-evidence", "取证产物：命中点的原始响应片段"),
    ("nuclei", "外部产物导入：nuclei 结果归一化"),
    ("xray", "外部产物导入：xray 结果归一化"),
    ("nmap", "外部产物导入：nmap 结果归一化"),
    ("nessus", "外部产物导入：Nessus 结果归一化"),
    ("yakit", "外部产物导入：Yakit 结果归一化"),
    ("md", "文档导入：报告/表格里的既有结论（无回访目标，不可复验）"),
]


def source_cn(source: str) -> str:
    s = (source or "").strip()
    for prefix, text in SOURCE_CN:
        if s.startswith(prefix):
            return text
    return f"来源 {s or '未知'}"


def level_of(row: Dict[str, Any]) -> str:
    """从证据串里摘验证级别标记（strike 内核会写 [L2/confirmed]）。"""
    ev = row.get("evidence") or ""
    m = re.search(r"\[(L[123][^\]]*)\]", ev)
    return m.group(1) if m else ""


_SLUG_RX = re.compile(r"[^a-z0-9]+")


def _slug_of(endpoint: str) -> str:
    """端点路径 → 证据目录名（引擎把 /actuator/env 落成 actuator_env）。"""
    m = re.match(r"^[a-z]+://[^/]+(/.*)?$", endpoint or "", re.I)
    path = (m.group(1) if m and m.group(1) else endpoint or "")
    path = path.split("?")[0].strip("/")
    return _SLUG_RX.sub("_", path.lower()).strip("_")


def _evidence_files(files: str, endpoint: str = "", max_items: int = 4) -> List[str]:
    """只列**这条命中自己**的证据文件（引擎按 端点路径 建子目录）。"""
    out: List[str] = []
    if not files:
        return out
    ev = os.path.join(os.path.dirname(files), "evidence")
    if not os.path.isdir(ev):
        return out
    slug = _slug_of(endpoint)
    cands: List[str] = []
    for root, _dirs, names in os.walk(ev):
        if slug and os.path.basename(root) != slug:
            continue
        for n in sorted(names):
            cands.append(os.path.join(root, n))
    if not cands and slug:
        # 目录名没匹配上就退一步：文件名里含 slug 的也算
        for root, _dirs, names in os.walk(ev):
            for n in sorted(names):
                if slug and slug in n:
                    cands.append(os.path.join(root, n))
    return cands[:max_items]


def _evidence_snippet(ev_files: List[str], max_lines: int = 12, max_chars: int = 1200) -> str:
    """把响应片段摘几行进报告：光给路径，评审的人还得自己打开文件。

    优先 response.snippet.txt（引擎落盘的原始响应），其次 meta.json；
    repro.md 跳过——它是复现稿，正文已经在报告里单独给了，抄进来只会重复。
    """
    def rank(path: str) -> int:
        n = os.path.basename(path)
        if n.startswith("response"):
            return 0
        if n.endswith(".txt"):
            return 1
        if n.endswith(".json"):
            return 2
        return 9

    for p in sorted(ev_files, key=rank):
        if os.path.basename(p) == "repro.md" or rank(p) > 2:
            continue
        if not p.endswith((".txt", ".json")):
            continue
        try:
            with open(p, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        head = "\n".join(lines[:max_lines]).strip()
        if head:
            return head[:max_chars]
    return ""


def _fence(text: str) -> str:
    return text.replace("```", "'''")


def campaign_section(campaign: Dict[str, Any]) -> List[str]:
    """案件报告区段：阶段表 + 独立对账计数 + 攻击路径 + quarantine + receipt。

    所有数字都来自 campaign["counts"]（调用方从 state/events/findings/manifest
    重算后传入），这里不做任何算术。旧 render() 不传 campaign 时完全不走这里。
    """
    L: List[str] = []
    a = L.append
    a("## 案件编排")
    a("")
    a(f"- 案件 ID：`{campaign.get('campaign_id') or ''}`")
    a(f"- Profile：`{campaign.get('profile') or ''}`")
    a(f"- 数据性质 data_nature：`{campaign.get('data_nature') or ''}`")
    targets = list(campaign.get("targets") or [])
    a(f"- 目标（{len(targets)}）：" + "、".join(f"`{t}`" for t in targets))
    budget = json.dumps(campaign.get("budget") or {}, ensure_ascii=False, sort_keys=True)
    a(f"- 预算：`{budget}`")
    a(f"- 当前阶段：`{campaign.get('stage') or ''}`　状态：`{campaign.get('status') or ''}`"
      f"　停止原因：`{campaign.get('stop_reason') or '-'}`")
    a("")
    a("| 阶段 | 状态 | 原因 |")
    a("|---|---|---|")
    for s in campaign.get("stages") or []:
        reason = str(s.get("reason") or "").replace("|", "/")
        a(f"| {s.get('stage')} | {s.get('status')} | {reason} |")
    a("")

    counts = campaign.get("counts") or {}
    blob = json.dumps(counts, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    a("## 计数对账")
    a("")
    a(f"<!-- kara-campaign-counts: {blob} -->")
    a("")
    stages = counts.get("stages") or {}
    a("- 阶段状态：" + " / ".join(f"{k} {v}" for k, v in stages.items()))
    events = counts.get("events") or {}
    kinds = " / ".join(f"{k} {v}" for k, v in (events.get("by_kind") or {}).items()) or "-"
    a(f"- 事件：{events.get('total', 0)} 条（{kinds}）")
    for label, key in (("发现", "findings"), ("Run", "runs")):
        bucket = counts.get(key) or {}
        states = " / ".join(f"{name} {bucket.get(name, 0)}"
                            for name in bucket if name != "total")
        a(f"- {label}：{bucket.get('total', 0)} 条（{states}）")
    manifest = counts.get("manifest") or {}
    a(f"- 证据清单：checked {manifest.get('checked', 0)} / verified "
      f"{manifest.get('verified_count', 0)} / failed {manifest.get('failed_count', 0)}"
      f" / ok `{manifest.get('ok')}`")
    paths = counts.get("paths") or {}
    a(f"- 攻击路径：confirmed {paths.get('confirmed_paths', 0)} / inferred "
      f"{paths.get('inferred_paths', 0)} / dead_ends {paths.get('dead_ends', 0)}"
      f" / truncated `{paths.get('truncated')}`")
    a(f"- quarantine 事件：{counts.get('quarantine', 0)} 条")
    a("")
    fcounts = counts.get("findings") or {}
    if not fcounts.get("total"):
        a("> **0 命中 ≠ 目标安全**：0 命中不是「不存在漏洞」的证据。"
          "被拦 / 超时 / 未验证的 run 见上表；空结果不得写成安全。")
        a("")
    blocked_runs = (counts.get("runs") or {}).get("blocked", 0)
    blocked_findings = (counts.get("findings") or {}).get("blocked", 0)
    if blocked_runs or blocked_findings:
        a(f"- **被 WAF 拦**：run {blocked_runs} 个 / finding {blocked_findings} 条"
          " —— 被拦 ≠ 不存在，不能写成未发现或安全。")
        a("")

    graph = campaign.get("attack_paths") or {}
    confirmed = graph.get("confirmed_paths") or []
    inferred = graph.get("inferred_paths") or []
    dead = graph.get("dead_ends") or []
    a("## 攻击路径")
    a("")
    a(f"- 已确认路径（每条边必须带 evidence_id）：{len(confirmed)} 条")
    for item in confirmed[:20]:
        edge = (item.get("edges") or [{}])[0]
        a(f"  - `{item.get('path_id')}` {item.get('title') or item.get('finding_id') or '-'}"
          f"　state={item.get('state')}　evidence_id=`{edge.get('evidence_id') or ''}`")
    a(f"- 推断路径（未确认 / 缺证据）：{len(inferred)} 条")
    for item in inferred[:20]:
        a(f"  - `{item.get('path_id')}` {item.get('title') or item.get('finding_id') or item.get('target') or '-'}"
          f"　state={item.get('state')}　reason={item.get('reason') or '-'}")
    a(f"- 死胡同（refuted / blocked / error / interrupted）：{len(dead)} 条")
    for item in dead[:20]:
        a(f"  - `{item.get('path_id')}` {item.get('target') or item.get('finding_id') or '-'}"
          f"　state={item.get('state')}　reason={item.get('reason') or '-'}")
    a("")

    strategy = campaign.get("strategy") or {}
    if isinstance(strategy, dict) and strategy.get("schema"):
        a("## 策略队列（下一步）")
        a("")
        ssumm = strategy.get("summary") or {}
        a(f"- 决策：`{ssumm.get('decision') or '-'}`　行动：{ssumm.get('actions_total', 0)} 条"
          f"（proposed {ssumm.get('proposed', 0)} / blocked {ssumm.get('blocked', 0)}）"
          f"　停止原因：`{', '.join(ssumm.get('stop_reasons') or []) or '-'}`")
        align = campaign.get("strategy_plan_alignment")
        if isinstance(align, dict) and align.get("schema"):
            a(f"- 策略↔已签计划对齐：`aligned={align.get('aligned')}`"
              f"　覆盖率 {align.get('coverage_ratio')}"
              f"　必需阶段：{', '.join(align.get('required_phases') or []) or '无'}"
              f"　缺失阶段：{', '.join(align.get('missing_phases') or []) or '无'}")
        auth = strategy.get("auth_context")
        if isinstance(auth, dict):
            a(f"- 登录态覆盖：`{auth.get('status') or '-'}`　缺失目标："
              + ("、".join(f"`{t}`" for t in (auth.get("missing_targets") or [])) or "无"))
        actions = strategy.get("actions") or []
        if not actions:
            a("- 无可执行行动（无事实依据不生成动作）。")
        else:
            for item in actions[:12]:
                if not isinstance(item, dict):
                    continue
                a(f"- `{item.get('state')}` 分数 {item.get('score')}　`{item.get('kind')}`"
                  f"　{item.get('title') or '-'}"
                  f"　target=`{item.get('target') or '-'}`"
                  f"　finding=`{(item.get('finding_ids') or ['-'])[0]}`")
                if item.get("blocked_reason"):
                    a(f"  - 阻塞：`{item.get('blocked_reason')}`")
                if item.get("why"):
                    a(f"  - 依据：{str(item.get('why'))[:200]}")
                if item.get("expected_evidence"):
                    a(f"  - 预期证据：{item.get('expected_evidence')}")
        a("")

    runs = campaign.get("runs") or []
    a("## Run 状态")
    a("")
    if not runs:
        a("- 无 run 记录")
    else:
        a("| Target | Scan 状态 | 验证状态 | 原因 |")
        a("|---|---|---|---|")
        for r in runs:
            reason = str(r.get("reason") or "").replace("|", "/")
            a(f"| {r.get('target') or '-'} | {r.get('scan_status') or '-'} | "
              f"{r.get('state') or '-'} | {reason} |")
    a("")

    quarantine = campaign.get("quarantine") or []
    a("## Quarantine（目标返回的过程性内容，只记录不执行）")
    a("")
    if not quarantine:
        a("- 无")
    else:
        for ev in quarantine[:50]:
            excerpt = str(ev.get("excerpt") or "").replace("\n", " ")[:200]
            a(f"- field=`{ev.get('field') or '-'}` path=`{ev.get('path') or '-'}`：{excerpt}")
    a("")

    lab = campaign.get("lab_post") or {}
    a("## 实验室 Receipt")
    a("")
    a(f"- lab-post：`{lab.get('status') or '-'}`　原因：`{lab.get('reason') or '-'}`")
    lab_metrics_raw = lab.get("metrics")
    lab_metrics: Dict[str, Any] = lab_metrics_raw if isinstance(lab_metrics_raw, dict) else {}
    redteam_raw = campaign.get("redteam")
    redteam: Dict[str, Any] = redteam_raw if isinstance(redteam_raw, dict) else {}
    if lab_metrics.get("redteam_plan"):
        a("### 红队靶场真实执行")
        a("")
        a(f"- 模式：`redteam-lab`　计划：`{lab_metrics.get('plan_id') or redteam.get('plan_id') or '-'}`"
          f"　executed：`{redteam.get('executed', lab_metrics.get('executed', False))}`")
        sessions_raw = redteam.get("sessions")
        sessions: List[Any] = sessions_raw if isinstance(sessions_raw, list) else []
        a(f"- 会话：`{len(sessions)}` 个")
        for sess in sessions[:20]:
            if isinstance(sess, dict):
                a(f"  - `{sess.get('session_id')}` role={sess.get('role')} host={sess.get('host')}"
                  f" uid={sess.get('uid')} gen={sess.get('generation')}")
        phases_raw = redteam.get("phases")
        phases: List[Any] = phases_raw if isinstance(phases_raw, list) else []
        for item in phases:
            if isinstance(item, dict):
                a(f"- 阶段 `{item.get('name')}`：`{item.get('status')}`")
        rb_raw = redteam.get("rollback_details")
        rb: Dict[str, Any] = rb_raw if isinstance(rb_raw, dict) else {}
        if redteam.get("rollback_verified"):
            removed_raw = rb.get("removed")
            removed: List[Any] = removed_raw if isinstance(removed_raw, list) else []
            a(f"- 回滚：`verified`，已删除并逐项验证消失 `{len(removed)}` 个靶机文件。")
        a("- 证据：`evidence/redteam-results.json`（隔离 synthetic_lab 靶场，非业务系统数据）。")
    elif lab_metrics.get("lab_plan"):
        a("### 本地隔离靶场计划")
        a("")
        a(f"- 模式：`local-lab`　计划：`{lab_metrics.get('plan_id') or '-'}`"
          f"　步骤：`{lab_metrics.get('steps', '-')}`　findings：`{lab_metrics.get('findings', '-')}`")
        a(f"- 证据：`{lab_metrics.get('results') or 'evidence/lab-results.json'}`"
          "（loopback synthetic_lab，不跟随重定向）")
    else:
        a("- 默认 profile 不导入后渗透 receipt；实验室 receipt 只作为 synthetic_lab 证据展示，"
          "不代表真实目标上的执行结果。")
    a("")
    return L


def render(rows: Iterable[Dict[str, Any]], *, title: str = "空境 Kara 扫描报告",
           target: str = "", mode: str = "", engine: str = "", db: str = "",
           started: Optional[str] = None, elapsed: Optional[float] = None,
           stats: Optional[Dict[str, Any]] = None, notes: Optional[List[str]] = None,
           campaign: Optional[Dict[str, Any]] = None) -> str:
    rows = [dict(r) for r in rows]
    rows.sort(key=lambda r: (SEV_ORDER.index(r.get("sev") or "info")
                             if (r.get("sev") or "info") in SEV_ORDER else 9,
                             -(r.get("count") or 0)))
    counts = {k: sum(1 for r in rows if (r.get("sev") or "info") == k) for k in SEV_ORDER}

    L: List[str] = []
    a = L.append
    a(f"# {title}")
    a("")
    a(f"- 生成时间：{time.strftime('%Y-%m-%d %H:%M:%S')}")
    if target:
        a(f"- 目标：`{target}`")
    if mode:
        a(f"- 扫描模式：`{mode}`")
    if engine:
        a(f"- 引擎：`{engine}`")
    if db:
        a(f"- 数据库：`{db}`")
    if started:
        a(f"- 开始时间：{started}")
    if elapsed is not None:
        a(f"- 耗时：{elapsed:.1f}s")
    a(f"- 命中：**{len(rows)}** 条（" +
      " / ".join(f"{SEV_CN[k]} {counts[k]}" for k in SEV_ORDER if counts[k]) + "）")
    if stats:
        a(f"- 入账：新解析 {stats.get('parsed', 0)} 个产物，新增 {stats.get('findings_added', 0)} 条，"
          f"合并 {stats.get('findings_merged', 0)} 条，资产 +{stats.get('assets', 0)}")
    # 被拦的那批要在抬头就点出来：报告读者看到的「0 命中」必须和「被拦」分得开
    blocked = [r for r in rows if (r.get("waf_state") or "") == "blocked"]
    if blocked:
        a(f"- **被 WAF 拦**：{len(blocked)} 条 —— 被拦 ≠ 不存在，这几条要换出口/降速后重测再下结论")
    a("")
    a("> 级别口径：**L1** = 只到「看得见 / 可能受影响」（未验证可利用）；"
      "**L2** = 拿到了真实数据或凭据；**L3** = 拿到内部权限。交付看 L2 及以上。")
    a("")

    if notes:
        a("## 本次做了什么")
        a("")
        for n in notes:
            a(f"- {n}")
        a("")

    if campaign:
        L.extend(campaign_section(campaign))

    a("## 漏洞明细")
    a("")
    if not rows:
        a("本次没有命中。注意：0 命中 ≠ 目标安全——看下面的「未验证/跳过」一节。")
        a("")

    for i, r in enumerate(rows, 1):
        sev = (r.get("sev") or "info")
        lvl = level_of(r)
        a(f"### {i}. [{SEV_CN.get(sev, sev)}] {r.get('title') or '（无标题）'}")
        a("")
        a(f"- **发现方式**：{source_cn(r.get('sources') or '')}"
          + (f"（来源标记 `{r.get('sources')}`）" if r.get("sources") else ""))
        if lvl:
            a(f"- **验证级别**：{lvl}")
        loc = []
        if r.get("endpoint"):
            loc.append(f"`{r['endpoint']}`")
        if r.get("asset"):
            host = str(r["asset"]) + (f":{r['port']}" if r.get("port") else "")
            loc.append(f"资产 `{host}`")
        if loc:
            a("- **位置**：" + "　".join(loc))
        if r.get("param"):
            a(f"- **参数**：`{r['param']}`")
        if r.get("cve"):
            a(f"- **CVE**：{r['cve']}")
        if r.get("evidence"):
            a(f"- **判据/证据**：{r['evidence']}")
        ev_files = _evidence_files(str(r.get("files") or ""), str(r.get("endpoint") or ""))
        snippet = _evidence_snippet(ev_files)
        if snippet:
            a("- **证据（响应片段）**：")
            a("")
            a("  ```text")
            for line in snippet.splitlines():
                a(f"  {_fence(line)}")
            a("  ```")
            a("")
        if ev_files:
            a("- **证据文件**：")
            for p in ev_files:
                a(f"  - `{p}`")
        if r.get("repro"):
            a("- **复现**：")
            a("")
            a("  ```bash")
            for line in str(r["repro"]).splitlines() or [""]:
                a(f"  {_fence(line)}")
            a("  ```")
            a("")
        a(f"- **状态**：{(r.get('status') or '待验证')}"
          + (f"　**复验**：{r.get('verify_state')}" if r.get("verify_state") else ""))
        if r.get("waf_state"):
            # 每条命中自己带的三态：写报告的人不用回头查扫描日志就知道这条是不是被拦的
            who = f"（{r['waf']}）" if r.get("waf") else ""
            a(f"- **WAF 三态**：{wafmod.label(r['waf_state'])}{who}"
              + ("　—— 被拦 ≠ 不存在：这条要么换出口重测，要么在报告里注明「未测到」"
                 if r["waf_state"] == "blocked" else ""))
        if r.get("first_seen"):
            a(f"- **首次发现**：{r['first_seen']}　（最近：{r.get('last_seen') or '-'}）")
        if r.get("files"):
            a(f"- **原始产物**：`{r['files']}`")
        a("")

    # 未验证 / 未测项单列：这类条目最容易在报告里被当成「没有」而漏掉
    skipped = [r for r in rows if (r.get("sev") or "") == "info" and "未能验证" in str(r.get("title"))]
    if skipped:
        a("## 未验证 / 跳过（这些不是「没有漏洞」）")
        a("")
        for r in skipped:
            a(f"- {r.get('title')}　`{r.get('endpoint') or r.get('asset') or '-'}`"
              + (f"　—　{r.get('evidence')}" if r.get("evidence") else ""))
        a("")

    a("## 说明")
    a("")
    a("- 本工具在断网/内网环境运行：所有请求只发给目标本身，不访问任何第三方服务。")
    a("- 「版本区间命中」只说明组件版本落在受影响范围，是否可利用需按复现步骤人工/深度验证确认。")
    a("- 命中即证据：每条都附端点、判据、复现命令与原始产物路径，可逐条独立复核。")
    a("")
    return "\n".join(L)


def write(text: str, out_dir: str, name: str = "") -> str:
    """把报告写到 out_dir，返回绝对路径。"""
    os.makedirs(out_dir, exist_ok=True)
    path = os.path.join(out_dir, name or f"report-{time.strftime('%Y%m%d-%H%M%S')}.md")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    return os.path.abspath(path)
