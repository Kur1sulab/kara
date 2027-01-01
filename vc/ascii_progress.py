"""Kara 实时 ASCII 进度动画（纯标准库）。

设计目标：
- 事件驱动：由 CampaignRunner / lab / redteam 的真实阶段与 phase 回调触发；
- 终端安全：auto 模式只在 stderr 是 TTY 时启用 ASCII 面板；
- 可测试：ascii/plain 可显式开启，off 完全静默。
"""
from __future__ import annotations

import os
import shutil
import sys
import threading
import time
import unicodedata
from typing import Any, Callable, Dict, List, Optional, TextIO, Tuple

STAGES: Tuple[Tuple[str, str], ...] = (
    ("intake", "案卷录入"),
    ("recon", "资产侦察"),
    ("validate", "漏洞验证"),
    ("graph", "攻击路径"),
    ("lab-post", "靶场/后渗透"),
    ("report", "报告生成"),
)
STAGE_INDEX = {k: i for i, (k, _) in enumerate(STAGES)}
PHASE_LABELS: Dict[str, str] = {
    "initial_access": "初始访问",
    "privilege_escalation": "权限提升",
    "lateral_movement": "横向移动",
    "persistence": "持久化",
    "collection": "采集",
    "rollback": "回滚",
    "request": "请求基线",
    "login": "登录验证",
    "idor": "越权验证",
    "logic": "逻辑漏洞",
    "ssrf": "SSRF 回连",
    "cve": "CVE 验证",
}
STATUS_MARK = {
    "pending": "[  ]",
    "running": "[>>]",
    "completed": "[OK]",
    "verified": "[OK]",
    "skipped": "[--]",
    "error": "[!!]",
    "blocked": "[!!]",
    "failed": "[!!]",
    "stopped": "[..]",
    "interrupted": "[..]",
}
SPINNER = "|/-\\"


def _width(text: str) -> int:
    total = 0
    for ch in str(text):
        if unicodedata.combining(ch):
            continue
        total += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return total


def fit(text: str, width: int) -> str:
    """按终端显示宽度截断并补齐（中文按 2 列）。"""
    width = max(0, int(width))
    out: List[str] = []
    used = 0
    for ch in str(text):
        cw = 0 if unicodedata.combining(ch) else (
            2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1)
        if used + cw > width:
            break
        out.append(ch)
        used += cw
    if used < width:
        out.append(" " * (width - used))
    return "".join(out)


def _short_elapsed(seconds: float) -> str:
    seconds = max(0.0, float(seconds))
    if seconds < 60:
        return f"{seconds:4.1f}s"
    return f"{int(seconds // 60):02d}:{int(seconds % 60):02d}"


def _bar(tick: int, width: int = 22, span: int = 5) -> str:
    width = max(8, int(width))
    span = max(2, int(span))
    head = tick % width
    return "[" + "".join("#" if (i - head) % width < span else "." for i in range(width)) + "]"


def _anim_lines(active: str, tick: int, detail: str, running: bool) -> List[str]:
    """每种环节返回两行纯 ASCII 动画（可用中文字段 detail）。"""
    sp = SPINNER[tick % 4]
    bar = _bar(tick)
    detail = " ".join(str(detail or "").split())
    if not running:
        marker = "done" if active else "wait"
        return [f"  [{marker}] {active or 'kara'} finished", ""]
    key = active or "lab-post"
    if key == "intake":
        arrow = " " * (tick % 8) + "==>"
        return [f"  {bar}  case file <- scope", f"  {sp}  {arrow:<11} bind targets/evidence"]
    if key == "recon":
        sweep = ["   /--\\   ", "   |  |   ", "   \\--/   ", "   |  |   "][tick % 4]
        return [f"  {sweep} {bar}  scan {detail or 'targets'}", f"  {sp}  ports / fingerprint / api"]
    if key == "validate":
        cross = ["[>  ]", "[>> ]", "[>>>]", "[ >>]", "[  >]", "[   ]"][tick % 6]
        return [f"  {cross} {bar}  confirm findings", f"  {sp}  replay {detail or 'candidate'}"]
    if key == "graph":
        nodes = "o" + ("--o" * (tick % 5))
        return [f"  {nodes:<14}  {bar}  attack path", f"  {sp}  stitch evidence -> finding"]
    if key == "report":
        wrote = "#" * (tick % 18)
        return [f"  +----------------------+  write {wrote}",
                f"  | {bar} | {sp}  markdown report"]
    if key == "initial_access":
        arrow = ["  >    ", "  =>   ", "  ==>  ", "  ===> ", "   ==> ", "    => "][tick % 6]
        return [f"  [WEB]{arrow}[SHELL/C2]", f"  {sp}  exploit {detail or 'initial access'}"]
    if key == "privilege_escalation":
        arrow = ["  ->   ", "  -->  ", "  ---> ", "  ---->"][tick % 4]
        return [f"  [user]{arrow}[root]  {sp}",
                f"  {bar}  escalate {detail or 'privilege'}"]
    if key == "lateral_movement":
        wave = "~" * ((tick % 6) + 1)
        return [f"  [app] {wave:>7} [internal]  {sp}",
                f"  {bar}  lateral {detail or 'pivot'}"]
    if key == "persistence":
        pulse = "*" * ((tick % 5) + 1)
        return [f"  [cron]  {pulse:<5} * * * *  beacon  {sp}",
                f"  {bar}  persistence {detail or 'restart'}"]
    if key == "collection":
        cur = "_" if tick % 2 == 0 else " "
        return [f"  [>_] collect{cur}  cat /root/flag  {sp}",
                f"  {bar}  {detail or 'session evidence'}"]
    if key == "rollback":
        erase = "." * (tick % 18) + "=" * (17 - (tick % 18))
        return [f"  [rm -f {erase}]  test ! -e",
                f"  {sp}  rollback {detail or 'verify artifacts'}"]
    if key in PHASE_LABELS:
        return [f"  {sp}  {PHASE_LABELS[key]} ({key})  {bar}",
                f"  {detail or 'synthetic_lab'}"]
    return [f"  {bar}  {key}", f"  {sp}  {detail or 'penetration pipeline'}"]


class _NoopProgress:
    mode = "off"

    def __call__(self, event: Dict[str, Any]) -> None:
        return None

    def close(self) -> None:
        return None


class AsciiProgress:
    """单面板实时刷新：每个 campaign stage 一行，当前环节两行 ASCII 动画。"""

    PANEL_LINES = 13

    def __init__(self, stream: Optional[TextIO] = None, mode: str = "auto"):
        self.stream = stream if stream is not None else sys.stderr
        requested = str(mode or "auto").lower()
        if requested == "auto":
            requested = "ascii" if bool(getattr(self.stream, "isatty", lambda: False)()) else "off"
        if requested not in ("ascii", "plain", "off"):
            requested = "off"
        self.mode = requested
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._stage_status: Dict[str, str] = {k: "pending" for k, _ in STAGES}
        self._stage_started: Dict[str, float] = {}
        self._stage_elapsed: Dict[str, float] = {}
        self._active_stage = ""
        self._profile = ""
        self._targets = 0
        self._case_id = ""
        self._plan_id = ""
        self._subphase = ""
        self._sub_status = ""
        self._sub_detail = ""
        self._sub_done: List[Tuple[str, str]] = []
        self._detail = ""
        self._events = 0
        self._started = time.monotonic()
        self._tick = 0
        self._drawn = 0
        if self.mode == "ascii":
            self._thread = threading.Thread(target=self._run, name="kara-ascii-progress",
                                            daemon=True)
            self._thread.start()

    # ------------------------------------------------------------ event input
    def __call__(self, event: Dict[str, Any]) -> None:
        self.emit(event)

    def emit(self, event: Dict[str, Any]) -> None:
        if self.mode == "off" or not isinstance(event, dict):
            return
        with self._lock:
            self._apply(event)
        if self.mode == "plain":
            self._emit_plain(event)

    def _apply(self, event: Dict[str, Any]) -> None:
        self._events += 1
        kind = str(event.get("event") or "")
        now = time.monotonic()
        if kind == "campaign_start":
            self._profile = str(event.get("profile") or "")
            try:
                self._targets = int(event.get("targets") or 0)
            except (TypeError, ValueError):
                self._targets = 0
            self._case_id = str(event.get("campaign_id") or "")
            stages = event.get("stages")
            if isinstance(stages, dict):
                for stage, status in stages.items():
                    if stage in self._stage_status:
                        self._stage_status[stage] = str(status or "pending")
            return
        if kind == "stage_start":
            stage = str(event.get("stage") or "")
            if stage in self._stage_status:
                self._stage_status[stage] = "running"
                self._stage_started[stage] = now
                self._active_stage = stage
                if stage == "lab-post":
                    self._sub_done = []
                    self._subphase = ""
                    self._sub_detail = ""
            return
        if kind == "stage_end":
            stage = str(event.get("stage") or "")
            status = str(event.get("status") or "completed")
            if stage in self._stage_status:
                self._stage_status[stage] = status
                started = self._stage_started.pop(stage, None)
                if started is not None:
                    self._stage_elapsed[stage] = now - started
            if self._active_stage == stage:
                self._active_stage = ""
            self._detail = str(event.get("reason") or "")
            return
        if kind == "plan_start":
            self._plan_id = str(event.get("plan_id") or "")
            self._detail = str(event.get("profile") or "")
            return
        if kind in ("redteam_phase_start", "lab_step_start"):
            phase = str(event.get("phase") or event.get("kind") or "")
            if kind == "lab_step_start":
                phase = str(event.get("kind") or "request")
            self._subphase = phase
            self._sub_status = "running"
            self._sub_detail = str(event.get("detail") or event.get("name") or "")
            return
        if kind in ("redteam_phase_end", "lab_step_end"):
            phase = str(event.get("phase") or event.get("kind") or "")
            status = str(event.get("status") or "verified")
            if stage := self._subphase:
                self._sub_done.append((stage, status))
            self._subphase = ""
            self._sub_status = status
            self._sub_detail = ""
            return
        if kind == "redteam_start":
            self._plan_id = str(event.get("plan_id") or "")
            self._sub_done = []
            return
        if kind == "redteam_end":
            self._detail = str(event.get("status") or "")
            return

    # ------------------------------------------------------------ plain mode
    def _emit_plain(self, event: Dict[str, Any]) -> None:
        kind = str(event.get("event") or "")
        stream = self.stream
        if kind == "campaign_start":
            stream.write(f"[kara] campaign profile={event.get('profile') or '-'} "
                         f"targets={event.get('targets', 0)}\n")
        elif kind == "stage_start":
            stream.write(f"[kara] >> stage {event.get('stage')}\n")
        elif kind == "stage_end":
            stream.write(f"[kara] -- stage {event.get('stage')}={event.get('status')}\n")
        elif kind == "redteam_phase_start":
            stream.write(f"[kara]   >> phase {event.get('phase')} {event.get('detail') or ''}\n".rstrip() + "\n")
        elif kind == "redteam_phase_end":
            stream.write(f"[kara]   -- phase {event.get('phase')}={event.get('status')}\n")
        elif kind == "lab_step_start":
            stream.write(f"[kara]   >> step {event.get('kind')} {event.get('name') or ''}\n".rstrip() + "\n")
        elif kind == "lab_step_end":
            stream.write(f"[kara]   -- step {event.get('kind')}={event.get('status')}\n")
        else:
            return
        try:
            stream.flush()
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------ render loop
    def _run(self) -> None:
        while not self._stop.wait(0.08):
            self._render()

    def _current_key(self) -> str:
        if self._subphase:
            return self._subphase
        return self._active_stage or ""

    def _build_lines(self) -> List[str]:
        cols = 96
        try:
            cols = shutil.get_terminal_size((96, 24)).columns
        except Exception:  # noqa: BLE001
            pass
        panel_width = min(max(int(cols) - 1, 48), 100)
        inner = max(10, panel_width - 4)
        now = time.monotonic()
        elapsed = now - self._started
        stage_order = [k for k, _ in STAGES]
        running_idx = (stage_order.index(self._active_stage) + 1
                       if self._active_stage in STAGE_INDEX else 0)
        active_idx = running_idx or sum(1 for s in self._stage_status.values()
                                        if s in ("completed", "verified")) + 1
        active_idx = min(active_idx, len(STAGES))
        header = (f"KARA LIVE | profile={self._profile or '-'} | targets={self._targets}"
                  f" | {active_idx}/{len(STAGES)} | events={self._events}")
        lines = ["+" + "-" * (panel_width - 2) + "+",
                 "| " + fit(header, inner) + " |",
                 "+" + "-" * (panel_width - 2) + "+"]
        for i, (stage, label) in enumerate(STAGES, 1):
            status = self._stage_status.get(stage, "pending")
            mark = STATUS_MARK.get(status, "[??]")
            if status == "running" and stage in self._stage_started:
                elapsed_s = now - self._stage_started[stage]
                timing = _short_elapsed(elapsed_s)
            elif stage in self._stage_elapsed:
                timing = _short_elapsed(self._stage_elapsed[stage])
            else:
                timing = ""
            if stage == "lab-post" and self._profile:
                label = "红队实战" if self._profile == "redteam-lab" else (
                    "本地靶场" if self._profile == "local-lab" else label)
            row = f"{mark} {i}/{len(STAGES)} {stage:<9} {label} {timing}"
            lines.append("| " + fit(row, inner) + " |")
        chain_parts: List[str] = []
        for phase, status in self._sub_done:
            label = PHASE_LABELS.get(phase, phase)
            mark = STATUS_MARK.get(status, "[??]")
            chain_parts.append(f"{label}{mark}")
        if self._subphase:
            chain_parts.append(
                f"{PHASE_LABELS.get(self._subphase, self._subphase)}[>>]")
        if chain_parts:
            chain_text = "chain: " + " > ".join(chain_parts)
        elif self._plan_id:
            chain_text = f"chain: plan {self._plan_id} waiting..."
        elif self._detail:
            chain_text = str(self._detail)
        else:
            chain_text = "chain: waiting for penetration phase..."
        lines.append("| " + fit(chain_text, inner) + " |")
        key = self._current_key()
        detail = self._sub_detail if self._subphase else (
            self._plan_id or self._detail or "")
        running = bool(self._active_stage or self._subphase)
        anim = _anim_lines(key, self._tick, detail, running)
        self._tick += 1
        for line in anim[:2]:
            lines.append("| " + fit(line, inner) + " |")
        footer = f"elapsed {_short_elapsed(elapsed)} | stderr TTY live | Ctrl-C stops safely"
        lines.append("+" + "-" * (panel_width - 2) + "+")
        lines.append("| " + fit(footer, inner) + " |")
        lines.append("+" + "-" * (panel_width - 2) + "+")
        return lines

    def _render(self) -> None:
        if self.mode != "ascii":
            return
        with self._lock:
            lines = self._build_lines()
            try:
                if self._drawn:
                    self.stream.write(f"\x1b[{self._drawn}A")
                for line in lines:
                    self.stream.write("\x1b[2K" + line + "\n")
                self.stream.flush()
                self._drawn = len(lines)
            except Exception:  # noqa: BLE001
                pass

    def close(self) -> None:
        if self.mode == "ascii":
            self._stop.set()
            if self._thread is not None:
                self._thread.join(timeout=0.5)
            self._render()
        elif self.mode == "plain":
            try:
                self.stream.flush()
            except Exception:  # noqa: BLE001
                pass


def make_progress(stream: Optional[TextIO] = None, mode: str = "auto") -> Any:
    requested = str(mode or "auto").lower()
    if requested == "off":
        return _NoopProgress()
    if requested == "auto":
        st = stream if stream is not None else sys.stderr
        if not bool(getattr(st, "isatty", lambda: False)()):
            return _NoopProgress()
    return AsciiProgress(stream=stream, mode=requested)
