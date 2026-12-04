#!/usr/bin/env python3
"""Deterministic Release Gate Adjudicator & Dual-Format Report Renderer (Markdown + Interactive HTML).

Computes GO / CONDITIONAL_GO / NO_GO strictly from structured JSON findings and acceptance criteria,
preventing prose-only self-grading or manual counting errors.
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def load_findings(paths: list[Path]) -> list[dict]:
    merged: list[dict] = []
    seen: set[tuple[str, str, int]] = set()
    for p in paths:
        data = json.loads(p.read_text(encoding="utf-8"))
        items = data.get("findings", data) if isinstance(data, dict) else data
        for f in items:
            key = (str(f.get("rule_id", "")), str(f.get("file", "")), int(f.get("line", 0)))
            if key in seen:
                continue
            seen.add(key)
            merged.append(f)
    merged.sort(key=lambda x: (SEVERITY_RANK.get(x.get("severity", "low"), 9), str(x.get("file", "")), int(x.get("line", 0))))
    return merged


def evaluate_gate(findings: list[dict], acceptance: dict) -> dict:
    sev_counts = {s: sum(1 for f in findings if f.get("severity") == s) for s in ("critical", "high", "medium", "low")}
    probe_counts: dict[str, int] = {}
    for f in findings:
        pr = f.get("probe", "security")
        probe_counts[pr] = probe_counts.get(pr, 0) + 1

    criteria = acceptance.get("criteria", [])
    unverified_items = acceptance.get("unverified_items", [])

    p0_total = sum(1 for c in criteria if c.get("priority") == "P0")
    p0_passed = sum(1 for c in criteria if c.get("priority") == "P0" and c.get("status") == "passed")
    p0_failed_or_blocked = [
        c for c in criteria if c.get("priority") == "P0" and c.get("status") in ("failed", "blocked")
    ]
    p0_unverified = [c for c in criteria if c.get("priority") == "P0" and c.get("status") == "unverified"]
    p1_failed = [c for c in criteria if c.get("priority") == "P1" and c.get("status") in ("failed", "blocked")]

    reasons: list[str] = []
    if sev_counts["critical"] > 0:
        reasons.append(f"存在 {sev_counts['critical']} 项 Critical 级致命漏洞/风险，触发强制阻断。")
    if sev_counts["high"] > 0:
        reasons.append(f"存在 {sev_counts['high']} 项 High 级高危缺陷，必须修复并复测后方可放行。")
    if p0_failed_or_blocked:
        ids = ", ".join(c["id"] for c in p0_failed_or_blocked)
        reasons.append(f"存在 {len(p0_failed_or_blocked)} 项 P0 验收标准未通过/受阻（{ids}）。")

    if reasons:
        verdict = "NO_GO"
        verdict_label = "阻断发布（NO-GO）"
    else:
        cond_reasons: list[str] = []
        if sev_counts["medium"] > 0:
            cond_reasons.append(f"存在 {sev_counts['medium']} 项 Medium 级问题需排期整改或豁免审批。")
        if p0_unverified:
            ids = ", ".join(c["id"] for c in p0_unverified)
            cond_reasons.append(f"存在 {len(p0_unverified)} 项 P0 验收项未实测（{ids}），需补测确认。")
        if p1_failed:
            ids = ", ".join(c["id"] for c in p1_failed)
            cond_reasons.append(f"存在 {len(p1_failed)} 项 P1 验收项未通过（{ids}）。")
        if unverified_items:
            cond_reasons.append(f"存在 {len(unverified_items)} 项环境受限未覆盖测试域，需在预发环境补齐。")

        if cond_reasons:
            verdict = "CONDITIONAL_GO"
            verdict_label = "有条件放行（CONDITIONAL GO）"
            reasons = cond_reasons
        else:
            verdict = "GO"
            verdict_label = "建议放行（GO）"
            reasons = ["所有 Critical/High/Medium 风险均为 0，全部 P0 验收标准已实测通过且无阻断性未验证项。"]

    return {
        "verdict": verdict,
        "verdict_label": verdict_label,
        "reasons": reasons,
        "severity_counts": sev_counts,
        "probe_counts": probe_counts,
        "p0_passed": p0_passed,
        "p0_total": p0_total,
        "unverified_count": len(unverified_items),
        "total_findings": len(findings),
    }


def render_markdown(title: str, findings: list[dict], acceptance: dict, gate: dict) -> str:
    sc = gate["severity_counts"]
    lines = [
        f"# 安全审计与发布验收门禁报告 — {title}",
        "",
        f"- **最终门禁裁决**：`{gate['verdict']}`（{gate['verdict_label']}）",
        f"- **被测版本 / 环境**：`{acceptance.get('version', 'N/A')}` · {acceptance.get('environment', 'Local Audit')}",
        f"- **发现统计**：Critical `{sc['critical']}` | High `{sc['high']}` | Medium `{sc['medium']}` | Low `{sc['low']}`（总计 `{gate['total_findings']}` 项）",
        f"- **P0 验收通过率**：`{gate['p0_passed']} / {gate['p0_total']}` · 未验证域 `{gate['unverified_count']}` 项",
        "",
        "## 1. 门禁裁决依据（机器确定性判定）",
    ]
    for r in gate["reasons"]:
        lines.append(f"- {r}")

    lines.extend(["", "## 2. 证据驱动缺陷清单（按严重度排序）", ""])
    if not findings:
        lines.append("> 未检出已知风险模式缺陷。注意：无告警不代表零风险，仍需结合人工评审与动态压测。")
    else:
        lines.append("| ID | 严重度 | 探针 | 规则 ID | 位置 | 摘要与修复建议 |")
        lines.append("| :--- | :---: | :---: | :--- | :--- | :--- |")
        for f in findings:
            loc = f"`{f.get('file', '')}:{f.get('line', 0)}`"
            desc = f"**{f.get('title', '')}**<br>证据：`{str(f.get('evidence', '')).replace('|', '/')}`<br>修复：{f.get('remediation', '')}"
            lines.append(
                f"| {f.get('id', '')} | `{str(f.get('severity', '')).upper()}` | `{f.get('probe', 'security')}` | "
                f"`{f.get('rule_id', '')}` | {loc} | {desc} |"
            )

    lines.extend(["", "## 3. 验收测试追踪矩阵（Acceptance Matrix）", ""])
    lines.append("| AC ID | 类别 | 优先级 | 验收标准 | 状态 | 实测证据 |")
    lines.append("| :--- | :---: | :---: | :--- | :---: | :--- |")
    for c in acceptance.get("criteria", []):
        lines.append(
            f"| {c.get('id', '')} | `{c.get('category', '')}` | `{c.get('priority', '')}` | "
            f"{c.get('description', '')} | `{c.get('status', '')}` | {c.get('evidence', '')} |"
        )

    lines.extend(["", "## 4. 未验证项与能力边界声明（Unverified Items）", ""])
    unverified = acceptance.get("unverified_items", [])
    if not unverified:
        lines.append("- 本次声明的测试域均已完成实测验证。")
    else:
        for u in unverified:
            lines.append(f"- **{u.get('area', '')}**：{u.get('reason', '')} → *建议补测*：{u.get('recommended_action', '')}")

    return "\n".join(lines) + "\n"


def render_html(title: str, findings: list[dict], acceptance: dict, gate: dict) -> str:
    safe_title = html.escape(title)
    verdict = gate["verdict"]
    verdict_cls = "verdict-no" if verdict == "NO_GO" else ("verdict-cond" if verdict == "CONDITIONAL_GO" else "verdict-go")
    sc = gate["severity_counts"]
    p0_rate = f"{gate['p0_passed']}/{gate['p0_total']}"
    data_blob = json.dumps(
        {"findings": findings, "acceptance": acceptance, "gate": gate},
        ensure_ascii=False,
    ).replace("</", "<\\/")

    reasons_html = "".join(f"<li>{html.escape(r)}</li>" for r in gate["reasons"])
    unverified_html = (
        "".join(
            f"<div class='unverified-item'><strong>{html.escape(u.get('area', ''))}</strong>"
            f"<p>{html.escape(u.get('reason', ''))}</p>"
            f"<div class='remedy'>建议补测：{html.escape(u.get('recommended_action', ''))}</div></div>"
            for u in acceptance.get("unverified_items", [])
        )
        or "<p class='muted'>本次声明的测试域均已完成实测验证。</p>"
    )

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>安全与发布验收门禁报告 — {safe_title}</title>
  <style>
    :root {{
      --bg: #FAF9F6;
      --surface: #FFFFFF;
      --subtle: #F3F2EE;
      --border: #E4E2DC;
      --text: #18181B;
      --muted: #52525B;
      --accent: #0F766E;
      --accent-soft: #CCFBF1;
      --crit: #991B1B;
      --crit-bg: #FEE2E2;
      --high: #B91C1C;
      --high-bg: #FEF2F2;
      --med: #B45309;
      --med-bg: #FEF3C7;
      --low: #1D4ED8;
      --low-bg: #DBEAFE;
      --ok: #15803D;
      --ok-bg: #DCFCE7;
      --font-sans: "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans SC", "Inter", system-ui, sans-serif;
      --font-mono: "JetBrains Mono", "SFMono-Regular", Consolas, monospace;
      --radius: 10px;
    }}
    * {{ box-sizing: border-box; }}
    html, body {{
      margin: 0; padding: 0; background: var(--bg); color: var(--text);
      font-family: var(--font-sans); font-size: 14px; line-height: 1.65; overflow-x: hidden;
    }}
    .mono {{ font-family: var(--font-mono); font-variant-numeric: tabular-nums; }}
    header {{
      background: var(--surface); border-bottom: 1px solid var(--border);
      padding: 14px 24px; display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px;
    }}
    .head-left h1 {{ margin: 0; font-size: 18px; font-weight: 600; }}
    .head-meta {{ font-size: 12px; color: var(--muted); margin-top: 2px; }}
    .verdict-badge {{
      padding: 6px 14px; border-radius: 9999px; font-weight: 600; font-size: 13px; letter-spacing: 0.02em; white-space: nowrap;
    }}
    .verdict-no {{ background: var(--crit-bg); color: var(--crit); border: 1px solid #FCA5A5; }}
    .verdict-cond {{ background: var(--med-bg); color: var(--med); border: 1px solid #FCD34D; }}
    .verdict-go {{ background: var(--ok-bg); color: var(--ok); border: 1px solid #86EFAC; }}

    main {{ max-width: 1240px; margin: 0 auto; padding: 20px 24px 40px; }}
    .reason-box {{
      background: var(--surface); border: 1px solid var(--border); border-left: 4px solid var(--crit);
      border-radius: var(--radius); padding: 14px 18px; margin-bottom: 18px;
    }}
    .reason-box.verdict-cond {{ border-left-color: var(--med); }}
    .reason-box.verdict-go {{ border-left-color: var(--ok); }}
    .reason-box h2 {{ margin: 0 0 6px; font-size: 14px; }}
    .reason-box ul {{ margin: 0; padding-left: 18px; color: var(--muted); font-size: 13px; }}

    .kpi-grid {{
      display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px; margin-bottom: 20px;
    }}
    .kpi {{
      background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 14px 16px;
    }}
    .kpi-label {{ font-size: 12px; color: var(--muted); margin-bottom: 4px; }}
    .kpi-val {{ font-size: 24px; font-weight: 600; line-height: 1.2; white-space: nowrap; }}
    .kpi-sub {{ font-size: 11.5px; color: var(--muted); margin-top: 4px; line-height: 1.4; }}
    .nowrap {{ white-space: nowrap; }}

    .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 14px; }}
    button {{
      font-family: inherit; font-size: 13px; cursor: pointer;
      border: 1px solid var(--border); background: var(--surface); color: var(--text);
      padding: 6px 12px; border-radius: 6px;
    }}
    button:hover {{ background: var(--subtle); }}
    button:focus-visible, input:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; }}
    .tab-btn[aria-selected="true"] {{ background: var(--accent); border-color: var(--accent); color: #FFFFFF; font-weight: 500; }}

    .toolbar {{
      display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 12px;
    }}
    .pills {{ display: flex; flex-wrap: wrap; gap: 6px; }}
    .pill {{ border-radius: 9999px; padding: 4px 12px; font-size: 12px; color: var(--muted); }}
    .pill[aria-pressed="true"] {{ background: var(--text); border-color: var(--text); color: #FFFFFF; }}
    .search-input {{
      border: 1px solid var(--border); background: var(--surface); border-radius: 6px;
      padding: 6px 10px; min-width: 240px; color: var(--text); font-size: 13px;
    }}

    .panel {{ background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); overflow: hidden; }}
    .finding-item {{ padding: 14px 18px; border-bottom: 1px solid var(--border); }}
    .finding-item:last-child {{ border-bottom: none; }}
    .finding-top {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px; }}
    .finding-title {{ font-weight: 600; font-size: 14px; }}
    .badge {{
      display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 9999px;
      font-size: 12px; font-weight: 500; white-space: nowrap;
    }}
    .sev-critical {{ background: var(--crit-bg); color: var(--crit); }}
    .sev-high {{ background: var(--high-bg); color: var(--high); }}
    .sev-medium {{ background: var(--med-bg); color: var(--med); }}
    .sev-low {{ background: var(--low-bg); color: var(--low); }}
    .st-passed {{ background: var(--ok-bg); color: var(--ok); }}
    .st-failed, .st-blocked {{ background: var(--crit-bg); color: var(--crit); }}
    .st-unverified {{ background: var(--med-bg); color: var(--med); }}
    .probe-tag {{ background: var(--subtle); color: var(--muted); }}

    .evidence-code {{
      margin: 8px 0; padding: 8px 12px; background: var(--subtle); border: 1px solid var(--border);
      border-radius: 6px; font-size: 12.5px; overflow-x: auto; white-space: pre-wrap; word-break: break-all;
    }}
    .remedy {{ font-size: 13px; color: var(--accent); margin-top: 4px; }}
    .muted {{ color: var(--muted); font-size: 13px; }}

    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
    th {{ text-align: left; background: var(--subtle); color: var(--muted); font-weight: 500; padding: 10px 14px; border-bottom: 1px solid var(--border); white-space: nowrap; }}
    td {{ padding: 12px 14px; border-bottom: 1px solid var(--border); vertical-align: top; }}
    tr:last-child td {{ border-bottom: none; }}
    td:first-child {{ white-space: nowrap; }}

    .unverified-item {{ padding: 12px 16px; border-bottom: 1px solid var(--border); }}
    .unverified-item:last-child {{ border-bottom: none; }}
    .unverified-item p {{ margin: 4px 0; color: var(--muted); font-size: 13px; }}

    .section-view {{ display: none; }}
    .section-view.active {{ display: block; }}

    @media (max-width: 900px) {{
      .kpi-grid {{ grid-template-columns: repeat(2, minmax(0, 1fr)); }}
    }}
    @media (max-width: 768px) {{
      header, main {{ padding-left: 16px; padding-right: 16px; }}
      button, .pill, .tab-btn {{ min-height: 44px; padding: 8px 12px; }}
      .search-input {{ width: 100%; min-width: 0; font-size: 16px; min-height: 44px; }}
      .kpi-val {{ font-size: 20px; }}
    }}
    @media (prefers-reduced-motion: reduce) {{
      *, *::before, *::after {{ transition: none !important; animation: none !important; }}
    }}
  </style>
</head>
<body>
  <header>
    <div class="head-left">
      <h1>安全审计与发布验收门禁报告 — {safe_title}</h1>
      <div class="head-meta mono">
        版本：{html.escape(str(acceptance.get('version', 'N/A')))} · 环境：{html.escape(str(acceptance.get('environment', 'Local Audit')))}
      </div>
    </div>
    <span class="verdict-badge {verdict_cls}" role="status">{html.escape(gate['verdict_label'])}</span>
  </header>

  <main>
    <section class="reason-box {verdict_cls}" aria-label="门禁裁决依据">
      <h2>机器确定性裁决依据（禁止模型手算）</h2>
      <ul>{reasons_html}</ul>
    </section>

    <section class="kpi-grid" aria-label="核心门禁指标">
      <div class="kpi">
        <div class="kpi-label">阻断级缺陷（Critical + High）</div>
        <div class="kpi-val mono" style="color:{'var(--crit)' if (sc['critical']+sc['high'])>0 else 'var(--ok)'}">{sc['critical'] + sc['high']} 项</div>
        <div class="kpi-sub mono"><span class="nowrap">Critical {sc['critical']}</span> · <span class="nowrap">High {sc['high']}</span></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">待改进项（Medium + Low）</div>
        <div class="kpi-val mono">{sc['medium'] + sc['low']} 项</div>
        <div class="kpi-sub mono"><span class="nowrap">Medium {sc['medium']}</span> · <span class="nowrap">Low {sc['low']}</span></div>
      </div>
      <div class="kpi">
        <div class="kpi-label">P0 验收标准通过率</div>
        <div class="kpi-val mono">{p0_rate}</div>
        <div class="kpi-sub">来源：验收追踪矩阵</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">诚实声明未验证域</div>
        <div class="kpi-val mono">{gate['unverified_count']} 项</div>
        <div class="kpi-sub">未实测绝不伪造通过</div>
      </div>
    </section>

    <div class="tabs" role="tablist" aria-label="切换报告视图">
      <button type="button" class="tab-btn" data-tab="findings" role="tab" aria-selected="true">安全与插件缺陷（{gate['total_findings']}）</button>
      <button type="button" class="tab-btn" data-tab="acceptance" role="tab" aria-selected="false">验收追踪矩阵（{len(acceptance.get('criteria', []))}）</button>
      <button type="button" class="tab-btn" data-tab="unverified" role="tab" aria-selected="false">未验证项声明（{gate['unverified_count']}）</button>
    </div>

    <section id="tab-findings" class="section-view active" aria-label="缺陷证据列表">
      <div class="toolbar">
        <div class="pills" role="group" aria-label="按严重度或探针筛选">
          <button type="button" class="pill" data-sev="all" aria-pressed="true">全部</button>
          <button type="button" class="pill" data-sev="critical" aria-pressed="false">Critical ({sc['critical']})</button>
          <button type="button" class="pill" data-sev="high" aria-pressed="false">High ({sc['high']})</button>
          <button type="button" class="pill" data-sev="medium" aria-pressed="false">Medium ({sc['medium']})</button>
          <button type="button" class="pill" data-sev="plugin" aria-pressed="false">仅插件探针</button>
        </div>
        <input type="search" id="findingSearch" class="search-input" placeholder="搜索规则 ID、文件路径或关键词…" aria-label="搜索缺陷" />
      </div>
      <div class="panel" id="findingsContainer"></div>
    </section>

    <section id="tab-acceptance" class="section-view" aria-label="验收矩阵">
      <div class="panel table-wrap">
        <table>
          <thead>
            <tr><th>AC ID</th><th>类别</th><th>优先级</th><th>验收标准</th><th>状态</th><th>实测证据</th></tr>
          </thead>
          <tbody id="acceptanceBody"></tbody>
        </table>
      </div>
    </section>

    <section id="tab-unverified" class="section-view" aria-label="未验证项">
      <div class="panel">{unverified_html}</div>
    </section>
  </main>

  <script>
    const REPORT = {data_blob};
    let activeFilter = "all";
    let queryText = "";

    function esc(s) {{
      return String(s || "").replace(/[&<>"]/g, ch => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}}[ch]));
    }}

    function renderFindings() {{
      const box = document.getElementById("findingsContainer");
      const list = REPORT.findings.filter(f => {{
        if (activeFilter === "plugin" && f.probe !== "plugin") return false;
        if (["critical", "high", "medium", "low"].includes(activeFilter) && f.severity !== activeFilter) return false;
        if (queryText) {{
          const hay = `${{f.id}} ${{f.rule_id}} ${{f.title}} ${{f.file}} ${{f.evidence}}`.toLowerCase();
          if (!hay.includes(queryText.toLowerCase())) return false;
        }}
        return true;
      }});

      if (!list.length) {{
        box.innerHTML = `<div class="finding-item"><p class="muted">当前筛选条件下无匹配缺陷记录。</p></div>`;
        return;
      }}

      box.innerHTML = list.map(f => `
        <article class="finding-item">
          <div class="finding-top">
            <div class="finding-title"><span class="mono">${{esc(f.id)}}</span> · ${{esc(f.title)}}</div>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <span class="badge sev-${{esc(f.severity)}} mono">${{esc(String(f.severity).toUpperCase())}}</span>
              <span class="badge probe-tag mono">${{esc(f.probe || "security")}}</span>
              <span class="badge probe-tag mono">${{esc(f.rule_id)}}</span>
            </div>
          </div>
          <div class="muted mono" style="margin-top:4px;">位置：${{esc(f.file)}}:${{esc(f.line)}}</div>
          <pre class="evidence-code mono">${{esc(f.evidence)}}</pre>
          <div class="muted">影响：${{esc(f.impact)}}</div>
          <div class="remedy">修复建议：${{esc(f.remediation)}}</div>
        </article>
      `).join("");
    }}

    function renderAcceptance() {{
      const tbody = document.getElementById("acceptanceBody");
      const rows = (REPORT.acceptance.criteria || []).map(c => `
        <tr>
          <td class="mono">${{esc(c.id)}}</td>
          <td><span class="badge probe-tag mono">${{esc(c.category)}}</span></td>
          <td class="mono">${{esc(c.priority)}}</td>
          <td>${{esc(c.description)}}</td>
          <td><span class="badge st-${{esc(c.status)}} mono">${{esc(c.status)}}</span></td>
          <td class="muted">${{esc(c.evidence)}}</td>
        </tr>
      `).join("");
      tbody.innerHTML = rows || `<tr><td colspan="6" class="muted">暂无验收记录。</td></tr>`;
    }}

    document.querySelectorAll(".tab-btn").forEach(btn => {{
      btn.addEventListener("click", () => {{
        document.querySelectorAll(".tab-btn").forEach(b => b.setAttribute("aria-selected", String(b === btn)));
        document.querySelectorAll(".section-view").forEach(s => s.classList.remove("active"));
        document.getElementById("tab-" + btn.dataset.tab).classList.add("active");
      }});
    }});

    document.querySelectorAll(".pill").forEach(btn => {{
      btn.addEventListener("click", () => {{
        activeFilter = btn.dataset.sev;
        document.querySelectorAll(".pill").forEach(b => b.setAttribute("aria-pressed", String(b === btn)));
        renderFindings();
      }});
    }});

    document.getElementById("findingSearch").addEventListener("input", e => {{
      queryText = e.target.value.trim();
      renderFindings();
    }});

    document.addEventListener("keydown", e => {{
      if (e.key === "Escape") {{
        queryText = "";
        document.getElementById("findingSearch").value = "";
        renderFindings();
      }}
    }});

    renderFindings();
    renderAcceptance();
  </script>
</body>
</html>
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Compute deterministic GO/NO-GO gate verdict and render MD + HTML reports.")
    parser.add_argument("--findings", nargs="+", type=Path, required=True, help="One or more findings JSON paths")
    parser.add_argument("--acceptance", type=Path, required=True, help="Acceptance matrix JSON path")
    parser.add_argument("--title", default="Target System", help="Report display title")
    parser.add_argument("--out-md", type=Path, help="Output Markdown report path")
    parser.add_argument("--out-html", type=Path, help="Output self-contained HTML dashboard path")
    parser.add_argument("--strict-exit", action="store_true", help="Exit 1 when verdict is NO_GO")
    args = parser.parse_args()

    findings = load_findings(args.findings)
    acceptance = json.loads(args.acceptance.read_text(encoding="utf-8"))
    gate = evaluate_gate(findings, acceptance)

    if args.out_md:
        args.out_md.parent.mkdir(parents=True, exist_ok=True)
        args.out_md.write_text(render_markdown(args.title, findings, acceptance, gate), encoding="utf-8")
    if args.out_html:
        args.out_html.parent.mkdir(parents=True, exist_ok=True)
        args.out_html.write_text(render_html(args.title, findings, acceptance, gate), encoding="utf-8")

    sc = gate["severity_counts"]
    print(
        f"[GATE] Verdict={gate['verdict']} | findings={gate['total_findings']} "
        f"(C={sc['critical']}, H={sc['high']}, M={sc['medium']}, L={sc['low']}) | "
        f"P0={gate['p0_passed']}/{gate['p0_total']} | unverified={gate['unverified_count']}"
    )
    if args.strict_exit and gate["verdict"] == "NO_GO":
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
