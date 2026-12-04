#!/usr/bin/env python3
"""Zero-dependency Plugin, Skill & MCP Contract and Least-Privilege Auditor.

Audits:
1. Plugin manifests (.claude-plugin/plugin.json, marketplace.json, mcp.json): valid JSON, required metadata, valid entry paths.
2. Agent Skills (SKILL.md): YAML frontmatter name/description hygiene, broken relative references/scripts links, Python syntax.
3. Least-privilege policy: detects overly broad wildcard tool permissions (e.g., Bash(*), Shell(*), Write(*)).
4. Portability & supply-chain hygiene: detects hardcoded host user paths (/Users/..., C:\\Users\\...).
"""

from __future__ import annotations

import argparse
import json
import py_compile
import re
import sys
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.DOTALL)
MD_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#]+)(?:#[^)]+)?\)")
WILDCARD_TOOL_RE = re.compile(r"\b(?:Bash|Shell|Terminal|Write|Edit|Exec)\s*\(\s*\*\s*\)", re.IGNORECASE)
HARDCODED_HOST_PATH_RE = re.compile(r"(?:/Users/[A-Za-z0-9._-]+/|C:\\\\?Users\\\\?[A-Za-z0-9._-]+\\\\?)")


def parse_frontmatter(raw_yaml: str) -> dict[str, str]:
    data: dict[str, str] = {}
    lines = raw_yaml.splitlines()
    i = 0
    while i < len(lines):
        m = re.match(r"^([A-Za-z0-9_-]+):\s*(.*)$", lines[i])
        if m:
            k, v = m.group(1), m.group(2).strip()
            if v in (">-", ">", "|", "|-"):
                buf = []
                i += 1
                while i < len(lines) and (lines[i].startswith("  ") or lines[i].strip() == ""):
                    buf.append(lines[i].strip())
                    i += 1
                data[k] = " ".join(x for x in buf if x)
                continue
            data[k] = v.strip('"').strip("'")
        i += 1
    return data


def audit_target(target: Path) -> dict:
    findings: list[dict] = []
    counter = 1

    def add_finding(
        rule_id: str,
        severity: str,
        title: str,
        file_path: Path,
        line: int,
        evidence: str,
        impact: str,
        remediation: str,
    ) -> None:
        nonlocal counter
        rel = str(file_path.relative_to(target)).replace("\\", "/") if file_path != target else file_path.name
        findings.append(
            {
                "id": f"PLG-{counter:03d}",
                "probe": "plugin",
                "rule_id": rule_id,
                "severity": severity,
                "title": title,
                "file": rel,
                "line": line,
                "evidence": evidence[:220],
                "impact": impact,
                "remediation": remediation,
            }
        )
        counter += 1

    # 1. Audit plugin & MCP manifests
    manifest_candidates = [
        p
        for p in target.rglob("*.json")
        if not any(part in SKIP_DIRS for part in p.parts)
        and p.name in ("plugin.json", "marketplace.json", "mcp.json")
    ]
    for mf in sorted(manifest_candidates):
        try:
            data = json.loads(mf.read_text(encoding="utf-8"))
        except Exception as exc:
            add_finding(
                "PLUGIN_INVALID_JSON",
                "high",
                f"插件清单 {mf.name} 存在 JSON 语法错误",
                mf,
                1,
                str(exc),
                "宿主加载插件清单时将直接解析失败导致安装或启动中断。",
                "修复 JSON 格式错误并用 python -m json.tool 校验。",
            )
            continue

        if mf.name == "plugin.json":
            required = ("name", "version", "description")
            missing = [k for k in required if not data.get(k)]
            if missing:
                add_finding(
                    "PLUGIN_MISSING_METADATA",
                    "medium",
                    f"plugin.json 缺少必填元数据字段: {', '.join(missing)}",
                    mf,
                    1,
                    json.dumps(data, ensure_ascii=False)[:180],
                    "缺少版本或描述字段会导致插件市场索引异常或无法追踪版本回归。",
                    f"在 plugin.json 补全 {', '.join(missing)} 字段。",
                )
            skills_entry = data.get("skills")
            if isinstance(skills_entry, str):
                entry_path = (mf.parent.parent / skills_entry).resolve()
                if not entry_path.exists():
                    add_finding(
                        "PLUGIN_BROKEN_ENTRY",
                        "high",
                        f"plugin.json 声明的 skills 入口路径不存在: {skills_entry}",
                        mf,
                        1,
                        f'"skills": "{skills_entry}"',
                        "插件安装后宿主无法发现任何 Skill。",
                        "修正 skills 字段使其指向仓库内真实存在的目录。",
                    )
            perms = json.dumps(data, ensure_ascii=False)
            if WILDCARD_TOOL_RE.search(perms):
                add_finding(
                    "PLUGIN_OVERPRIVILEGED_WILDCARD",
                    "high",
                    "plugin.json 声明了无界高危通配符工具权限",
                    mf,
                    1,
                    WILDCARD_TOOL_RE.search(perms).group(0),
                    "过度授权会扩大 Prompt 注入或误操作时的破坏半径。",
                    "按最小权限原则收窄为具体命令白名单或只读工具。",
                )

        if mf.name == "mcp.json":
            raw_mcp = mf.read_text(encoding="utf-8")
            if "http://" in raw_mcp and "127.0.0.1" not in raw_mcp and "localhost" not in raw_mcp:
                add_finding(
                    "MCP_PLAINTEXT_HTTP",
                    "high",
                    "MCP 配置使用了非本地明文 HTTP 远端地址",
                    mf,
                    1,
                    "http:// non-localhost MCP endpoint",
                    "明文传输工具调用参数与返回上下文易遭窃听与中间人篡改。",
                    "非本地 MCP 端点必须强制使用 HTTPS / TLS 加密。",
                )

    # 2. Audit SKILL.md files
    skill_files = [
        p
        for p in target.rglob("SKILL.md")
        if not any(part in SKIP_DIRS for part in p.parts)
    ]
    for sm in sorted(skill_files):
        text = sm.read_text(encoding="utf-8", errors="ignore")
        fm_match = FRONTMATTER_RE.match(text)
        if not fm_match:
            add_finding(
                "SKILL_MISSING_FRONTMATTER",
                "high",
                "SKILL.md 缺少标准 YAML Frontmatter",
                sm,
                1,
                text.splitlines()[0] if text.splitlines() else "<empty>",
                "符合 Agent Skills 标准的宿主无法解析技能名称与触发路由条件。",
                "在文件顶部添加由 --- 包裹的 name 与 description 元数据。",
            )
            continue

        fm_raw = fm_match.group(1)
        fm = parse_frontmatter(fm_raw)
        name = fm.get("name", "")
        desc = fm.get("description", "")

        if not name or not re.match(r"^[a-z0-9]+(?:-[a-z0-9]+)*$", name):
            add_finding(
                "SKILL_INVALID_NAME",
                "medium",
                f"SKILL.md 名称不合法或非 kebab-case: `{name}`",
                sm,
                2,
                f"name: {name}",
                "非法技能名会导致跨宿主挂载或斜杠命令路由冲突。",
                "使用小写字母、数字和连字符命名（如 security-testing-gate），并与目录名一致。",
            )
        if len(desc) < 30:
            add_finding(
                "SKILL_WEAK_DESCRIPTION",
                "medium",
                "SKILL.md description 过于简短，缺少清晰触发边界",
                sm,
                3,
                desc or "<empty>",
                "描述信息不足会导致 Agent 路由召回率低或频繁误触发。",
                "在 description 中明确写清适用场景、核心流程与排除边界。",
            )

        # Least privilege check strictly on YAML Frontmatter declarations (avoids false positives on defensive prose)
        for idx, line in enumerate(fm_raw.splitlines(), start=2):
            m_wild = WILDCARD_TOOL_RE.search(line)
            if m_wild:
                add_finding(
                    "SKILL_OVERPRIVILEGED_TOOL",
                    "high",
                    f"SKILL.md Frontmatter 声明了无界高危工具权限: `{m_wild.group(0)}`",
                    sm,
                    idx,
                    line.strip(),
                    "通配符 Shell/写权限违背最小权限原则，一旦遭间接注入可任意执行系统命令。",
                    "收窄 allowed-tools 至明确子命令（如 Bash(python *audit*.py)）或移除通配授权。",
                )

        # Hardcoded host path check across body
        for idx, line in enumerate(text.splitlines(), start=1):
            m_host = HARDCODED_HOST_PATH_RE.search(line)
            if m_host:
                add_finding(
                    "SKILL_HARDCODED_HOST_PATH",
                    "medium",
                    "SKILL.md 硬编码了本机用户绝对路径，破坏跨环境可移植性",
                    sm,
                    idx,
                    line.strip(),
                    "其他开发者或 CI 环境安装后路径不存在，导致脚本或参考文件加载失败。",
                    "改用相对路径或 <skill-dir> / <workspace> 占位变量。",
                )

        # Check relative markdown links
        for match in MD_LINK_RE.finditer(text):
            ref = match.group(1).strip()
            if ref.startswith(("http://", "https://", "mailto:", "#")):
                continue
            resolved = (sm.parent / ref).resolve()
            if not resolved.exists():
                line_no = text[: match.start()].count("\n") + 1
                add_finding(
                    "SKILL_BROKEN_REFERENCE",
                    "high",
                    f"SKILL.md 引用的本地资源文件不存在: `{ref}`",
                    sm,
                    line_no,
                    match.group(0),
                    "Agent 渐进式加载该参考文件或脚本时会直接报错中断流程。",
                    "补齐缺失文件或修正相对链接路径。",
                )

        # Syntax-check sibling Python scripts
        scripts_dir = sm.parent / "scripts"
        if scripts_dir.exists():
            for py_file in sorted(scripts_dir.glob("*.py")):
                try:
                    py_compile.compile(str(py_file), doraise=True)
                except py_compile.PyCompileError as exc:
                    add_finding(
                        "SKILL_SCRIPT_SYNTAX_ERROR",
                        "high",
                        f"插件配套脚本存在 Python 语法错误: {py_file.name}",
                        py_file,
                        1,
                        str(exc),
                        "确定性脚本无法执行导致插件功能失效。",
                        "修复 Python 语法错误并纳入 CI 单元测试。",
                    )

    counts = {sev: sum(1 for f in findings if f["severity"] == sev) for sev in ("critical", "high", "medium", "low")}
    return {
        "scanner": "security-testing-gate/audit_plugin.py",
        "target": str(target),
        "manifests_audited": len(manifest_candidates),
        "skills_audited": len(skill_files),
        "summary": counts,
        "total_findings": len(findings),
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit Agent Skills, plugins, and MCP manifests.")
    parser.add_argument("target", type=Path, help="Target repository or plugin directory")
    parser.add_argument("--output", "-o", type=Path, help="Write JSON findings report to path")
    args = parser.parse_args()

    if not args.target.exists():
        print(f"[ERROR] Target path not found: {args.target}", file=sys.stderr)
        return 2

    report = audit_target(args.target)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    c = report["summary"]
    print(
        f"[PLUGIN AUDIT] Manifests={report['manifests_audited']} Skills={report['skills_audited']} -> "
        f"{report['total_findings']} finding(s) "
        f"(critical={c['critical']}, high={c['high']}, medium={c['medium']}, low={c['low']})"
    )
    for f in report["findings"]:
        print(f"  - [{f['severity'].upper()}] {f['id']} {f['rule_id']} @ {f['file']}:{f['line']} -> {f['title']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
