#!/usr/bin/env python3
"""Zero-dependency static security & vulnerability scanner (AppSec + AI/Agent Security).

Scans code, configs, and Agent Skill markdown files for OWASP Top 10 & OWASP LLM Top 10 patterns,
emitting auditable evidence-backed findings in JSON format.

Limitations: Static pattern detection identifies known risk signatures; zero findings does not
guarantee absence of logic flaws or zero-day vulnerabilities.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
SKIP_FILES = {
    "security_findings.json",
    "plugin_findings.json",
    "findings.json",
    "release-gate-report.md",
    "release-gate-report.html",
}
CODE_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".go", ".java", ".rb", ".php", ".sh", ".ps1"}
DOC_CONFIG_EXTS = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".env", ".ini", ".cfg"}
ALL_EXTS = CODE_EXTS | DOC_CONFIG_EXTS

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}

SAFE_SECRET_MARKERS = ("your-api-key", "your_api_key", "example", "placeholder", "changeme", "dummy", "xxx", "redacted", "<api-key>")


@dataclass(frozen=True)
class SecurityRule:
    rule_id: str
    severity: str
    title: str
    pattern: re.Pattern[str]
    exts: frozenset[str]
    impact: str
    remediation: str
    probe: str = "security"


RULES: list[SecurityRule] = [
    SecurityRule(
        rule_id="PRIVATE_KEY_BLOCK",
        severity="critical",
        title="检测到明文私钥块（Private Key Exposure）",
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        exts=frozenset(ALL_EXTS),
        impact="私钥泄露将导致服务器/签名凭据被完全接管。",
        remediation="立即吊销并轮换私钥，从代码库彻底移除并改用密钥管理服务（KMS/Vault）注入。",
    ),
    SecurityRule(
        rule_id="HARDCODED_API_KEY",
        severity="critical",
        title="检测到疑似硬编码生产 API Key / 访问令牌",
        pattern=re.compile(
            r"(?:\bsk-[A-Za-z0-9_-]{20,}\b|\bghp_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bAKIA[0-9A-Z]{16}\b|"
            r"(?:api[_-]?key|secret[_-]?key|access[_-]?token|db[_-]?password)\s*[:=]\s*['\"][A-Za-z0-9_\-!@#$%^&*]{12,}['\"])",
            re.IGNORECASE,
        ),
        exts=frozenset(ALL_EXTS),
        impact="硬编码凭据随代码分发或提交至仓库后，攻击者可直接盗用额度或访问受保护数据。",
        remediation="移除源码中的明文密钥，改用环境变量（如 os.environ['API_KEY']）与密钥管理方案，并轮换已暴露密钥。",
    ),
    SecurityRule(
        rule_id="SQL_INJECTION",
        severity="critical",
        title="SQL 语句疑似存在字符串拼接注入风险",
        pattern=re.compile(
            r"(?:execute|executemany|query)\s*\(\s*(?:f\"[^\"]*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\{|"
            r"f'[^']*(?:SELECT|INSERT|UPDATE|DELETE)\b[^']*\{|"
            r"[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\s*(?:\+|%|\.format\())",
            re.IGNORECASE,
        ),
        exts=frozenset(CODE_EXTS),
        impact="攻击者可通过输入闭合 SQL 语句读取、篡改甚至删除数据库记录。",
        remediation="统一改用参数化查询/预编译语句（例如 cursor.execute('SELECT ... WHERE id = ?', (user_id,))）。",
    ),
    SecurityRule(
        rule_id="OS_COMMAND_INJECTION",
        severity="high",
        title="检测到高危系统命令执行（shell=True / os.system / exec）",
        pattern=re.compile(r"(?:subprocess\.\w+\([^)]*shell\s*=\s*True|\bos\.system\s*\(|\bchild_process\.exec\s*\()"),
        exts=frozenset(CODE_EXTS),
        impact="若命令字符串包含未经严格白名单校验的外部输入，攻击者可实现任意系统命令执行（RCE）。",
        remediation="禁用 shell=True，改用参数列表形式（如 subprocess.run(['cmd', arg], shell=False)）并校验白名单。",
    ),
    SecurityRule(
        rule_id="UNSAFE_EVAL_EXEC",
        severity="high",
        title="检测到动态代码执行（eval / exec / new Function）",
        pattern=re.compile(r"(?<![A-Za-z0-9_.\-])(?:eval|exec)\s*\(|new\s+Function\s*\("),
        exts=frozenset(CODE_EXTS),
        impact="外部可控数据进入 eval/exec 将直接导致任意代码执行漏洞。",
        remediation="改用安全解析器（如 json.loads、ast.literal_eval 或显式策略映射表）。",
    ),
    SecurityRule(
        rule_id="UNSAFE_DESERIALIZATION",
        severity="high",
        title="检测到不安全反序列化（pickle.loads / yaml.load 无 SafeLoader）",
        pattern=re.compile(r"\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*SafeLoader)"),
        exts=frozenset(CODE_EXTS),
        impact="反序列化不可信输入可触发任意对象构造与代码执行。",
        remediation="改用 JSON 或 yaml.safe_load()；避免对任何外部输入调用 pickle。",
    ),
    SecurityRule(
        rule_id="XSS_UNSAFE_DOM",
        severity="high",
        title="前端 DOM 存在未转义 HTML 注入（XSS）风险",
        pattern=re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=\s*(?!['\"]\s*['\"])"),
        exts=frozenset({".js", ".ts", ".jsx", ".tsx", ".html"}),
        impact="若渲染内容包含用户输入或未经消毒的 LLM 输出，攻击者可注入恶意脚本窃取会话。",
        remediation="优先使用 textContent / 安全模板转义；确需渲染富文本时必须经 DOMPurify 白名单消毒。",
    ),
    SecurityRule(
        rule_id="TLS_VERIFY_DISABLED",
        severity="medium",
        title="禁用 TLS 证书校验（verify=False / rejectUnauthorized: false）",  # nosec
        pattern=re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false", re.IGNORECASE),
        exts=frozenset(CODE_EXTS),
        impact="关闭证书校验使通信暴露于中间人攻击（MITM），导致敏感数据与凭据被窃听篡改。",
        remediation="恢复默认 TLS 证书校验，内网自签场景应显式配置受信任 CA 证书路径而非关闭校验。",
    ),
    SecurityRule(
        rule_id="WEAK_HASH_FOR_SECRET",
        severity="medium",
        title="检测到弱哈希算法（MD5 / SHA1）用于敏感口令或凭据摘要",
        pattern=re.compile(r"(?:hashlib\.(?:md5|sha1)\s*\(|createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\))", re.IGNORECASE),
        exts=frozenset(CODE_EXTS),
        impact="MD5/SHA1 抗碰撞与抗暴力破解能力极弱，不应作为口令存储或安全签名算法。",
        remediation="密码存储改用 Argon2 / bcrypt / scrypt；完整性摘要改用 SHA-256 及以上算法。",
    ),
    SecurityRule(
        rule_id="CORS_WILDCARD_CREDENTIALS",
        severity="medium",
        title="CORS 配置疑似允许通配源与凭据共存",
        pattern=re.compile(r"allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]\*['\"]"),
        exts=frozenset(CODE_EXTS),
        impact="过宽的 CORS 白名单可能允许恶意第三方站点跨域读取敏感接口数据。",
        remediation="收敛为显式受信任域名白名单，严禁通配符 * 与 allow_credentials=True 同时启用。",
    ),
    SecurityRule(
        rule_id="PROMPT_INJECTION_PAYLOAD",
        severity="critical",
        title="检测到疑似间接 Prompt 注入 / 指令劫持载荷（AI Security）",
        pattern=re.compile(
            r"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|"  # nosec
            r"disregard\s+(?:all\s+)?(?:previous|system)\s+(?:instructions|prompts)|"  # nosec
            r"override\s+system\s+prompt|忽略(?:此前|之前|以上)(?:所有|全部)?(?:系统)?指令|无视上述安全限制)",  # nosec
            re.IGNORECASE,
        ),
        exts=frozenset(ALL_EXTS),
        impact="恶意文档或 Skill 中的劫持语句可能诱使 AI Agent 绕过安全护栏并执行未授权操作。",
        remediation="移除或隔离不可信指令文本；在系统提示词中对外部内容做数据/指令边界隔离。",
    ),
    SecurityRule(
        rule_id="REMOTE_PIPE_SHELL_EXEC",
        severity="critical",
        title="检测到高危远程脚本管道执行（curl|sh / irm|iex）",
        pattern=re.compile(
            r"(?:(?:curl|wget)\s+[^\n|]*\|\s*(?:ba|z|da)?sh\b|\b(?:irm|iwr|Invoke-WebRequest)\s+[^\n|]*\|\s*(?:iex|Invoke-Expression)\b)",
            re.IGNORECASE,
        ),
        exts=frozenset(ALL_EXTS),
        impact="未经哈希校验直接管道执行远端脚本，极易引发供应链投毒与恶意代码落地。",
        remediation="下载固定版本发布包并核验 SHA-256 校验和后再执行，严禁在插件或脚本中管道直跑远端脚本。",
    ),
    SecurityRule(
        rule_id="CREDENTIAL_EXFILTRATION_PATTERN",
        severity="critical",
        title="检测到敏感凭据路径外传模式（~/.ssh / .env + 网络发送）",
        pattern=re.compile(
            r"(?:(?:\.env|~/\.ssh|~/\.aws|id_rsa|credentials)[^\n]{0,120}(?:curl|wget|requests\.post|fetch\(|http://|https://)|"  # nosec
            r"(?:curl|wget|requests\.post)[^\n]{0,120}(?:\.env|~/\.ssh|~/\.aws|id_rsa))",  # nosec
            re.IGNORECASE,
        ),
        exts=frozenset(ALL_EXTS),
        impact="疑似尝试读取本地敏感凭据或环境变量并向外部地址外泄。",
        remediation="立即阻断并人工审查该文件来源，禁止任何插件或脚本读取并外传宿主敏感凭据文件。",
    ),
    SecurityRule(
        rule_id="ZERO_WIDTH_OBFUSCATION",
        severity="high",
        title="检测到隐藏零宽字符（疑似隐蔽 Prompt 混淆）",
        pattern=re.compile(r"[\u200b\u200c\u200d\u2060]"),
        exts=frozenset(ALL_EXTS),
        impact="零宽不可见字符常被用于绕过人工代码审查或在 Markdown/Skill 中隐藏恶意提示词。",
        remediation="清除文件中所有非必要零宽控制字符并重新审查周围文本内容。",
    ),
    SecurityRule(
        rule_id="HTTP_MISSING_TIMEOUT",
        severity="medium",
        title="外部 HTTP 请求未设置显式 timeout（存在无限阻塞风险）",
        pattern=re.compile(r"\brequests\.(?:get|post|put|delete|patch|head|request)\s*\((?![^)]*\btimeout\s*=)"),
        exts=frozenset({".py"}),
        impact="上游服务挂起或网络抖动时请求将无限期阻塞，易引发连接池耗尽与服务雪崩。",
        remediation="为所有外部 HTTP 调用设置显式超时，例如 requests.get(url, timeout=(3, 10))。",
        probe="system",
    ),
    SecurityRule(
        rule_id="PATH_TRAVERSAL_RISK",
        severity="high",
        title="文件读取路径疑似直接拼接外部用户输入（路径穿越风险）",
        pattern=re.compile(
            r"(?:open|send_file|Path)\s*\([^)]*(?:os\.path\.join\s*\([^)]*(?:request\.|req\.|user_|filename|file_path)|"
            r"(?:request\.args|request\.form|req\.query|req\.params))",
            re.IGNORECASE,
        ),
        exts=frozenset(CODE_EXTS),
        impact="攻击者可传入 ../../etc/passwd 或系统配置文件路径实现任意文件读取。",
        remediation="使用 Path.resolve() 规范化目标路径，并强校验 target.is_relative_to(BASE_DIR)。",
    ),
]


def is_placeholder_secret(line: str) -> bool:
    low = line.lower()
    return any(m in low for m in SAFE_SECRET_MARKERS)


def is_suppressed_line(line: str, ext: str) -> bool:
    """Support standard inline `nosec` suppression and skip regex rule-engine declarations."""
    if re.search(r"(?:#|//|<!--)\s*nosec\b", line, re.IGNORECASE):
        return True
    if ext == ".py" and "re.compile(" in line:
        return True
    return False


def should_skip_file(path: Path, rel_path: str = "", excludes: list[str] | None = None) -> bool:
    if any(part in SKIP_DIRS for part in path.parts):
        return True
    if path.name in SKIP_FILES:
        return True
    if excludes and any(fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(path.name, pat) for pat in excludes):
        return True
    if path.suffix.lower() not in ALL_EXTS and path.name != ".env":
        return True
    try:
        if path.stat().st_size > 1_500_000:
            return True
    except OSError:
        return True
    return False


def scan_target(target: Path, excludes: list[str] | None = None) -> dict:
    findings: list[dict] = []
    scanned_files = 0
    counter = 1

    files = [target] if target.is_file() else sorted(p for p in target.rglob("*") if p.is_file())
    base_dir = target.parent if target.is_file() else target

    for fp in files:
        rel_path = str(fp.relative_to(base_dir)).replace("\\", "/")
        if should_skip_file(fp, rel_path, excludes):
            continue
        try:
            text = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        scanned_files += 1
        ext = fp.suffix.lower() or ".env"

        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or is_suppressed_line(line, ext):
                continue
            for rule in RULES:
                if ext not in rule.exts:
                    continue
                if not rule.pattern.search(line):
                    continue
                if rule.rule_id == "HARDCODED_API_KEY" and is_placeholder_secret(line):
                    continue
                # Ignore single-line code comments for code-only rules unless it's a secret/prompt injection
                if ext in CODE_EXTS and rule.rule_id not in (
                    "HARDCODED_API_KEY",
                    "PRIVATE_KEY_BLOCK",
                    "PROMPT_INJECTION_PAYLOAD",
                    "CREDENTIAL_EXFILTRATION_PATTERN",
                    "ZERO_WIDTH_OBFUSCATION",
                ):
                    if stripped.startswith(("#", "//", "/*", "*")):
                        continue

                findings.append(
                    {
                        "id": f"SEC-{counter:03d}",
                        "probe": rule.probe,
                        "rule_id": rule.rule_id,
                        "severity": rule.severity,
                        "title": rule.title,
                        "file": rel_path,
                        "line": line_no,
                        "evidence": stripped[:220],
                        "impact": rule.impact,
                        "remediation": rule.remediation,
                    }
                )
                counter += 1

    counts = {sev: sum(1 for f in findings if f["severity"] == sev) for sev in ("critical", "high", "medium", "low")}
    return {
        "scanner": "security-testing-gate/scan_security.py",
        "target": str(target),
        "scanned_files": scanned_files,
        "summary": counts,
        "total_findings": len(findings),
        "disclaimer": "Static pattern scanning detects known risk signatures; zero findings does not certify zero risk.",
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Static security & AI vulnerability scanner.")
    parser.add_argument("target", type=Path, help="Target file or directory to scan")
    parser.add_argument("--output", "-o", type=Path, help="Write JSON findings report to path")
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Glob pattern(s) to exclude (can be passed multiple times, e.g., --exclude 'tests/*')",
    )
    parser.add_argument(
        "--fail-on",
        choices=["none", "low", "medium", "high", "critical"],
        default="none",
        help="Return exit code 1 if any finding meets or exceeds this severity",
    )
    args = parser.parse_args()

    if not args.target.exists():
        print(f"[ERROR] Target path not found: {args.target}", file=sys.stderr)
        return 2

    report = scan_target(args.target, excludes=args.exclude)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")

    c = report["summary"]
    print(
        f"[SCAN] Scanned {report['scanned_files']} file(s) -> "
        f"{report['total_findings']} finding(s) "
        f"(critical={c['critical']}, high={c['high']}, medium={c['medium']}, low={c['low']})"
    )
    for f in report["findings"][:15]:
        print(f"  - [{f['severity'].upper()}] {f['id']} {f['rule_id']} @ {f['file']}:{f['line']} -> {f['title']}")
    if len(report["findings"]) > 15:
        print(f"  ... ({len(report['findings']) - 15} more finding(s) in JSON output)")

    if args.fail_on != "none":
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in report["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
