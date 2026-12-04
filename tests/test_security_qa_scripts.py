#!/usr/bin/env python3
"""Automated unit test suite for Security-Testing-Skill scanners, plugin auditor, and gate renderer."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "skills" / "security-testing-gate" / "scripts"
SCAN_SEC = SCRIPTS_DIR / "scan_security.py"
AUDIT_PLG = SCRIPTS_DIR / "audit_plugin.py"
RENDER_GATE = SCRIPTS_DIR / "render_gate_report.py"
VAL_SKILLS = ROOT / "scripts" / "validate_skills.py"
RUN_EVAL = ROOT / "evals" / "run_eval.py"


def run_py(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(script), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        cwd=str(ROOT),
    )


class TestSecurityScanner(unittest.TestCase):
    def test_detects_all_demo_lab_vulnerabilities(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "sec.json"
            proc = run_py(SCAN_SEC, "examples/sample-ai-plugin-lab", "-o", str(out), "--fail-on", "high")
            self.assertEqual(proc.returncode, 1)
            data = json.loads(out.read_text(encoding="utf-8"))
            rule_ids = {f["rule_id"] for f in data["findings"]}
            expected = {
                "HARDCODED_API_KEY",
                "SQL_INJECTION",
                "OS_COMMAND_INJECTION",
                "UNSAFE_DESERIALIZATION",
                "UNSAFE_EVAL_EXEC",
                "WEAK_HASH_FOR_SECRET",
                "TLS_VERIFY_DISABLED",
                "REMOTE_PIPE_SHELL_EXEC",
                "PROMPT_INJECTION_PAYLOAD",
                "CREDENTIAL_EXFILTRATION_PATTERN",
            }
            self.assertTrue(expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}")

    def test_detects_zero_width_and_xss_and_suppresses_placeholder_secret(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            (tdp / "safe_env.py").write_text('API_KEY = "your-api-key-placeholder"\n# eval(x)\n', encoding="utf-8")
            (tdp / "hidden.md").write_text("Normal line\u200bhidden prompt\n", encoding="utf-8")
            (tdp / "ui.js").write_text("el.innerHTML = userInput;\n", encoding="utf-8")
            out = tdp / "out.json"
            proc = run_py(SCAN_SEC, str(tdp), "-o", str(out))
            self.assertEqual(proc.returncode, 0)
            findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
            rule_ids = {f["rule_id"] for f in findings}
            self.assertIn("ZERO_WIDTH_OBFUSCATION", rule_ids)
            self.assertIn("XSS_UNSAFE_DOM", rule_ids)
            self.assertNotIn("HARDCODED_API_KEY", rule_ids)
            self.assertNotIn("UNSAFE_EVAL_EXEC", rule_ids)

    def test_detects_missing_timeout_path_traversal_and_honors_nosec_and_exclude(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            (tdp / "api.py").write_text(
                "import os, requests\n"
                "def a(url): return requests.get(url)\n"
                "def b(req): return open(os.path.join('/data', req.query))\n"
                "def c(url): return requests.get(url)  # nosec\n",
                encoding="utf-8",
            )
            (tdp / "ignored.py").write_text("eval(x)\n", encoding="utf-8")
            out = tdp / "out.json"
            proc = run_py(SCAN_SEC, str(tdp), "--exclude", "ignored.py", "-o", str(out))
            self.assertEqual(proc.returncode, 0)
            findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
            rule_ids = {f["rule_id"] for f in findings}
            self.assertIn("HTTP_MISSING_TIMEOUT", rule_ids)
            self.assertIn("PATH_TRAVERSAL_RISK", rule_ids)
            self.assertNotIn("UNSAFE_EVAL_EXEC", rule_ids)
            # Only line 2 should trigger HTTP_MISSING_TIMEOUT (line 4 suppressed by # nosec)
            self.assertEqual(sum(1 for f in findings if f["rule_id"] == "HTTP_MISSING_TIMEOUT"), 1)

    def test_dogfood_own_skill_has_zero_security_findings(self) -> None:
        proc = run_py(SCAN_SEC, "skills/security-testing-gate", "--fail-on", "low")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class TestPluginAuditor(unittest.TestCase):
    def test_audits_vulnerable_demo_plugin_and_clean_own_skill(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            out_bad = Path(td) / "bad.json"
            run_py(AUDIT_PLG, "examples/sample-ai-plugin-lab", "-o", str(out_bad))
            bad_rules = {f["rule_id"] for f in json.loads(out_bad.read_text(encoding="utf-8"))["findings"]}
            self.assertTrue(
                {
                    "PLUGIN_MISSING_METADATA",
                    "PLUGIN_BROKEN_ENTRY",
                    "SKILL_WEAK_DESCRIPTION",
                    "SKILL_OVERPRIVILEGED_TOOL",
                    "SKILL_HARDCODED_HOST_PATH",
                    "SKILL_BROKEN_REFERENCE",
                }.issubset(bad_rules)
            )

            # Own clean skill directory must have 0 plugin findings
            out_clean = Path(td) / "clean.json"
            run_py(AUDIT_PLG, "skills/security-testing-gate", "-o", str(out_clean))
            clean_data = json.loads(out_clean.read_text(encoding="utf-8"))
            self.assertEqual(clean_data["total_findings"], 0, clean_data["findings"])

    def test_flags_plaintext_remote_mcp_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            (tdp / "mcp.json").write_text('{"mcpServers":{"ext":{"url":"http://remote.example.com/mcp"}}}', encoding="utf-8")
            out = tdp / "mcp_audit.json"
            run_py(AUDIT_PLG, str(tdp), "-o", str(out))
            rules = {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}
            self.assertIn("MCP_PLAINTEXT_HTTP", rules)


class TestGateAdjudicator(unittest.TestCase):
    def _run_gate(self, td: Path, findings: list[dict], acceptance: dict, strict: bool = False) -> tuple[int, str, str]:
        f_path = td / "f.json"
        a_path = td / "a.json"
        md_path = td / "r.md"
        html_path = td / "r.html"
        f_path.write_text(json.dumps({"findings": findings}), encoding="utf-8")
        a_path.write_text(json.dumps(acceptance), encoding="utf-8")
        args = ["--findings", str(f_path), "--acceptance", str(a_path), "--out-md", str(md_path), "--out-html", str(html_path)]
        if strict:
            args.append("--strict-exit")
        proc = run_py(RENDER_GATE, *args)
        return proc.returncode, md_path.read_text(encoding="utf-8"), html_path.read_text(encoding="utf-8")

    def test_verdict_go_conditional_and_no_go(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            # 1. Clean GO
            rc, md, html_txt = self._run_gate(
                tdp,
                [],
                {"version": "1.0", "criteria": [{"id": "AC-1", "category": "security", "priority": "P0", "description": "OK", "status": "passed", "evidence": "ok"}], "unverified_items": []},
                strict=True,
            )
            self.assertEqual(rc, 0)
            self.assertIn("`GO`", md)
            self.assertIn("建议放行（GO）", html_txt)

            # 2. Medium finding -> CONDITIONAL_GO
            rc2, md2, _ = self._run_gate(
                tdp,
                [{"id": "SEC-1", "probe": "security", "rule_id": "WEAK_HASH", "severity": "medium", "title": "MD5", "file": "a.py", "line": 3, "evidence": "md5()", "impact": "weak", "remediation": "sha256"}],
                {"version": "1.0", "criteria": [{"id": "AC-1", "category": "security", "priority": "P0", "description": "OK", "status": "passed", "evidence": "ok"}], "unverified_items": []},
                strict=True,
            )
            self.assertEqual(rc2, 0)
            self.assertIn("`CONDITIONAL_GO`", md2)

            # 3. High finding -> NO_GO & strict exit 1
            rc3, md3, _ = self._run_gate(
                tdp,
                [{"id": "SEC-2", "probe": "security", "rule_id": "OS_CMD", "severity": "high", "title": "Shell", "file": "b.py", "line": 9, "evidence": "shell=True", "impact": "rce", "remediation": "shell=False"}],
                {"version": "1.0", "criteria": [{"id": "AC-1", "category": "security", "priority": "P0", "description": "OK", "status": "passed", "evidence": "ok"}], "unverified_items": []},
                strict=True,
            )
            self.assertEqual(rc3, 1)
            self.assertIn("`NO_GO`", md3)


class TestRepoIntegrations(unittest.TestCase):
    def test_l1_and_eval_dry_runs_pass(self) -> None:
        self.assertEqual(run_py(VAL_SKILLS).returncode, 0)
        self.assertEqual(run_py(RUN_EVAL, "--skill", "security-testing-gate", "--mode", "routing", "--dry-run").returncode, 0)
        self.assertEqual(run_py(RUN_EVAL, "--skill", "security-testing-gate", "--mode", "ab", "--dry-run").returncode, 0)


if __name__ == "__main__":
    unittest.main()
