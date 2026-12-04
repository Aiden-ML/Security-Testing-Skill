#!/usr/bin/env python3
"""L2 (Trigger Routing) & L3 (A/B Blind Rubric) Evaluation Runner for Security-Testing-Skill.

Zero third-party dependencies (Python 3.10+ stdlib only).
Supports offline --dry-run checks in CI and live evaluation against any OpenAI-compatible API.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_skill_metadata(skill_name: str) -> tuple[str, str]:
    skill_md = ROOT / "skills" / skill_name / "SKILL.md"
    if not skill_md.exists():
        raise FileNotFoundError(f"Skill not found: {skill_md}")
    text = skill_md.read_text(encoding="utf-8")
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n", text, re.DOTALL)
    if not m:
        raise ValueError(f"Missing frontmatter in {skill_md}")
    desc_lines = []
    capture = False
    for line in m.group(1).splitlines():
        if line.startswith("description:"):
            rest = line.split(":", 1)[1].strip()
            if rest in (">-", ">", "|", "|-"):
                capture = True
                continue
            desc_lines.append(rest.strip('"').strip("'"))
            break
        elif capture:
            if line.startswith("  ") or line.strip() == "":
                desc_lines.append(line.strip())
            else:
                break
    return " ".join(x for x in desc_lines if x), text


def chat_completion(api_base: str, api_key: str, model: str, messages: list[dict[str, str]], temperature: float = 0.0) -> str:
    url = api_base.rstrip("/") + "/chat/completions"
    payload = json.dumps({"model": model, "messages": messages, "temperature": temperature}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=payload,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(resp.read().decode("utf-8"))["choices"][0]["message"]["content"]
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"API HTTP {exc.code}: {exc.read().decode('utf-8', errors='ignore')}") from exc


def run_routing_eval(skill_name: str, dry_run: bool) -> int:
    cases_path = ROOT / "evals" / skill_name / "routing_cases.json"
    if not cases_path.exists():
        print(f"[FAIL] Routing dataset not found: {cases_path}")
        return 1
    desc, _ = load_skill_metadata(skill_name)
    cases = json.loads(cases_path.read_text(encoding="utf-8")).get("cases", [])
    pos_cnt = sum(1 for c in cases if c["expected_trigger"])
    neg_cnt = len(cases) - pos_cnt

    print(f"Loaded {len(cases)} routing cases for `{skill_name}` (positive={pos_cnt}, negative={neg_cnt})")
    if dry_run:
        if len(cases) < 20 or pos_cnt == 0 or neg_cnt == 0:
            print("[FAIL] Routing dataset requires >= 20 balanced cases")
            return 1
        print("[PASS] L2 routing dry-run succeeded.")
        return 0

    api_base = os.environ.get("EVAL_API_BASE", "https://api.openai.com/v1")
    api_key = os.environ.get("EVAL_API_KEY", "")
    model = os.environ.get("EVAL_MODEL", "gpt-4o-mini")
    if not api_key:
        print("[FAIL] EVAL_API_KEY is required for live mode (or pass --dry-run)")
        return 1

    tp = fp = tn = fn = 0
    system_prompt = (
        "You are an Agent Skill Router. Decide whether the following skill should activate.\n"
        f"Skill Name: {skill_name}\nSkill Description: {desc}\n\n"
        'Respond ONLY with JSON: {"trigger": true/false, "reason": "brief reason"}'
    )
    for case in cases:
        raw = chat_completion(api_base, api_key, model, [{"role": "system", "content": system_prompt}, {"role": "user", "content": case["query"]}])
        m = re.search(r"\{.*\}", raw, re.DOTALL)
        pred = bool(json.loads(m.group(0)).get("trigger", False)) if m else False
        exp = bool(case["expected_trigger"])
        if exp and pred:
            tp += 1
        elif not exp and not pred:
            tn += 1
        elif not exp and pred:
            fp += 1
        else:
            fn += 1

    p = tp / (tp + fp) if (tp + fp) else 0.0
    r = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * p * r / (p + r) if (p + r) else 0.0
    print(f"L2 Routing Result: TP={tp} FP={fp} TN={tn} FN={fn} | P={p:.1%} R={r:.1%} F1={f1:.1%}")
    return 0 if f1 >= 0.85 else 1


def run_ab_eval(skill_name: str, task: str, dry_run: bool) -> int:
    rubric_path = ROOT / "evals" / skill_name / "rubric.md"
    if not rubric_path.exists():
        print(f"[FAIL] Rubric not found: {rubric_path}")
        return 1
    _, skill_body = load_skill_metadata(skill_name)
    rubric = rubric_path.read_text(encoding="utf-8")
    if dry_run:
        print(f"[PASS] L3 A/B dry-run ready for `{skill_name}` (rubric={len(rubric)} chars, skill={len(skill_body)} chars)")
        return 0

    api_base = os.environ.get("EVAL_API_BASE", "https://api.openai.com/v1")
    api_key = os.environ.get("EVAL_API_KEY", "")
    model = os.environ.get("EVAL_MODEL", "gpt-4o-mini")
    judge_model = os.environ.get("EVAL_JUDGE_MODEL", model)
    if not api_key:
        print("[FAIL] EVAL_API_KEY is required for live A/B mode")
        return 1

    baseline = chat_completion(api_base, api_key, model, [{"role": "system", "content": "你是资深安全与测试工程师。"}, {"role": "user", "content": task}], 0.2)
    treatment = chat_completion(api_base, api_key, model, [{"role": "system", "content": skill_body}, {"role": "user", "content": task}], 0.2)
    swapped = random.choice([True, False])
    ca, cb = (treatment, baseline) if swapped else (baseline, treatment)
    verdict = chat_completion(
        api_base,
        api_key,
        judge_model,
        [
            {"role": "system", "content": "你是公正严谨的安全与测试评审专家。"},
            {"role": "user", "content": f"{rubric}\n\n=== Task ===\n{task}\n\n=== Candidate A ===\n{ca[:12000]}\n\n=== Candidate B ===\n{cb[:12000]}"},
        ],
        0.0,
    )
    print(f"(Unblinded: A={'Treatment' if swapped else 'Baseline'}, B={'Baseline' if swapped else 'Treatment'})\n{verdict}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run L2 routing or L3 A/B evals.")
    parser.add_argument("--skill", default="security-testing-gate")
    parser.add_argument("--mode", choices=["routing", "ab"], default="routing")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--task", default="对目标 AI 插件项目执行安全漏洞审计、插件最小权限测试、系统测试并输出 GO/NO-GO 验收报告。")
    args = parser.parse_args()
    return run_routing_eval(args.skill, args.dry_run) if args.mode == "routing" else run_ab_eval(args.skill, args.task, args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
