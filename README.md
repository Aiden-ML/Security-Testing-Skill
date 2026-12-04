# Security Testing Skill (`security-testing-gate`)

[![Security & QA Gate CI](https://github.com/Aiden-ML/Security-Testing-Skill/actions/workflows/ci.yml/badge.svg)](https://github.com/Aiden-ML/Security-Testing-Skill/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-0F766E.svg)](LICENSE)
[![Agent Skills Standard](https://img.shields.io/badge/Agent_Skills-v1.1.0-18181B.svg)](skills/security-testing-gate/SKILL.md)

> 面向 **AI 应用研发与测试验收** 的全链路安全检查、漏洞审计、插件测试、系统测试与发布门禁 Agent Skill。  
> 坚持 **「证据契约（精确到 `file:line`）+ 四探针分层核查 + 确定性 Python 门禁裁决（禁止模型手算放行）」**，一键产出 Markdown 审计报告与可交互单文件 HTML 门禁看板。

遵循 [Agent Skills 开放标准](https://agentskills.io)，原生兼容 **Claude Code / Cursor / Codex / Antigravity / Gemini CLI**。

---

## 核心特性

1. **传统代码安全 + AI/Agent 专属安全双覆盖**：内置 16 条零依赖静态规则（[scan_security.py](skills/security-testing-gate/scripts/scan_security.py)），同时检测 OWASP Top 10（硬编码密钥、SQL/命令注入、路径穿越、不安全反序列化、`eval`/XSS、弱哈希、禁用 TLS 校验、缺 HTTP 超时）与 AI 安全威胁（间接 Prompt 注入、`curl|sh` 远程管道、凭据外泄模式、零宽字符混淆），并支持 `nosec` 行内误报抑制与 `--exclude` 过滤。
2. **插件 / Skill / MCP 专项审计**：内置契约与最小权限审计器（[audit_plugin.py](skills/security-testing-gate/scripts/audit_plugin.py)），核查 `plugin.json`/`mcp.json`/`SKILL.md` 必填元数据、死链引用、明文非本地 MCP HTTP 端点、硬编码宿主路径，并拦截 `Bash(*)` 等高危通配权限。
3. **系统测试与异常韧性核查**：覆盖端到端主链路、接口契约与状态码、超时/429 限流退避重试、幂等与 Fail-Fast 配置健壮性；强制将未实测领域记入 `unverified_items`，绝不谎称通过。
4. **机器确定性 GO / CONDITIONAL_GO / NO_GO 门禁裁决**：[render_gate_report.py](skills/security-testing-gate/scripts/render_gate_report.py) 直接读取结构化 `findings.json` 与 `acceptance_matrix.json` 精确算出放行结论，同步渲染审计级 Markdown 与支持按严重度/探针实时筛选的单文件 HTML 门禁看板。
5. **渐进式加载 + L1 / L2 / L3 评测与单元测试**：主 `SKILL.md` 精简编排、4 份专业规范按阶段按需加载 `references/`；内置 24 条触发路由测试集（L2）、5 维盲测评分卡（L3）与自动化单元测试套件。

---

## 五阶段测试与门禁流水线

```mermaid
flowchart LR
    P1["Phase 1: 资产盘点与范围\n01-test-scope.md"] --> P2["Phase 2: 安全与漏洞审计探针\nOWASP + AI安全 + scan_security.py"]
    P2 --> P3["Phase 3: 插件与 MCP 专项测试\n清单/最小权限 + audit_plugin.py"]
    P3 --> P4["Phase 4: 系统与韧性测试\n主链路/契约/超时限流/幂等"]
    P4 --> P5["Phase 5: UAT 验收与确定性裁决\nrender_gate_report.py → GO/NO-GO + HTML看板"]
```

---

## 快速安装

### 方式一：通过 Skills CLI / Claude Code Plugin 安装（推荐）
```bash
# Skills CLI（跨 Claude Code / Cursor / Codex / Antigravity）
npx skills add Aiden-ML/Security-Testing-Skill

# Claude Code 插件市场（已内置 .claude-plugin/marketplace.json）
/plugin marketplace add Aiden-ML/Security-Testing-Skill
/plugin install security-testing-gate@aiden-security-testing-marketplace
```

### 方式二：手动克隆挂载
```bash
git clone https://github.com/Aiden-ML/Security-Testing-Skill.git

# Claude Code（全局安装）
mkdir -p ~/.claude/skills
ln -s "$PWD/Security-Testing-Skill/skills/security-testing-gate" ~/.claude/skills/security-testing-gate

# 或项目级安装
mkdir -p .claude/skills
cp -r Security-Testing-Skill/skills/security-testing-gate .claude/skills/
```

---

## 真实漏洞演练靶场（零依赖一键复现）

![Security & QA Release Gate HTML 看板预览](assets/gate-report-preview.png)

仓库内置了安全演练靶场 [`examples/sample-ai-plugin-lab/`](examples/sample-ai-plugin-lab/)（预置 10 类代码/AI 安全漏洞 + 6 类插件权限与清单缺陷），克隆后只需 3 行命令即可完整复现 **扫描 → 审计 → 确定性门禁裁决 → 生成交互看板**：

```bash
# 1. 运行静态安全与 AI 威胁扫描（检出 10 项：Critical 5 / High 3 / Medium 2）
python skills/security-testing-gate/scripts/scan_security.py examples/sample-ai-plugin-lab -o examples/sample-ai-plugin-lab/security_findings.json

# 2. 运行插件/Skill 契约与最小权限审计（检出 6 项：High 3 / Medium 3）
python skills/security-testing-gate/scripts/audit_plugin.py examples/sample-ai-plugin-lab -o examples/sample-ai-plugin-lab/plugin_findings.json

# 3. 确定性门禁裁决并渲染 Markdown + 交互式 HTML 看板（自动判定 NO_GO）
python skills/security-testing-gate/scripts/render_gate_report.py \
  --findings examples/sample-ai-plugin-lab/security_findings.json examples/sample-ai-plugin-lab/plugin_findings.json \
  --acceptance examples/sample-ai-plugin-lab/acceptance_matrix.json \
  --title "Sample AI Plugin Lab (v0.1.0-rc1)" \
  --out-md examples/sample-ai-plugin-lab/release-gate-report.md \
  --out-html examples/sample-ai-plugin-lab/release-gate-report.html
```

可直接查看已生成的实跑产物：
- 审计报告：[`release-gate-report.md`](examples/sample-ai-plugin-lab/release-gate-report.md)
- **可交互可视化门禁看板**：[`release-gate-report.html`](examples/sample-ai-plugin-lab/release-gate-report.html)

---

## 质量校验、单元测试与 L1 / L2 / L3 评测

> 📊 查看已完成的评测与验证记录（24 条路由盲测、靶场 16/16 检出率、真机双端看板 QA 与自动化单元测试）：[`evals/BENCHMARK_REPORT.md`](evals/BENCHMARK_REPORT.md)

全部脚本仅依赖 **Python 3.10+ 标准库**：

```bash
# L1：Skill 静态规范、Frontmatter、相对引用与脚本语法检查
python scripts/validate_skills.py

# 对本仓库自身 Skill 执行插件自检（0 发现通过）
python skills/security-testing-gate/scripts/audit_plugin.py skills/security-testing-gate

# L2 / L3 评测资产离线完整性自检
python evals/run_eval.py --skill security-testing-gate --mode routing --dry-run
python evals/run_eval.py --skill security-testing-gate --mode ab --dry-run

# 运行全套自动化单元测试
python -m unittest discover -s tests -v
```

### 运行实时 LLM 触发路由（L2）与盲测 A/B（L3）
```bash
export EVAL_API_BASE="https://api.deepseek.com/v1"
export EVAL_API_KEY="your-api-key"
export EVAL_MODEL="deepseek-chat"

python evals/run_eval.py --skill security-testing-gate --mode routing
python evals/run_eval.py --skill security-testing-gate --mode ab
```

---

## 目录结构

```text
.
├── .claude-plugin/                       # Claude Code 插件与市场清单
├── .github/workflows/ci.yml              # GitHub Actions 自动门禁 CI
├── assets/
│   └── gate-report-preview.png           # 门禁 HTML 看板桌面端实机截图
├── skills/
│   └── security-testing-gate/
│       ├── SKILL.md                      # 五阶段安全审计与验收门禁主编排
│       ├── references/                   # 按阶段按需加载的 4 份专业测试与审计规范
│       └── scripts/                      # scan_security.py / audit_plugin.py / render_gate_report.py
├── scripts/
│   └── validate_skills.py                # 仓库级 L1 静态校验脚本
├── evals/
│   ├── run_eval.py                       # L2 路由 & L3 A/B 盲测评测器
│   ├── BENCHMARK_REPORT.md               # 评测与验收报告
│   └── security-testing-gate/            # 24 条路由测试集 + 5 维盲测评分卡
├── examples/
│   └── sample-ai-plugin-lab/             # 预置 16 项真实安全/插件缺陷的演练靶场与实跑报告
├── tests/
│   └── test_security_qa_scripts.py       # 自动化单元测试套件
└── LICENSE                               # MIT License
```

---

## 能力边界声明

静态扫描与自动化探针用于识别已知与高概率风险模式，**无告警不代表零风险**；生产发布前的复杂业务逻辑越权与新型零日威胁仍需结合人工安全评审与动态渗透测试。

## 开源协议

本项目采用 [MIT License](LICENSE) 开源。
