---
name: security-testing-gate
description: >-
  全链路安全检查、漏洞审计、插件测试、系统测试与验收门禁 Skill：按「资产盘点与测试范围 → 安全与漏洞审计探针（OWASP Top 10 + AI/Agent 安全）→ 插件/Skill/MCP 契约与权限测试 → 系统与韧性测试 → 验收测试（UAT）与确定性 GO/NO-GO 门禁裁决」五阶段工作流执行，内置静态安全扫描器、插件审计器与机器可审计 HTML/Markdown 门禁报告渲染器。当用户需要对项目/代码做安全检查、漏洞扫描、插件或 MCP 测试、系统集成与端到端测试、上线前验收测试（UAT）或出具发布放行门禁报告时触发。不用于纯新功能业务开发、UI 视觉原型设计、单行语法报错排查或仅解释安全概念而不执行检测的任务。
metadata:
  version: "1.1.0"
  author: "Aiden-ML"
  compatibility: "Agent Skills open standard (Claude Code, Cursor, Codex, Antigravity, Gemini CLI). Deterministic scanners and gate renderer require Python 3.10+ standard library only."
---

# Security & Testing Gate（全链路安全审计与系统验收门禁）

用 **「证据驱动 + 分探针隔离核查 + 机器可审计门禁」** 替代笼统的“看起来没问题”。

核心铁律：
1. **只读审计默认不改业务代码**：除非用户明确授权修复，否则测试与安全审计阶段不擅自修改被测源码。
2. **证据契约（Evidence Contract）**：没有精确 `file:line`、可核查代码/日志证据与严重度定级的条目，**不得计为正式 Finding**。
3. **禁止模型手算放行结论**：漏洞计数、P0 阻断状态与最终 `GO / CONDITIONAL_GO / NO_GO` 裁决必须由 `scripts/render_gate_report.py` 从结构化 JSON 确定性计算生成。
4. **诚实声明边界**：未检出漏洞 ≠ 绝对安全；凡因缺少运行环境、凭证或浏览器而未实测的路径，必须显式写入 `unverified_items`。

> **渐进式加载约束（Progressive Disclosure）**：不要预读全部 `references/` 文件，严格按当前所处探针阶段按需读取。

---

## 入口模式路由

| 用户请求场景 | 执行路径 | 说明 |
| :--- | :--- | :--- |
| 上线前全量体检 / 发布验收门禁 | **Phase 1 → 2 → 3 → 4 → 5** | 完整跑完安全漏洞 + 插件 + 系统 + 验收 4 大探针并出具 GO/NO-GO 报告 |
| 只做代码安全检查与漏洞审计 | **Phase 1 → Phase 2 → Phase 5** | 运行 `scan_security.py` + 人工深挖业务逻辑漏洞 + 生成审计报告 |
| 只测插件 / Skill / MCP 安全性与合规性 | **Phase 1 → Phase 2(AI安全) → Phase 3 → Phase 5** | 运行 `scan_security.py` + `audit_plugin.py` 查清清单、最小权限与注入风险 |
| 只做系统测试与验收测试（UAT） | **Phase 1 → Phase 4 → Phase 5** | 覆盖主链路、异常韧性与 PRD 验收追踪矩阵（AC Traceability） |
| 纯业务功能开发 / 画界面原型 / 概念问答 | **不启用本 Skill** | 交由常规开发或对应专项 Skill 处理 |

---

## 工作区产物约定

默认输出到 `./qa-gate-report/<target-slug>/`（若用户指定目录则遵守用户指定）：

- `01-test-scope.md` — 资产盘点、威胁面、本次覆盖探针与测试环境边界声明
- `findings.json` — 合并静态扫描、插件审计与深度人工探针后的机器可读缺陷清单
- `acceptance_matrix.json` — 系统测试与验收测试（UAT）逐条验证结果及 `unverified_items`
- `release-gate-report.md` — 确定性生成的 Markdown 审计与发布放行报告
- `release-gate-report.html` — 零依赖单文件可视化门禁看板（支持按严重度/探针筛选与证据展开）

---

## 五阶段执行流水线

### Phase 1：资产盘点与测试范围界定

1. 快速盘点被测目标的技术栈、入口文件、外部接口、插件/MCP 配置、既有测试命令及 PRD/验收标准。
2. 确定本次需启用的探针集合与排除范围，落盘 `01-test-scope.md`，必须明确写清：
   - 被测对象与版本/Commit
   - 威胁模型边界（Web/API、AI Prompt/Tool、插件供应链、权限边界）
   - 当前环境可执行哪些真实运行测试，哪些属于只读静态分析边界

---

### Phase 2：安全检查与漏洞审计探针（Security & Vulnerability Probe）

1. 读取 [references/01-security-vulnerability-audit.md](references/01-security-vulnerability-audit.md)。
2. **先运行确定性静态安全扫描脚本**（覆盖硬编码密钥、注入、不安全反序列化、XSS/SSRF、以及 AI Skill Prompt 注入与数据外泄）：
   ```bash
   python <skill-dir>/scripts/scan_security.py <target-path> --output <workspace>/security_findings.json
   ```
3. **语义深挖与误报剔除**：
   - 逐条复核扫描结果，剔除明显误报（如测试夹具中的故意假数据需标注说明）；
   - 针对静态正则难以覆盖的**业务逻辑漏洞**（水平/垂直越权 IDOR、状态机绕过、竞态条件、敏感数据越界返回、AI 高危工具缺少人工确认）做上下文代码追踪；
   - 按 `critical / high / medium / low` 定级，为每条真实缺陷补齐精确 `file:line`、攻击路径与可落地的最小修复代码建议。

---

### Phase 3：插件 / Skill / MCP 专项测试探针（Plugin Probe）

> 当被测项目包含插件清单（`.claude-plugin/`、`mcp.json`、`package.json` 插件）或 Agent Skill（`SKILL.md`）时执行；否则在报告中标注“不适用”。

1. 读取 [references/02-plugin-and-mcp-testing.md](references/02-plugin-and-mcp-testing.md)。
2. **先运行确定性插件契约与权限审计脚本**：
   ```bash
   python <skill-dir>/scripts/audit_plugin.py <target-path> --output <workspace>/plugin_findings.json
   ```
3. 核查四大插件维度：
   - **清单与元数据合规**：版本号、入口路径、引用文件完整性、跨宿主兼容性；
   - **最小权限原则**：检查是否存在通配符高危权限（如 `Bash(*)`、全盘读写、无域名限制外网请求）；
   - **输入边界与错误隔离**：验证空值、超长负载、特殊字符/路径穿越参数是否导致插件崩溃或泄露堆栈；
   - **安全与降级行为**：外部服务不可用或离线时是否安全失败（Fail-Closed）而非静默跳过校验。

---

### Phase 4：系统测试与韧性验证探针（System & Resilience Probe）

1. 读取 [references/03-system-and-resilience-testing.md](references/03-system-and-resilience-testing.md)。
2. 若当前环境允许执行已有自动化测试（单测/集成/E2E），运行测试并记录真实退出码与失败日志；若环境受限无法启动外部依赖，严禁伪造“已通过”，必须记入 `unverified_items`。
3. 系统级重点核查 4 项：
   - **核心端到端主链路**：从入口输入到持久化/输出完整闭环；
   - **接口契约与错误码**：请求校验、边界值、统一错误体与无敏感堆栈泄露；
   - **超时、限流与幂等韧性**：外部 API 超时/429 退避重试、重复提交防重与降级兜底；
   - **配置与数据完整性**：缺失环境变量的显式启动报错（Fail-Fast）与状态一致性。

---

### Phase 5：验收测试（UAT）与确定性门禁裁决

1. 读取 [references/04-acceptance-and-release-gate.md](references/04-acceptance-and-release-gate.md)。
2. 合并 Phase 2～4 的所有证据到 `<workspace>/findings.json`，并按 PRD/业务目标填写 `<workspace>/acceptance_matrix.json`（含 `passed / failed / blocked / unverified` 状态与 `unverified_items` 清单）。
3. **运行确定性门禁渲染脚本**（由脚本计算最终裁决，禁止手工编造数字）：
   ```bash
   python <skill-dir>/scripts/render_gate_report.py \
     --findings <workspace>/findings.json \
     --acceptance <workspace>/acceptance_matrix.json \
     --title "<被测项目名称>" \
     --out-md <workspace>/release-gate-report.md \
     --out-html <workspace>/release-gate-report.html
   ```
4. 向用户交付简洁清晰的执行摘要：
   - 最终门禁裁决（`GO` / `CONDITIONAL_GO` / `NO_GO`）及决定性阻断原因；
   - Top 3 最紧迫的 `critical/high` 缺陷（精确到 `file:line`）与优先修复顺序；
   - 明确列出 `unverified_items`（未覆盖项与建议补充的人工/环境验证步骤）；
   - 给出产物路径（`release-gate-report.md` 与可在浏览器直接查看的 `release-gate-report.html`）。
