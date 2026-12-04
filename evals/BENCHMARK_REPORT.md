# `security-testing-gate` 评测与实机验收报告（v1.1.0）

本报告记录对 `security-testing-gate` 执行 **L1 静态校验 + L2 24 条触发路由盲测 + 靶场检出率回归 + 自动化单元测试 + 真机双端看板 QA** 的实测结果及实测中发现并修复的真实缺陷。

---

## 1. L2 触发路由盲测结果（24 条）

- **测试方式**：使用独立隔离上下文的路由评估 Agent，仅提供 `SKILL.md` Frontmatter 的 `name` 与 `description`（隐藏标准答案与分类标签），逐条独立做触发判断。
- **实测数据（10 条正例 + 6 条常规负例 + 8 条高混淆难负例）**：
  - `TP = 10` | `TN = 14` | `FP = 0` | `FN = 0`
  - **Accuracy = 100.0% | Precision = 100.0% | Recall = 100.0% | F1 = 100.0%**
  - 典型难负例零误触：OWASP 科普文章写作、测试概念对比问答、从零开发新插件业务代码、数据库索引调优等均准确判为不触发。

---

## 2. 漏洞靶场检出率与实测修复记录

使用 [`examples/sample-ai-plugin-lab/`](../examples/sample-ai-plugin-lab/)（预置 10 类代码/AI 安全漏洞 + 6 类插件权限与清单缺陷）执行端到端回归，并同步用本工具自检本仓库自身 `skills/security-testing-gate/`（Dogfooding）：

### 实测阶段抓出并当场修复的 2 项真实工程缺陷
1. **双引号 f-string 内含单引号导致 SQL 注入漏检（已修复）**：
   - 首轮扫描 `cur.execute(f"SELECT ... WHERE username = '{username}'")` 时，因正则 `[^'\"]*\{` 遇内部单引号提前终止导致漏报；
   - 修复为分别匹配双引号与单引号 f-string 后，10 项安全漏洞检出率由 `9/10` 提升至 **`10/10 (100%)`**，同时新增报告输出文件名自动跳过机制防二次扫描自污染。
2. **防御说明文档触发过度授权误报（已修复）**：
   - 对本仓库 `skills/security-testing-gate/SKILL.md` 执行插件自检时，正则误把正文中“检查是否存在 `Bash(*)`”的说明文字判为过度授权；
   - 修复为仅在 YAML Frontmatter 权限声明区检查高危通配授权后，真实恶意插件的 `Bash(*)` 保持 100% 检出，且本仓库自检误报清零（`0 findings`）。

### 最终靶场与门禁裁决实测指标
- `scan_security.py`：**10 / 10 检出**（Critical 5 · High 3 · Medium 2），同时验证对占位假密钥与注释代码 **0 误报**；
- `audit_plugin.py`：靶场插件 **6 / 6 检出**（High 3 · Medium 3），本仓库自身 Skill 自检 **0 发现通过**；
- `render_gate_report.py`：确定性计算输出 **`NO_GO`**（合并去重 16 项缺陷 · P0 通过率 `1/3` · 未验证域 `2` 项），单元测试额外验证 `GO` / `CONDITIONAL_GO` / `NO_GO` 三分支与 `--strict-exit` 退出码全部准确。

---

## 3. 真机浏览器双端 QA 验收（`release-gate-report.html`）

- **移动端（`390×844`）— PASS**：0 页面级水平溢出（`maxRight = 375.2px`），全部 8 个交互按钮实测高度 `44px`，搜索框高度 `44px` 且字号 `16px`，4 张 KPI 卡 2×2 网格无重叠。
- **桌面端（`1440×900`）— PASS**：控制台 **0 报错**、0 水平溢出；`Critical (5)` / `仅插件探针` / `全部` 筛选、`SQL_INJECTION` 搜索与 `Escape` 清空、以及「缺陷 / 验收矩阵 / 未验证项」3 个页签切换全部实机验证通过。

---

## 4. 全量自动化门禁汇总（v1.1.0 PASS）

- `python scripts/validate_skills.py` → **PASS**（0 error, 0 warning）
- `python skills/security-testing-gate/scripts/scan_security.py skills/security-testing-gate --fail-on low` → **PASS**（0 findings，16 条规则含 `nosec` 抑制与 `--exclude` 过滤）
- `python skills/security-testing-gate/scripts/audit_plugin.py skills/security-testing-gate` → **PASS**（0 findings）
- `python evals/run_eval.py --skill security-testing-gate --mode routing/ab --dry-run` → **PASS**（24 条路由集 + 5 维评分卡就绪）
- `python -m unittest discover -s tests -v` → **8/8 tests OK**
