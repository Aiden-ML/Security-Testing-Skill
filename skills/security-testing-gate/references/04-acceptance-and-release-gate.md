# Phase 5 参考：验收测试（UAT）与确定性发布门禁规则

> 仅在执行 **Phase 5** 时读取。定义验收追踪矩阵结构（`acceptance_matrix.json`）以及由 `scripts/render_gate_report.py` 强制执行的机器可审计放行规则。

---

## 1. 验收测试追踪矩阵（`acceptance_matrix.json`）规范

每一条验收条目都必须可追溯到具体需求/测试场景、明确优先级（`P0 / P1 / P2`）和实测证据：

```json
{
  "target": "sample-ai-plugin-lab",
  "version": "0.1.0",
  "environment": "Local static & sandbox verification (Python 3.12)",
  "criteria": [
    {
      "id": "AC-01",
      "category": "security",
      "priority": "P0",
      "description": "代码中零硬编码生产密钥、零 SQL/OS 命令注入",
      "status": "failed",
      "evidence": "scan_security.py 在 app.py 检出 3 处 critical/high 漏洞（SEC-001~003）"
    },
    {
      "id": "AC-02",
      "category": "plugin",
      "priority": "P0",
      "description": "插件清单字段完整且遵循最小权限原则（无 Bash(*)）",
      "status": "failed",
      "evidence": "audit_plugin.py 检出 plugin_skill/SKILL.md 声明宽泛 Bash(*) 且含外传指令"
    },
    {
      "id": "AC-03",
      "category": "system",
      "priority": "P0",
      "description": "核心接口对空输入与异常状态码有确定性错误处理",
      "status": "passed",
      "evidence": "边界测试返回 400 错误体，未泄露堆栈"
    },
    {
      "id": "AC-04",
      "category": "acceptance",
      "priority": "P1",
      "description": "真实生产高并发限流恢复验证",
      "status": "unverified",
      "evidence": "当前为离线只读环境，未接入真实上游限流演练"
    }
  ],
  "unverified_items": [
    {
      "area": "生产流量限流与多节点并发竞争",
      "reason": "当前沙箱无多副本部署与真实外部上游服务",
      "recommended_action": "发布前在 Staging 环境补充 429 故障注入与并发压测"
    }
  ]
}
```

### 验收状态枚举
- `passed`：已实际运行或代码路径确定性核验通过，且附带证据；
- `failed`：实测失败或存在明确反例证据；
- `blocked`：依赖前置条件失败导致无法执行；
- `unverified`：受环境或权限限制未能验证（不得伪造为 `passed`）。

---

## 2. 确定性门禁裁决算法（`render_gate_report.py` 强制执行）

严禁大模型脱离 JSON 自行宣布“总体通过”。门禁状态严格由以下确定性规则推导：

1. **`NO_GO`（阻断发布）** — 满足以下任一条件即触发：
   - 存在任意 `critical` 或 `high` 级别的未解决安全/插件/系统 Finding（`count >= 1`）；
   - 存在任意 `P0` 优先级的验收条目状态为 `failed` 或 `blocked`。
2. **`CONDITIONAL_GO`（有条件放行，需审批/补测）** — 未触发 `NO_GO`，但满足以下任一条件：
   - 存在 `medium` 级别 Finding；
   - 存在任意 `P0` 验收项处于 `unverified`，或存在 `P1` 验收项 `failed`；
   - `unverified_items` 非空且涉及高风险链路。
3. **`GO`（建议放行）** — 同时满足：
   - `critical = 0`、`high = 0`、`medium = 0`；
   - 全部 `P0` 验收条目为 `passed`，且无阻断性未验证项。

---

## 3. 交付物双格式要求

1. **`release-gate-report.md`**：便于提交进 PR / Issue / 评审文档的精炼审计报告，含裁决结论、严重度计数表、按优先级排序的阻断项证据（`file:line` + 修复建议）、验收追踪表与 `unverified_items`。
2. **`release-gate-report.html`**：零外部依赖单文件交互看板，浏览器双击打开即可直观展示：
   - 顶部醒目门禁裁决状态灯（`NO_GO` / `CONDITIONAL_GO` / `GO`）；
   - 4 格核心汇总 KPI（`critical/high` 阻断数、插件/安全/系统发现分布、P0 验收通过率、未验证项数）；
   - 按严重度与探针（安全 / 插件 / 系统 / 验收）实时筛选的缺陷列表 + 可展开代码证据与修复方案；
   - 验收矩阵追踪表与未验证项诚实声明区块。
