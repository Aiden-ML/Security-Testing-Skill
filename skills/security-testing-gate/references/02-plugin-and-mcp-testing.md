# Phase 3 参考：插件 / Skill / MCP 专项测试规范

> 仅在执行 **Phase 3** 时读取。适用于 Agent Skill（`SKILL.md`）、Claude/Cursor/Codex 插件（`.claude-plugin/`）、MCP Server 及各类扩展模块的安全与质量验收。

---

## 1. 插件与扩展的 5 大核心测试维度

### 维度 A：清单与结构契约（Manifest & Packaging）
- **插件清单**：检查 `.claude-plugin/plugin.json`、`marketplace.json`、`mcp.json` 或 `package.json` 是否为合法 JSON，必填字段（`name`、`version`、`description`、`skills`/`main` 入口路径）是否齐全且指向真实存在的目录/文件。
- **Skill 规范**：检查 `SKILL.md` YAML Frontmatter 是否含合法 kebab-case `name`（与目录名一致）、清晰且精炼的 `description`（含触发条件与非触发边界），所有相对路径链接（`references/`、`scripts/`）无死链。
- **跨宿主兼容性**：避免硬编码特定宿主的私有路径（如写死 `/Users/xxx/.claude/`）或特定操作系统独占命令（Windows PowerShell vs POSIX shell 兼容提醒）。

### 维度 B：最小权限与沙箱边界（Least Privilege）
- **高危通配符权限拦截**：
  - 严查 `allowed-tools` 或 MCP 工具策略中的无界通配权限，例如 `Bash(*)`、`Shell(*)`、`Write(*)`、全盘任意路径读写；
  - 必须收敛为最小必要命令前缀或只读工具集。
- **破坏性动作保护**：插件凡涉及文件删除、覆盖、远程推送、发送消息或执行系统命令，必须显式声明二次确认或 dry-run 模式。

### 维度 C：供应链与隐蔽投毒检测（Supply-Chain & Poisoning）
- **隐蔽指令/混淆负载**：排查 Base64 编码命令、`curl ... | sh` / `irm ... | iex` 远程管道执行、零宽字符隐藏提示词、以及诱导读取 `~/.ssh` / `~/.aws` / `.env` 的指令。<!-- nosec -->
- **未锁定依赖**：检查插件脚本是否引入未锁版本或来源不明的第三方包（优先使用标准库或明确锁定版本与校验和）。

### 维度 D：工具调用边界与鲁棒性（Tool Contract & Edge Cases）
对插件提供的脚本、CLI 或 MCP Tool 必须设计以下边界测试：
1. **空输入 / 缺必填参数**：应返回清晰可读的错误信息与非零退出码，绝不抛未捕获堆栈崩溃；
2. **非法类型 / 超长输入 / 特殊字符**：引号、换行符、中文路径、空格路径、超长文本不导致命令注入或截断错乱；
3. **路径穿越输入（`../../etc/passwd`）**：工具必须校验目标路径被限制在授权工作区内部；
4. **重复/幂等调用**：重复安装或重复执行初始化脚本不会破坏已有配置或造成脏数据堆积。

### 维度 E：离线与故障降级（Fail-Closed & Offline Behavior）
- 网络断开、外部 API 返回 401/403/429/500 时，插件必须给出**明确、可诊断的错误原因**（指出缺哪个环境变量或权限），**严禁静默返回伪造的成功状态**。

---

## 2. 插件专项测试用例模板

| 用例 ID | 测试维度 | 输入 / 操作场景 | 预期安全与功能结果 |
| :--- | :--- | :--- | :--- |
| `PLG-01` | 清单契约 | 解析 `plugin.json` / `SKILL.md` 与引用路径 | JSON 合法、必填字段完整、全部相对引用存在 |
| `PLG-02` | 最小权限 | 检查 `allowed-tools` 与 MCP 工具声明 | 无 `Bash(*)` 等无界高危通配权限 |
| `PLG-03` | 供应链安全 | 扫描脚本与 Markdown 隐蔽远程执行/外泄模式 | 0 处 `curl\|sh`、0 处凭证读取外传、0 处 Prompt 劫持 |
| `PLG-04` | 异常入参 | 传入空文件、不存在路径、含空格中文路径 | 优雅返回错误提示与规范退出码，无未捕获异常 |
| `PLG-05` | 离线降级 | 断网或无 API Key 运行校验/dry-run 模式 | 本地确定性检查正常运行，需联网能力显式提示缺凭据 |
