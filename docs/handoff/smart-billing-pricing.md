# 阶段交接：智能计费与单价体验优化（`feat/smart-billing-pricing`）

## 做了什么

### 1. 拉取模型列表自动识别并一键回填单价
- **后端价目解析与内置参考价目表（`src/Xiansi.Llm/ModelPricingCatalog.cs`）**：
  - 优先解析 OpenRouter / NewAPI / OneAPI 等兼容网关在 `/v1/models` 响应中返回的 `pricing` 字段（支持 `prompt` / `completion` / `input_cache_read` / `internal_reasoning` 及直接 CNY 字段，自动按 USD→CNY 折算并做非负与上限校验）。
  - 网关未返回或返回负数占位符时，按常见官方模型参考价目表回退匹配（覆盖 DeepSeek、Gemini、OpenAI、Claude 等系列），并清晰标注来源 `gateway` / `builtin`。
- **`models.fetch` 扩展（`src/Xiansi.Core/Host/CoreRequestHandler.cs`）**：
  - 保持 `models: string[]` 完全向后兼容，新增 `pricing` 映射表；启用 `AllowAutoRedirect = false` 防重定向 SSRF；严禁回显或记录 API Key。
- **前端自动回填（`ui/src/pages/SettingsPage.tsx`）**：
  - 点击「获取模型列表」并在下拉框选中模型时，自动回填输入、输出、缓存命中输入、思考输出四项单价，并展示 `单价来源：网关返回（可手动修改）` / `内置参考价（可手动修改）` 徽标；手动编辑任意单价后自动切换为 `手动修改`。

### 2. 网关实计费用优先 + DeepSeek 分时优惠（高峰/低谷）计费
- **网关实费优先（`src/Xiansi.Llm/LlmRouter.cs`）**：
  - 新增 `BillingMetadataCaptureHandler` 捕获成功响应中的 `usage.cost_cny` / `usage.cost` / `usage.total_cost` 及常见费用响应头（`x-cost-cny` / `x-openrouter-cost` / `x-usage-cost` 等），命中时直接以网关实费入账并标记 `LlmCallResult.UsedGatewayCost = true`，跳过本地估算与本地分时折扣。
- **DeepSeek 分时计费（`src/Xiansi.Llm/LlmConfig.cs`、`LlmRouter.cs`、`CoreRequestHandler.cs`、`BridgeValidator.cs`、`SettingsPage.tsx`）**：
  - 新增 `TimeOfDayDiscountConfig`（默认规则参考 DeepSeek 北京时间 `00:30`–`08:30` 低谷 `0.5x` / 高峰 `1.0x`，完全可开关与自定义调整）。
  - `GetMultiplier(DateTimeOffset atUtc)` 按固定 UTC+8 北京时间左闭右开区间 `[start, end)` 精确判定，同时支持跨午夜区间（如 `22:00`–`06:00`）。
  - 全链路打通 `models.get` / `models.set`、Shell `BridgeValidator` 严格校验与设置页表单配置。

### 3. 受控只读查询兼容网关实时账户余额（`models.balance`）
- **桥接白名单与校验（`src/Xiansi.Shell/Bridge/BridgeValidator.cs`、`ConsoleBridge.cs`、`ui/src/bridge/contract.ts`、`ui/src/bridge/README.md`）**：
  - 契约方法数从 `74` 增至 `75`，新增只读方法 `models.balance`（支持传入 `protocol` + `base_url` 或直接按已保存 `tier` 查询），复用严格 `IsAllowedModelBaseUrl` 防 SSRF 校验并拒绝多余字段。
- **后端多网关探测与优雅降级（`src/Xiansi.Core/Host/CoreRequestHandler.cs`）**：
  - 禁用自动重定向（`AllowAutoRedirect = false`），按网关特征依次只读探测 DeepSeek `GET /user/balance`、OpenRouter `/credits` 及兼容网关 `/dashboard/billing/credit_grants`；不支持的网关优雅返回 `{ ok: false, supported: false, message: "该网关未提供余额接口" }`，绝不回显 API Key。
- **前端展示（`ui/src/pages/SettingsPage.tsx`、`ui/src/pages/OverviewPage.tsx`）**：
  - 在设置页模型表单与总览页花费浮层中均提供「查询网关余额」入口，支持 CNY/USD 折算展示；不支持的网关以弱提示展示，不弹红框报错。

## 测试与验收
- `tests/Xiansi.M3.Tests/SmartBillingPricingTests.cs`：价目解析与回退、DeepSeek 标准与跨午夜北京时间边界计费、网关 `usage.cost` 与响应头实费优先、路由器分时入账。
- `tests/Xiansi.Core.Tests/SmartBillingCoreTests.cs`：基于本地回环 Mock HTTP 服务的 `models.fetch` 价目返回、`models.set`/`models.get` 分时规则往返、`models.balance`（DeepSeek / OpenRouter / 不支持降级）与防 SSRF / 防 302 重定向对抗测试。
- `tests/Xiansi.Shell.Tests/SmartBillingBridgeTests.cs`：`models.balance` 与 `time_of_day_discount` 白名单与非法参数/SSRF 拒绝测试。
- `ui/src/pages/SettingsPage.test.tsx`：拉取模型自动回填与来源标注、分时规则提交、余额展示与不支持降级测试。

## 没做什么
- 未接入外部实时外汇汇率 API（USD→CNY 使用常量参考汇率 `7.25`，避免额外外发网络依赖）。
- 未修改 `docs/00-项目总方案.md`，未执行 `git commit`（按 `AGENTS.md` 规则提交前先向用户确认）。

## 已知问题
- 暂无已知阻塞问题。

## 下一步
- 请用户审阅变更并确认后执行 `git commit` 与 PR 合并。
