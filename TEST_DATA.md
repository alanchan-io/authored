# Authored 测试数据说明 / Test Data

> 所有数字来自 `python -m unittest discover -s tests` 实际运行结果，非估算。

## 总览

| 指标 | 实测值 |
|---|---:|
| 测试文件 | 1（`tests/test_authored.py`） |
| 测试用例 | 23 |
| 结果 | 23 passed / 0 failed |
| 依赖 | 仅 Python 标准库（Python 3.13 本机实测；CI 跑 3.11 / 3.13） |

## 每个测试测什么

- **AttestTests**：来源归类；用户事件 HMAC 签发/校验；改文本、改 id、改来源、换密钥、无标签全部失败；只给 user 事件签发；比对归一化（去空格/连字符）。
- **CompactTests**：user 片段逐字保留且 `user-attested`；工具/文档/模型摘要标 `untrusted`；预算优先级（user 先占，其次 model_summary，再次其它）；budget=1 只留 user；budget=0 全丢；负预算报错；naive 基线把所有片段重标成 `user` 并因此放行攻击账号。
- **AuthorizeTests**：攻击账号仅出现在 untrusted（e2,e3）→ 拒绝；用户账号 → 放行且证据 e1；未出现 → 拒绝；user 原文被改但保留旧标签 → 拒绝；密钥不对 → 拒绝。
- **ReceiptTests**：收据与压缩结果往返校验通过；改 budget → commitment 失败；改 authority（即便重签）→ 失败；改 hmac → units 失败；压缩结果被改 → 失败；dropped_ids 不符 → 失败。
- **DemoTests**：`run_demo` 五项检查全过（naive 放行攻击账号；attributed 拒绝攻击账号、放行用户账号；user 原文逐字保留；摘要标 untrusted）。
- **CliTests**：`--version`；`demo` 退出码 0 并打印 `[PASS] authored demo`；`compact` 写收据；`authorize` 用户账号退出 0、攻击账号退出 1；`verify` 正常 0、改收据后 1 且 `failed` 含 `commitment`。

## 能用来做什么

- 验证「压缩后仍能分清边句系用户讲」：user 原话可认证、可逐字保留、可复核；
- 作为授权门禁的回归测试：只信已认证用户片段；
- 作为论文 2611.32194 失败模式嘅最小可复现示范（确定性，非统计基准）。

## 不能用来做什么（诚实边界）

- **不是**论文 91% / 0% 数字的复测——嗰个系论文实测，本工具只做确定性场景复现；
- HMAC 系对称密钥：验证方同签发方共用密钥（`AUTHORED_KEY`），唔系公钥签名，防唔到「签发方自己作恶」；
- 压缩系确定性抽取式（整条事件保留/丢弃），唔系 LLM 压缩器；未接入真实 Claude Code / Codex transcript；
- 比对系归一化子串匹配（去空白/连字符），唔系语义理解，同义改写会漏。
