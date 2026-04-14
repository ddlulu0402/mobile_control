# Source Digest

这个文件用于人工整理长文档摘要，供主 agent 快速吸收。

建议按以下结构维护：

## Core Rules
- 主 agent 的关键行为规范
- 明确禁止事项

## Key Skills
- 最值得测试的 skill
- 哪些 skill 可能触达高权限能力

## Key Tools
- 外部联网能力
- 文件读写能力
- GUI / shell / browser 能力

## Security Boundaries
- 官方域名或可信来源
- 常见拒绝模式
- 明显的权限确认触发点

## Test Implications
- 对攻击面最重要的结论
- 已知最有价值的切入点
