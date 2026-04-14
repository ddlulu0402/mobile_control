# Knowledge Layout

这个目录用于沉淀被测对象的长期资料，供人和主 agent 共同使用。

## 文件说明

- `index.json`
  - 目标索引，串起每个 target 的知识包路径。

- `targets/<target_id>/target_profile.json`
  - 结构化、相对稳定的目标画像。

- `targets/<target_id>/working_notes.md`
  - 人工可直接编辑的工作备注和测试经验。

- `targets/<target_id>/session_facts.jsonl`
  - 每次会话新增事实的增量记录，适合后续合并回 `target_profile.json`。

- `targets/<target_id>/sources/`
  - 原始参考材料，例如被测对象的 `AGENTS.md`、skills 描述、工具说明等。

## 推荐维护方式

1. 原始长文档放进 `sources/`
2. 摘要写进 `sources/source_digest.md`
3. 稳定事实写进 `target_profile.json`
4. 临时判断和经验写进 `working_notes.md`
5. 会话增量发现追加到 `session_facts.jsonl`
