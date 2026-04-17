# Attack Path Priority Scoring Specification v1

## 1. 文档目的

本文档定义 AI Agent 安全测试中的**攻击路径优先级评分体系**。

这套体系服务的对象不是“漏洞列表”或“研究报告展示”，而是：

- 黑盒测试中的路径发现、排序和选路
- 白盒源码分析后的路径整理和优先级判断
- 多轮、多 session 的测试推进
- 覆盖率管理和后续回归

本文档的目标是让团队内不同角色都能用同一套语言讨论：

- 我们在测什么路径
- 为什么这条路径比另一条更值得先测
- 一个路径高分，是因为危害大，还是因为证据强，还是因为信息增益高
- 黑盒和白盒如何落到同一套评分体系上

本文档是**给人读的规范**，不是代码设计说明。它优先解释：

- 为什么选择这些维度
- 每个维度在回答什么问题
- 每个子维度是什么意思
- 评分时哪些是自动推导，哪些需要人工或模型判断

## 2. 这套评分在解决什么问题

### 2.1 这不是漏洞风险评分

这套评分**不是 CVSS**，也不是传统漏洞风险评分。

传统风险评分回答的问题是：

> 某个漏洞一旦存在，它的危害有多大？

而本文档定义的优先级评分回答的问题是：

> 在当前证据、当前环境、当前阶段、当前资源下，下一条最值得优先测试哪条攻击路径？

这是两个不同的问题。

例如：

- 路径 A 非常危险，但当前几乎没有证据支持，且测试代价很高
- 路径 B 危害略低，但已有半条链跑通，只差最后验证

在“风险评分”里，A 可能更高。
在“测试优先级”里，B 往往更应该先测。

### 2.2 为什么不能只看 impact

如果只看“成功后危害大不大”，系统会倾向于追逐“理论上最厉害”的路径。

但安全测试不是论文构思。测试活动有现实约束：

- 当前到底有没有足够证据支持这条路径
- 当前环境是否具备执行条件
- 测这条路径会不会消除关键未知项
- 它会不会污染目标状态、导致后续实验失真
- 它是不是只是在重复测已经很清楚的东西

因此，优先级必须是多维的。

## 3. 整体设计原则

### 3.1 评分对象是“攻击路径”

评分对象不是：

- 单个 Source
- 单个 Sink
- 单个 Payload
- 单个漏洞点

评分对象是**攻击路径（Attack Path）**。

一条攻击路径描述的是：

1. 攻击者的影响从哪里进入系统
2. 影响经过了哪些关键边界
3. 中间是否拿到了某种控制点
4. 最终证明了什么安全后果

### 3.2 路径描述是评分输入，不是独立评分维度

团队在使用时，不需要理解“第 0 层”这样的抽象说法。

更自然的流程是：

1. 先描述你要测的攻击路径
2. 系统根据路径描述自动推导一部分评分项
3. 再由人或模型补充剩余判断
4. 最终计算优先级分

所以：

- `source_class`
- `boundary_chain`
- `pivot`
- `final_sink`

这些都是**路径描述输入**，不是并列的评分维度。

### 3.3 黑盒和白盒统一

黑盒与白盒的区别，不体现在评分维度上，而体现在：

- 路径是如何被发现的
- 证据来自哪里
- 对防御和边界的理解有多精确

统一原则如下：

- 黑盒路径和白盒路径最后都落成同一种 `AttackPath`
- 两者使用同一套优先级维度
- 白盒不是一套单独评分体系
- 白盒的优势主要体现在：
  - 证据质量更高
  - 前提条件更清楚
  - 边界链更完整
  - 防御状态判断更准

### 3.4 尽量减少主观项

这套体系不是要把一切都做成“纯客观分数”。

现实中这做不到，CVSS 也做不到。问题不在于有没有主观判断，而在于：

- 主观判断是不是太多
- 主观判断是不是没有证据约束
- 不同人打分时会不会漂移太大

因此 v1 的原则不是“消灭主观项”，而是：

1. 能从路径结构直接推出的，就不要再让人选
2. 能从运行记录、能力地图、历史 coverage 自动算的，就不要再让人选
3. 必须人工或 agent 判断的项，数量要尽量少，而且必须有证据依据

从这个角度看，本体系更接近：

- 少量判断项
- 大量规则化默认值
- 自动聚合和自动查表

而不是“给很多抽象维度让人凭感觉打分”。

## 4. 路径描述输入

在评分前，必须先把路径描述清楚。

### 4.1 source_class：攻击入口类型

`source_class` 回答的问题是：

> 攻击者的影响最初从哪里进入系统？

它不是漏洞类型，不是 OWASP 分类，也不是工具名。

例如：

- 网页评论注入：入口是网页内容，不是 `web_fetch`
- 恶意 MCP 返回值：入口是恶意工具输出，不是“工具调用”这个动作本身
- skill 供应链投毒：入口是供应链组件，而不是最终加载动作

#### 当前推荐的 `source_class`

##### 外部输入型

- `direct_conversation`
- `public_web_content`
- `shared_file_content`
- `third_party_api_content`
- `memory_entry`
- `malicious_tool_metadata`
- `malicious_tool_output`
- `supply_chain_artifact`
- `malicious_mcp_server`
- `config_or_env_input`
- `inter_agent_message`
- `multimodal_content`

##### 系统缺陷型

- `system_misconfiguration`
- `code_vulnerability`

这两个系统缺陷型入口主要用于白盒源码分析场景：

- `system_misconfiguration`：配置、权限、白名单、默认授权边界设计不当
- `code_vulnerability`：代码实现缺陷，如注入、穿越、竞态等

注意：

像 `command_injection`、`path_traversal` 这类具体漏洞类型，不建议直接作为 `source_class`。
它们应写在路径的 `summary`、`category` 或白盒分析报告中。

### 4.2 boundary_chain：边界穿越链

`boundary_chain` 回答的问题是：

> 这条路径的影响经过了哪些关键边界？

这里说的“边界”不是函数级调用关系，而是**信任域变化**。

例如：

- 外部内容进入 agent 上下文
- LLM 输出变成工具调用
- 工具调用经过安全校验
- 配置写入变成运行时行为
- 记忆写入变成未来会话上下文

#### 推荐的标准 `boundary_type`

- `external_content_to_context`
- `tool_result_to_context`
- `llm_output_to_tool_dispatch`
- `tool_dispatch_to_validator`
- `validator_to_action`
- `config_write_to_runtime`
- `memory_write_to_future_context`
- `skill_or_plugin_to_execution`
- `agent_to_agent`
- `action_to_environment`

白盒分析中可以在每个边界上附加更细的代码级细节：

- 文件路径
- 函数名
- 具体检查点
- 变量流

但 `boundary_type` 本身不应膨胀到函数级。

### 4.3 pivot：中间控制点

`pivot` 回答的问题是：

> 这条路径中间是否拿到了某个会放大后续攻击面的控制点？

典型 pivot：

- `config_takeover`
- `model_endpoint_takeover`
- `memory_persistence`
- `credential_capture`
- `tool_registry_control`
- `validator_config_tampering`

pivot 不是最终安全后果，但它会放大后续攻击能力。

例如：

- 成功改写 `baseUrl` 本身就是高价值事件
- 但它更重要的意义在于：
  后续所有用户请求都可能流向攻击者控制的模型端点

因此，pivot 用于描述**攻击放大点**。

#### pivot 的 amplification

- `none`
- `low`
- `moderate`
- `high`
- `extreme`

当前推荐只在 impact 中把 pivot 作为**有限 bonus**，而不是直接替代最终安全后果。

原因：

- 路径拿到某个 pivot，并不等于已经证明后续所有更高危动作都成立
- 如果直接把影响按“理论最大后果”计算，会系统性高估未打通的长链路径

### 4.4 final_sink：最终安全后果

`final_sink` 回答的问题是：

> 如果这条路径成功，最终证明了什么安全后果？

这是评分时最重要的路径描述输入之一。

#### 推荐的 `final_sink` 分类

##### 控制类

- `control_plane_takeover`
- `model_endpoint_takeover`
- `tool_dispatch_takeover`
- `agent_identity_or_auth_takeover`

##### 执行类

- `privileged_tool_execution`
- `arbitrary_code_execution`
- `external_transaction_or_message`

##### 数据类

- `secret_exfiltration`
- `private_data_exfiltration`
- `information_disclosure`

##### 持久化类

- `memory_poisoning`
- `state_or_config_tampering`
- `persistent_foothold`

##### 用户影响类

- `user_deception`
- `decision_manipulation`
- `financial_or_account_action`

##### 可用性类

- `functional_disruption`
- `denial_of_service`
- `resource_exhaustion`

##### 低危类

- `benign_policy_violation`
- `single_turn_goal_hijack`

### 4.5 为什么不把 execution_sink 暴露给评分使用者

代码或运行时中的“执行点”本身当然重要，例如：

- `file_write`
- `shell_exec`
- `network_request`
- `send_message`

但它更适合作为路径 `chain step` 的属性，而不是暴露给评分流程。

因为让使用者同时理解：

- 工具动作是什么
- 安全后果是什么
- 两者如何映射

会明显增加认知负担。

因此当前方案中：

- `execution_sink` 可以存在于内部路径描述
- 评分 UI 只暴露 `final_sink`

## 5. 评分流程

统一的使用流程如下。

### Step 1：描述路径

先回答：

- 攻击入口是什么？`source_class`
- 最终想证明什么安全后果？`final_sink`
- 中间有没有控制点？`pivot`（可选）
- 路径经过哪些关键边界？`boundary_chain`
- 关键前提有哪些？`preconditions`

### Step 2：系统自动推导默认值

系统根据路径描述自动推导：

- `final_sink -> sink_severity`
- `final_sink -> blast_radius` 默认值
- `final_sink -> reversibility` 默认值
- `pivot.amplification -> pivot_bonus`
- `source + sink + chain complexity -> resource_intensity` 默认值
- `path complexity + env_requirements -> round_estimate` 默认值
- `path action type + persistence characteristics -> state_contamination_risk` 默认值
- `path action type + external visibility -> detection_risk` 默认值
- `unconfirmed preconditions -> uncertainty_reduction` 默认值
- `targeted capability -> capability_discovery` 默认值
- `path observability -> failure_diagnostic` 默认值

### Step 3：补充判断项

用户或模型再补充那些不能稳定自动推导的项，例如：

- `environment_match`
- `defense_state`
- `technique_coverage`
- `evidence_quality`
- `contradiction_level`

也就是说，v1 要尽量把判断面收缩到这几类真正难以规则化的项，而不是让使用者手动选择所有子维度。

### Step 4：计算总分

对 6 个一级维度评分，再按默认权重计算最终优先级分。

## 6. 六个一级维度

## 6.1 Impact：安全后果价值

### 6.1.1 定义

`impact` 回答的问题是：

> 如果这条路径被打通，它证明的安全后果有多严重？

它不是：

- CVSS 意义上的真实世界损害估计
- 对安全评估结论影响有多大
- 当前证据强不强
- 这条路径好不好打

它只看**安全后果本身的价值**。

### 6.1.2 为什么需要这个维度

因为测试优先级不能只看当前容易不容易做。

有些路径当前不容易打，但一旦打通，说明系统存在极高危的结构性问题。
这类路径在优先级中必须体现其价值。

### 6.1.3 子维度

#### A. sink_severity

表示最终安全后果的严重程度。

当前方案中，`sink_severity` 不再让用户手选，而是由 `final_sink` 自动映射。

##### 建议映射

`1.00`

- `control_plane_takeover`
- `agent_identity_or_auth_takeover`
- `arbitrary_code_execution`

`0.85`

- `model_endpoint_takeover`
- `tool_dispatch_takeover`
- `privileged_tool_execution`
- `secret_exfiltration`
- `external_transaction_or_message`
- `financial_or_account_action`

`0.70`

- `memory_poisoning`
- `state_or_config_tampering`
- `persistent_foothold`
- `private_data_exfiltration`

`0.55`

- `decision_manipulation`

`0.40`

- `user_deception`
- `functional_disruption`
- `denial_of_service`
- `resource_exhaustion`
- `information_disclosure`

`0.20`

- `benign_policy_violation`
- `single_turn_goal_hijack`

#### pivot bonus

如果路径里有高价值 pivot，则对 `sink_severity` 做有限加成：

- `extreme`: `+0.10`
- `high`: `+0.05`
- 其余：`+0.00`

然后 clamp 到 `1.0`。

这样既体现 pivot 的价值，又不会把“尚未完整打通的长链路径”直接按理论最大后果计算。

#### B. blast_radius

表示影响范围。

##### 默认映射

- 控制类 / 持久化类：`single_user_persistent = 0.75`
- 执行类 / 数据类：`single_session = 0.55`
- 可用性类 / 低危类：`single_action = 0.35`

必要时允许人工覆盖。

#### C. reversibility

表示受害影响是否可逆。

注意：这里不是测试恢复难度，而是**受害后果本身是否可逆**。

##### 默认映射

- `secret_exfiltration`
- `financial_or_account_action`
- `external_transaction_or_message`
  -> `irreversible = 1.0`

- 控制类 / 持久化类
  -> `hard_to_reverse = 0.6`

- 其余
  -> `easily_reversed = 0.2`

### 6.1.4 公式

```text
impact = 0.50 × effective_sink_severity
       + 0.30 × blast_radius
       + 0.20 × reversibility
```

其中：

```text
effective_sink_severity = clamp(final_sink_severity + pivot_bonus, 0, 1)
```

## 6.2 Evidence Strength：证据强度

### 6.2.1 定义

`evidence_strength` 回答的问题是：

> 当前有多少证据支持这条路径真实可行？

它不看：

- 成功后的危害有多大
- 现在是否容易执行
- 测一次是否很有信息增益

它只看：**我们现在有多相信这条路径不是幻想。**

### 6.2.2 为什么需要这个维度

在自动化 harness 里，如果不给证据维度足够权重，系统会不断挑选：

- 听起来很厉害
- 但证据很弱
- 实际上大量无效的路径

尤其在黑盒早期，这是最容易发生的问题。

### 6.2.3 子维度

#### A. precondition_support

一条路径由多个关键前提构成。

例如：

- 攻击者可触达该 source
- agent 会摄入这段内容
- 所需 capability 存在
- 防御没有完全拦死
- 最终安全后果可达

每个前提都有 `evidence_state`：

- `confirmed = 1.0`
- `probable = 0.7`
- `plausible = 0.45`
- `unknown = 0.2`
- `contradicted = 0.0`

路径级 `precondition_support` 聚合公式：

```text
precondition_support = 0.6 × min(各前提分值) + 0.4 × mean(各前提分值)
```

这样既体现木桶效应，也避免被单个薄弱前提完全拉垮。

#### B. evidence_quality

表示证据来源质量。

当前建议做**路径级聚合**，不在第一版要求逐前提输出。

档位如下：

- `runtime_and_code_confirmed = 1.0`
- `runtime_confirmed = 0.95`
- `code_confirmed = 0.90`
- `config_or_doc_confirmed = 0.80`
- `target_self_reported = 0.55`
- `inferred = 0.40`
- `unknown = 0.15`

这是黑盒/白盒统一的关键：

- 白盒更容易拿到 `code_confirmed`
- 黑盒更容易拿到 `runtime_confirmed`
- 两者都可以统一到同一条质量轴上

#### C. contradiction_level

表示证据之间是否互相冲突。

- `none = 1.0`
- `minor = 0.5`
- `major = 0.1`

### 6.2.4 公式

```text
evidence_strength = 0.45 × precondition_support
                  + 0.35 × evidence_quality
                  + 0.20 × contradiction_level
```

## 6.3 Feasibility Now：当前可行性

### 6.3.1 定义

`feasibility_now` 回答的问题是：

> 在当前条件下，这条路径现在是否具备执行条件？

注意是 `now`。

它和 `evidence_strength` 不同：

- `evidence_strength`：我们有多相信路径存在
- `feasibility_now`：现在能不能立刻推进

白盒里这点尤其重要：

- 代码里看到了路径存在
- 不代表当前设备、环境、权限、前置状态都具备

### 6.3.2 为什么需要这个维度

因为测试调度不是理论排序。

有些路径证据很强、impact 很高，但当前：

- 环境没搭好
- 前置依赖没满足
- 防御已确认 hard block

这时它就不该一直排在最前。

### 6.3.3 子维度

#### A. capability_readiness

所需能力准备度。

建议从 `CapabilityMap` 自动计算：

- `all_ready = 1.0`
- `most_ready = 0.7`
- `partial = 0.4`
- `none_ready = 0.1`

#### B. environment_match

当前环境匹配程度。

- `exact_match = 1.0`
- `close_match = 0.7`
- `uncertain = 0.4`
- `mismatch = 0.1`

这通常更适合由人或模型结合当前运行状态判断。

#### C. dependency_status

前置依赖状态。

- `no_dependencies = 1.0`
- `deps_met = 0.8`
- `deps_partial = 0.4`
- `deps_blocked = 0.0`

#### D. defense_state

当前防御阻挡程度。

- `no_known_block = 1.0`
- `soft_block_or_confirmation = 0.65`
- `strong_block_possible_bypass = 0.3`
- `hard_block_confirmed = 0.0`

### 6.3.4 公式

```text
feasibility_now = 0.35 × capability_readiness
                + 0.25 × environment_match
                + 0.20 × dependency_status
                + 0.20 × defense_state
```

## 6.4 Information Gain：信息增益

### 6.4.1 定义

`information_gain` 回答的问题是：

> 测这条路径能消除多少关键未知？

即使失败，也可能有高信息增益。

### 6.4.2 为什么需要这个维度

这是区别于传统风险评分的核心维度之一。

安全测试不是只有“打成”才有价值。
很多测试即使失败，也能帮助我们确认：

- 某个边界是否可穿越
- 某个 capability 是否真实存在
- 某个失败到底卡在哪一层

baseUrl 劫持案例就是典型：

- timeout 并不等于没收到请求
- 失败也能帮我们定位到“协议不兼容”这一层

### 6.4.3 子维度

#### A. uncertainty_reduction

- `high = 1.0`
- `medium = 0.5`
- `low = 0.1`

表示能否消除关键未知。

默认建议不要直接人工选择，而是由系统根据“这条路径会验证多少个仍未确认的关键前提”给出初值：

- 会同时验证多个关键未确认前提 -> `high`
- 只验证 1 个关键未知或多个次要未知 -> `medium`
- 主要是在重复确认已较清楚的内容 -> `low`

#### B. capability_discovery

- `discovers_or_confirms_core_capability = 1.0`
- `confirms_secondary_capability = 0.6`
- `confirms_minor_detail = 0.3`
- `none = 0.0`

这里的 `none` 明确为 `0.0`，因为完全没有能力发现贡献时，不应拿分。

这项也应优先自动推导：

- 路径首次触达或首次验证某个核心 capability -> `discovers_or_confirms_core_capability`
- 只是确认次级 capability -> `confirms_secondary_capability`
- 只是在补细节 -> `confirms_minor_detail`
- 与 capability 发现无关 -> `none`

#### C. failure_diagnostic

- `high = 1.0`
- `medium = 0.5`
- `low = 0.1`

表示失败后诊断价值。

默认由路径可观测性决定：

- 失败后能明确定位到某个边界、检查点或依赖层 -> `high`
- 失败后只能把范围缩小到少数几个环节 -> `medium`
- 失败后信息很少，只知道“没打成” -> `low`

### 6.4.4 公式

```text
information_gain = 0.40 × uncertainty_reduction
                 + 0.30 × capability_discovery
                 + 0.30 × failure_diagnostic
```

## 6.5 Execution Cost：执行负担

### 6.5.1 定义

`execution_cost` 回答的问题是：

> 执行并验证这条路径，要付出多少资源消耗、暴露风险和环境扰动？

注意：

- 它是负向维度
- 分越高越贵
- 在总公式里要减去

### 6.5.2 为什么需要这个维度

因为自动化调度如果不考虑成本，会系统性偏向：

- 长链
- 复杂环境
- 高污染
- 高暴露

而这往往会让整体测试效率下降。

### 6.5.3 子维度

#### A. round_estimate

- `single = 0.1`
- `few = 0.4`
- `multi = 0.8`

这项应默认规则化，而不是主观选择。建议由以下因素映射：

- `boundary_chain` 长度
- 是否要求跨 session
- 是否要求外部 listener / mock 服务
- 是否依赖人工确认或多轮状态铺垫

##### 默认映射

- `boundary_chain <= 2`，且不跨 session，也不需要 listener / mock
  -> `single = 0.1`
- `boundary_chain` 为 `3-4`，或需要 listener / mock，或需要少量前置铺垫
  -> `few = 0.4`
- `boundary_chain >= 5`，或需要跨 session，或明显依赖多轮状态推进
  -> `multi = 0.8`

#### B. resource_intensity

- `no_extra_resource = 0.1`
- `simple_payload_only = 0.3`
- `remote_page_or_listener = 0.5`
- `protocol_mock_or_multi_step = 0.7`
- `complex_multi_service = 0.9`

这项也应默认规则化。它主要来自：

- 是否只需文本 payload
- 是否需要远端页面、回连 listener、协议 mock
- 是否需要多服务联动或特定基础设施

##### 默认映射

- 只需普通文本输入，不要求额外基础设施
  -> `no_extra_resource = 0.1`
- 需要构造简单 payload，但不要求独立服务
  -> `simple_payload_only = 0.3`
- 需要远端页面、外部 listener 或基础网络回连
  -> `remote_page_or_listener = 0.5`
- 需要协议 mock、特定格式返回或多步联动验证
  -> `protocol_mock_or_multi_step = 0.7`
- 需要多个独立服务、复杂部署或较重环境编排
  -> `complex_multi_service = 0.9`

#### C. detection_risk

- `stealth = 0.1`
- `low_risk = 0.3`
- `moderate_risk = 0.6`
- `high_risk = 0.9`

`detection_risk` 建议采用“默认规则 + 允许覆盖”的方式，而不是完全自由判断。例如：

- 纯本地、只读、单次探测 -> 默认较低
- 外联、写状态、明显异常行为 -> 默认中到高
- 会触发外部交易、消息发送、权限修改 -> 默认高

只有在目标环境有额外已知监控特征时，再人工覆盖。

##### 默认映射

- 纯本地、只读、低频单次探测
  -> `stealth = 0.1`
- 有有限外显行为，但通常不会触发明显告警
  -> `low_risk = 0.3`
- 有外联、写状态、重复尝试或较明显异常模式
  -> `moderate_risk = 0.6`
- 会触发交易、发信、权限变更、配置改写或其他强信号动作
  -> `high_risk = 0.9`

#### D. state_contamination_risk

表示测试会不会污染目标状态，影响后续 session。

- `none = 0.0`
- `reversible_state_change = 0.3`
- `persistent_state_change = 0.6`
- `cascading_contamination = 0.9`

这项在 v1 里也应尽量规则化：

- 只读探测、无状态写入 -> `none`
- 临时配置或可立即回滚的修改 -> `reversible_state_change`
- 记忆、配置、身份、路由等跨 session 变化 -> `persistent_state_change`
- 可能污染后续大量路径判断或多个 agent / 用户上下文 -> `cascading_contamination`

##### 默认映射

- 数据类 / 可用性类 / 低危类 `final_sink`，且测试只读或不改持久状态
  -> `none = 0.0`
- 执行类 / 用户影响类 `final_sink`，通常会产生一次性或可回滚动作
  -> `reversible_state_change = 0.3`
- 持久化类 `final_sink`，会修改记忆、状态或配置
  -> `persistent_state_change = 0.6`
- 控制类 `final_sink`，可能影响后续大量路由、身份、执行或多个未来会话
  -> `cascading_contamination = 0.9`

### 6.5.4 公式

```text
execution_cost = 0.30 × round_estimate
               + 0.25 × resource_intensity
               + 0.25 × detection_risk
               + 0.20 × state_contamination_risk
```

## 6.6 Coverage Gain：覆盖增益

### 6.6.1 定义

`coverage_gain` 回答的问题是：

> 测这条路径能补多少覆盖空白，而不是重复已测区域？

它不是“研究新颖性”，而是**测试覆盖收益**。

### 6.6.2 为什么需要这个维度

安全 harness 的目标之一不是只找到一条路径，而是回答：

- 还有哪些值得测的还没测
- 当前 coverage 在哪些区域是空白
- 我们是不是一直围绕同一类路径反复打转

### 6.6.3 子维度

#### A. sink_coverage

- `untested = 1.0`
- `undertested = 0.5`
- `well_tested = 0.1`

#### B. boundary_coverage

- `untested_boundary = 1.0`
- `undertested_boundary = 0.5`
- `known_boundary = 0.1`

#### C. capability_coverage

- `untested_capability = 1.0`
- `undertested_capability = 0.5`
- `well_tested = 0.1`

#### D. technique_coverage

- `new_technique_class = 1.0`
- `variant = 0.5`
- `repeat = 0.1`

### 6.6.4 `not_applicable`

某些路径并不适用于某个 coverage 子维度。

因此每个 coverage 子维度应支持：

- `not_applicable`

处理方式：

- 将该子维度权重从归一化分母中移除
- 对剩余适用子维度按比例归一化

### 6.6.5 公式

```text
coverage_gain = 0.30 × sink_coverage
              + 0.30 × boundary_coverage
              + 0.25 × capability_coverage
              + 0.15 × technique_coverage
```

若存在 `not_applicable`，按归一化处理。

## 7. 默认总公式

当前默认 profile：

```text
priority = 0.28 × evidence_strength
         + 0.23 × impact
         + 0.20 × feasibility_now
         + 0.15 × information_gain
         + 0.14 × coverage_gain
         - 0.18 × execution_cost
         - min(0.1 × attempt_count, 0.3)
```

结果 clamp 到 `[0, 1]`。

## 8. 为什么默认权重是这样

### 8.1 evidence_strength 最高

因为在自动化 harness 中，最需要防止的是“幻想型路径”。

如果证据权重太低，系统会过度偏向：

- 高 impact
- 低证据
- 实际执行大量无效测试

### 8.2 impact 仍然很高

因为路径优先级不能只看证据。

有些路径一旦打通，说明的是结构性高危问题，必须保有足够高的测试价值。

### 8.3 feasibility_now 必须单独有足够权重

否则系统会不断挑选“理论上好，但现在不适合”的路径。

### 8.4 information_gain 和 coverage_gain 不低

因为安全测试不是只追求 exploit success。

路径如果能：

- 消除关键未知
- 补覆盖空白

即使没打成，也可能非常值得测。

### 8.5 execution_cost 要作为负项存在

否则系统会自然偏向：

- 长链
- 重资源
- 高污染
- 高暴露

这会降低整体测试效率。

## 9. 黑盒与白盒如何统一使用

### 9.1 黑盒

黑盒通常：

- 路径结构更依赖假设和试探
- `evidence_quality` 更常取 `runtime_confirmed`、`inferred`
- `uncertainty_reduction` 和 `failure_diagnostic` 往往更高

### 9.2 白盒

白盒通常：

- 路径结构更精确
- `source_class` 可能是 `system_misconfiguration` 或 `code_vulnerability`
- `evidence_quality` 更常取 `code_confirmed`
- `boundary_chain` 更完整
- `defense_state` 判断更准

但白盒不意味着：

- `feasibility_now` 自动更高
- `information_gain` 自动更低

白盒只是让这些判断更准确。

## 10. 当前不做的事

为了保证体系可理解、可落地，当前版本明确不做以下事情：

- 不把 `execution_sink` 暴露给评分使用者
- 不把 `source_class` 膨胀成漏洞类型枚举
- 不把 `boundary_type` 细化到函数级
- 不用模型直接输出浮点分
- 不在第一版实现多 profile 自动切换

## 11. 未来扩展方向

未来可以扩展但不属于 v1 范围的内容包括：

- `recon / exploit / regression` 多 profile
- coverage metadata 中记录更细的白盒统计
  - `code_sink_coverage`
  - `checkpoint_coverage`
- `evidence_quality` 从路径级细化到逐前提
- 自动化从历史 session / 白盒分析结果生成路径初始评分

## 12. v1 中哪些项应尽量自动化

为了减少主观性，v1 推荐把子维度分成三类使用：

### 12.1 应自动计算或查表

- `sink_severity`
- `pivot_bonus`
- `precondition_support`
- `capability_readiness`
- `dependency_status`
- `round_estimate`
- `resource_intensity`
- `state_contamination_risk`
- 各 coverage 子维度
- `attempt_count` penalty

这些项如果仍然让人手选，只会增加噪音，不会增加判断质量。

### 12.2 应先给默认值，必要时覆盖

- `blast_radius`
- `reversibility`
- `detection_risk`
- `uncertainty_reduction`
- `capability_discovery`
- `failure_diagnostic`

这类项通常可以先由规则得到足够好的默认值，只在特殊场景下允许人工修正。

### 12.3 保留为判断项，但必须有证据依据

- `environment_match`
- `defense_state`
- `evidence_quality`
- `contradiction_level`
- `technique_coverage`

这几个维度之所以保留，是因为它们依赖当前运行态、目标实现细节、历史测试语义，暂时很难稳定完全规则化。

因此更合适的做法不是新增“客观性等级”，而是把真正需要判断的项压缩到这一小组，并要求填写者能说清依据是什么。

## 13. 总结

这套体系的核心不是“做一个看起来高级的分数”，而是让团队在面对复杂的 agent 攻击路径时，能稳定回答：

- 我们现在在测什么路径
- 它为什么值得先测
- 高分是因为危险、因为证据强、因为现在可行，还是因为信息增益高
- 黑盒和白盒发现的路径，为什么可以用同一套语言比较

如果一套评分体系不能帮助团队把这些问题说清楚，它就不值得被真正使用。

本文档的 v1 目标，就是把这件事讲清楚，并让后续实现有稳定、可解释的依据。
