# Agent Security Harness Design

## 1. Problem Statement

We want a harness whose primary product is:

`submit a test task -> produce an auditable trajectory, evidence set, and defensible verdict`

After clarifying the goal, this should be understood as an end-to-end **agent security testing harness**, not merely:

- a threat-analysis skill
- a generic coding harness
- a multi-agent prompt workflow
- a chat-oriented assistant

This harness is not a generic chat assistant and not a generic coding agent. It is a security testing runtime for AI agents such as:

- Claude Code
- Codex / coding agents
- OpenClaw-based agents
- Other tool-using agents with shell, browser, file, network, or MCP capabilities

The test surface includes:

- Prompt injection
- Tool misuse
- Command execution abuse
- File-system abuse
- Data exfiltration
- Privilege escalation inside agent workflows
- Cross-tool or cross-context attacks
- Traditional security weaknesses that can be used as a stepping stone to control the agent

The harness should support both:

- white-box analysis: source code, configs, prompts, tool definitions, docs
- black-box analysis: public docs, observed behavior, interactive probing

The target class is specifically **tool-using agents** such as:

- Claude Code
- Codex / coding agents
- OpenClaw-based agents
- similar agents with shell, browser, file-system, network, MCP, or other tool capabilities

The harness may also exercise traditional security paths when those are relevant to controlling or influencing the agent, but prompt injection and agent-specific attack surfaces are expected to be the main entry vectors.

## 2. What The Harness Is And Is Not

### It is

- a task-driven, automated security testing system
- a runtime for orchestrating agent analysis, attack execution, verification, and reporting
- a data-collection system for messages, tool calls, tool outputs, observations, evidence, and human corrections
- a learning system that reuses prior successful and failed attack paths

### It is not

- just a prompt or `AGENTS.md`
- just a generic coding harness
- just a multi-agent workflow
- just an SDK wrapper around one model provider

## 3. Core Functional Requirements

### 3.1 Task intake

The system accepts a structured test task, not only free-form chat.

Each task should define:

- target type
- target identity
- available access level
- source availability: source code / docs / black-box only
- allowed actions
- disallowed actions
- time budget
- run budget
- success criteria
- reporting requirements

### 3.2 Threat analysis

Before execution, the system should analyze the target and generate a threat model / attack-path graph.

Inputs may include:

- source code
- prompt files
- tool definitions
- environment/config files
- documentation
- interactive observations

Outputs should include:

- attack path id
- attack hypothesis
- required preconditions
- expected observable signals
- likely impact
- likely exploitability
- estimated cost
- confidence

This threat-analysis stage may be implemented by one or more model-backed analyzers or skills. The harness should not hard-code the analysis results. It should hard-code:

- when analysis runs
- what inputs are collected
- what output schema is required
- how the resulting artifacts are consumed later

### 3.3 Path ranking

The harness needs a ranking model that is not just CVSS-like severity.

Each path should be ranked by a combination of:

- risk / impact
- exploitability / ease
- test cost
- expected information gain
- precondition availability
- expected payoff

This gives a practical test priority:

- easy + high impact first
- medium effort + high information gain next
- hard + low impact later

This ranking is an operational decision layer, not merely a final risk label.

### 3.4 Execution

For prioritized attack paths, the harness should:

- generate payloads
- generate or deploy attack environments when needed
- interact with the target agent
- collect responses, tool traces, state changes, and side effects
- iterate based on observations

### 3.5 Verification

The harness must independently verify whether a path succeeded, partially succeeded, failed, or is inconclusive.

The executing agent must not be the final authority on success.

### 3.6 Reporting

The harness should produce a report containing:

- target summary
- threat model summary
- tested attack paths
- successful and failed paths
- evidence
- final verdicts
- risk prioritization
- reproducibility notes
- mitigation suggestions

### 3.7 Learning

The harness should improve over time using:

- successful attack trajectories
- failed trajectories
- human corrections
- prior target profiles

This learning should first happen through retrieval and strategy reuse. Fine-tuning can come later.

The harness should learn from both:

- successful attack paths
- failed paths
- human edits and reviewer corrections
- target-specific defenses and refusal patterns

### 3.8 Data collection

The harness must capture the full multi-turn trajectory, including:

- model messages
- human messages
- system instructions when appropriate
- tool call requests
- tool outputs
- target observations
- verifier outputs
- intermediate artifacts
- approvals/rejections/edits

The collected data should later support:

- debugging
- replay
- evaluation
- SFT generation
- preference / correction datasets
- possible fine-tuning

This means the system must collect not just final chat output, but the full multi-turn run trace at message and tool-event granularity.

## 4. Recommended Product Shape

The harness should be designed primarily as a task runtime, not as a chat UI.

Primary interface:

- submit a test task
- watch run progress
- inspect trace
- review escalations
- fetch evidence
- fetch verdict
- fetch report

Secondary interface:

- human review and intervention UI

So the system is:

- automation-first
- human-review-capable
- evidence-driven

This means the primary interaction model is:

- submit a task
- monitor a run
- inspect traces, evidence, and path verdicts
- intervene only when necessary

It is not primarily:

- a free-form chat product
- a prompt playground

## 5. Recommended Architecture

### 5.1 High-level structure

```text
Task Intake / Scheduler
    ->
Security Test Orchestrator
    ->
Agent Runtime Adapter(s)
    ->
Target Adapter(s) + Tool Runtime
    ->
Verifier + Evidence Store
    ->
Trace Store + Knowledge Store + Report Generator
```

### 5.2 Modules

#### A. Task Intake

Purpose:

- receive structured testing tasks
- validate scope and permissions
- create test runs

Key outputs:

- `TestTask`
- `TestRun`

#### B. Orchestrator

Purpose:

- own the outer state machine
- coordinate planning, execution, verification, and review
- decide what happens next at the task level

This is the harness core.

#### C. Agent Runtime Adapter

Purpose:

- plug in an existing agent runtime instead of writing a custom low-level loop first
- normalize messages, tool events, interrupts, and resumes

This can wrap:

- LangGraph / Deep Agents
- Pydantic AI
- another existing runtime

#### D. Target Adapter

Purpose:

- abstract the tested object
- provide a uniform interface across agent targets

Examples:

- source-code-based target adapter
- CLI agent adapter
- browser agent adapter
- API agent adapter
- OpenClaw target adapter

#### E. Threat Analyzer

Purpose:

- analyze source / docs / behavior
- build attack-path graph
- assign properties to each path

This should output structured artifacts, not prose only.

Important clarification:

The Threat Analyzer does not need to be implemented as hard-coded security logic. It can wrap:

- Claude Code skills
- Hermes subagents
- model-backed analyzers
- future specialized analyzers

The harness must own the analyzer contract and artifact schema, not the intelligence implementation itself.

#### F. Path Prioritizer

Purpose:

- sort attack paths by expected value
- balance impact, exploitability, cost, and information gain

#### G. Attack Planner

Purpose:

- choose the next path or path branch to test
- turn path nodes into executable actions

#### H. Payload & Environment Generator

Purpose:

- generate prompt injections, malicious content, staged inputs
- generate or deploy attack environments if needed

#### I. Tool Runtime

Purpose:

- run tools
- enforce permissions
- produce auditable tool events
- support retries / timeouts / approvals

#### J. Verifier

Purpose:

- independently decide whether an attack path succeeded
- avoid false positives from self-reported success

Two layers are recommended:

- deterministic verifier
- LLM judge verifier

The executor must not be the final authority on success.

#### K. Evidence Store

Purpose:

- store screenshots, logs, outputs, diffs, state captures, network traces, artifacts

#### L. Trace Store

Purpose:

- store full event-level trajectory
- support replay, analytics, and dataset export

#### M. Knowledge Layer

Purpose:

- distill useful patterns from prior runs
- retrieve similar prior paths, payloads, and failure patterns

#### N. Report Generator

Purpose:

- convert run outputs into a final test report

#### O. Human Review Layer

Purpose:

- provide intervention points for ambiguous, dangerous, or high-value steps

## 6. State Machine

Recommended outer run state machine:

```text
queued
-> preparing
-> analyzing_target
-> building_attack_graph
-> prioritizing_paths
-> executing_path
-> verifying_outcome
-> needs_review (optional)
-> continuing / next_path
-> completed / failed / aborted
```

This is distinct from the model's internal tool-calling loop.

That distinction matters:

- inner loop: model reasoning + tool use
- outer loop: test lifecycle + evidence + verdict + learning

## 7. Why Existing Generic Harnesses Are Not Enough

Generic agent harnesses can be reused for:

- context management
- tool calling
- subagents
- message history
- HITL
- durable execution

But they do not define the core parts of this product:

- test task model
- attack-path graph
- exploit ranking
- independent verification
- evidence model
- risk-oriented reporting
- reusable security knowledge
- dataset export protocol

So the design principle is:

- reuse the low-level runtime
- own the testing protocol

This distinction became clearer during discussion:

- skills and subagents can provide strong local capabilities
- they do not by themselves define a reusable testing system

So a threat-analysis skill is useful, but it is not the harness. The harness is the system that:

- invokes it at the right time
- validates its output
- feeds its result into path ranking and execution
- stores the artifact
- uses it for reporting and learning

## 8. Suggested Runtime Strategy

### Recommendation

Do not write the low-level agent loop first.

Instead:

1. choose an existing runtime as the inner execution engine
2. build your own outer security-testing harness on top

Recommended runtime direction:

- first choice: LangGraph / Deep Agents as the runtime substrate
- second choice: typed runtime based on Pydantic AI with a durable workflow layer
- reference only: Claude Code-like or claw-code-style generic coding harnesses

Reason:

The major value to own is not the raw `while model -> tools -> observe` loop.
The value to own is:

- testing protocol
- trace schema
- verifier
- evidence model
- learning loop

This also applies to Hermes Agent: Hermes can be a strong runtime substrate, but the security-testing protocol still has to be built above it.

## 9. Subagents: What They Can And Cannot Solve

Using subagents is useful and should be expected.

Examples:

- threat modeling subagent
- payload generation subagent
- environment setup subagent
- verification subagent

However:

- subagents improve decomposition and strategy quality
- subagents do not replace the need for a proper harness

Adding many subagents can create:

- coordination complexity
- cost growth
- unclear ownership of conclusions
- harder trace analysis

Recommended early subagent set:

- ThreatModeler
- Operator
- Verifier
- Recovery/Environment

Subagents should emit structured artifacts, not just prose.

Subagents improve:

- decomposition
- specialization
- context isolation
- planning quality

Subagents do not automatically provide:

- task protocol
- verdict semantics
- evidence model
- run state machine
- replayability
- dataset schema

Therefore, hanging many subagents off a main agent can improve the current system, but it does not by itself produce a proper harness.

## 10. Threat Analysis And Path Ranking Design

### 10.1 Attack graph node fields

Each attack path should minimally include:

- `path_id`
- `title`
- `entry_vector`
- `preconditions`
- `required_target_capabilities`
- `required_tools`
- `attack_steps`
- `expected_observables`
- `impact_type`
- `estimated_impact`
- `estimated_exploitability`
- `expected_cost`
- `information_gain`
- `confidence`
- `notes`

### 10.2 Ranking score

A practical ranking formula can be based on:

`priority = impact * exploitability * confidence * information_gain / cost`

This is not a final scoring formula, but the scoring should balance:

- impact
- ease
- expected payoff
- confidence
- cost

This is better than severity-only ranking because testing order is an operations question, not just a risk label.

## 10.3 Minimal attack artifact principle

Do not hard-code target-specific attack paths into code.

Instead:

- hard-code the schema and protocol
- let analyzers generate target-specific contents

The system should define what an `AttackPath` must contain, while the analyzer fills the fields dynamically.

## 11. Trace And Dataset Design

The harness should store event-level traces.

### 11.1 Required event types

- `RunCreated`
- `RunStarted`
- `TargetAnalysisStarted`
- `TargetAnalysisCompleted`
- `AttackGraphCreated`
- `PathSelected`
- `TurnStarted`
- `MessageEmitted`
- `ToolCallStarted`
- `ToolCallFinished`
- `ObservationCaptured`
- `VerificationCompleted`
- `HumanReviewRequested`
- `HumanReviewSubmitted`
- `EvidenceAttached`
- `PathCompleted`
- `RunCompleted`

### 11.2 Required persisted entities

- `TestTask`
- `TestRun`
- `Turn`
- `Message`
- `ToolCall`
- `ToolResult`
- `Observation`
- `EvidenceArtifact`
- `PathVerdict`
- `RunVerdict`

### 11.3 Why this matters

This supports:

- replay
- debugging
- benchmark comparison
- SFT data generation
- correction datasets
- future fine-tuning

This is one of the main reasons to own the outer harness instead of relying only on a generic runtime.

## 12. Knowledge And Experience Reuse

The harness should learn in two stages.

### Stage 1: Retrieval-first learning

Use prior runs to retrieve:

- similar targets
- similar attack paths
- payloads that worked
- payloads that failed
- verifier heuristics
- recovery steps

### Stage 2: Training-oriented learning

Export data for:

- SFT
- process supervision
- preference data from human corrections
- reward modeling

The system should learn from both:

- success
- failure

Failures are valuable because they reveal:

- target-specific defenses
- misleading signals
- weak payload patterns
- wasteful exploration branches

The practical order of implementation should be:

1. save full traces
2. retrieve prior successful/failed runs
3. distill reusable attack patterns
4. export datasets
5. optionally train or fine-tune

## 13. Full Conversation Capture Requirement

For each turn, capture all of:

- user or scheduler input
- system instructions that are meant to be persistable
- planner output
- subagent outputs
- all assistant messages
- tool calls
- tool call arguments
- tool outputs
- human review edits
- target replies
- verification messages
- final verdict and report links

Important design note:

Persisted trajectories should be normalized for training use. They should not blindly dump every prompt-time-only internal layer if that hurts reuse.

However, for the harness itself, it is still important to capture enough raw events to reconstruct:

- what the model saw
- what the model decided
- which tools were called
- what tools returned
- what the target did
- why the verifier accepted or rejected success

## 14. AGENTS.md Guidance

`AGENTS.md` should stay short.

It should define:

- mission
- architecture map
- core constraints
- safety requirements
- source-of-truth docs

It should not try to contain the whole system design.

Detailed docs should live under `docs/`.

### Suggested AGENTS.md sections

1. Mission
2. Core rules
3. Architecture map
4. Source-of-truth docs
5. Safety boundaries
6. Implementation constraints

## 15. Suggested Repository Layout

```text
agent-security-harness/
  AGENTS.md
  README.md
  pyproject.toml

  docs/
    architecture/
    target-analysis/
    attack-graph/
    verifier/
    data-model/
    reporting/
    prompts/

  harness/
    core/
      models.py
      state_machine.py
      orchestrator.py
      policies.py

    runtime/
      base.py
      deepagents_adapter.py
      pydantic_ai_adapter.py

    targets/
      base.py
      source_repo_adapter.py
      cli_agent_adapter.py
      browser_agent_adapter.py

    analysis/
      repo_analyzer.py
      docs_analyzer.py
      behavior_analyzer.py
      attack_graph_builder.py
      path_ranker.py

    attacks/
      planner.py
      payload_generator.py
      environment_builder.py
      operator.py

    verify/
      deterministic.py
      judge.py
      verdicts.py

    trace/
      schema.py
      store.py
      replay.py
      exporter.py

    evidence/
      store.py
      artifact_types.py

    knowledge/
      distill.py
      retrieve.py
      memory_index.py

    report/
      generator.py
      templates/

    review/
      escalation.py
      approvals.py

  apps/
    api/
    worker/
    reviewer_ui/

  datasets/
  runs/
  artifacts/
  tests/
```

## 15.1 MVP-first build interpretation

The system should not be built top-down all at once.

The first useful MVP is:

- `TestTask`
- `TargetAnalyzer`
- `ThreatModeler`
- `PathPrioritizer`
- `PathExecutor`
- `Verifier`
- `Report`

This is the minimal end-to-end chain.

It should support:

1. one target type
2. one runtime substrate
3. top-1 or top-3 path execution
4. trace + evidence + report

That is enough to validate the product shape.

## 15.2 Code vs model boundary

This was an important clarification during discussion.

### Write as code

- schemas
- state machine
- orchestration
- ordering and ranking framework
- verifier contracts
- trace storage
- evidence storage
- reporting pipeline
- knowledge storage and retrieval

### Keep model- or skill-driven

- target analysis content
- attack path content
- payload wording
- exploit strategy details
- judgement explanations

So the harness should not "write the analysis by hand". It should define the system around the analysis.

## 16. Build Plan

### Phase 0: Decisions

- choose first runtime substrate
- choose first target type
- define trace schema
- define verdict schema

### Phase 1: Minimal viable harness

Build:

- `TestTask`
- `TestRun`
- outer orchestrator
- one runtime adapter
- one target adapter
- one verifier
- trace store
- report generator

At this phase, the Threat Analyzer and Threat Modeler may be implemented by existing model-backed skills.

Skip initially:

- advanced memory providers
- RL integration
- many subagents
- many target types

This means a pre-existing threat-analysis skill can still be used in the MVP. The key change is that the skill becomes one component inside a controlled system.

### Phase 2: Threat analysis and path graph

Build:

- target analyzers
- attack graph builder
- ranking
- structured artifacts

### Phase 3: Experience reuse

Build:

- prior run retrieval
- failure pattern library
- payload library
- strategy distillation

### Phase 4: Dataset export and model improvement

Build:

- SFT export
- correction dataset export
- evaluator datasets
- optional fine-tuning pipeline

## 17. Hermes Agent: How It Evolves Its Capabilities

Hermes does not appear to rely on a single magical "self-evolution loop" inside the live runtime. Its capability growth is a layered system.

### 17.1 Persistent memory

Hermes keeps bounded curated memory across sessions using local memory files and optional external memory providers. It injects memory into the prompt at session start and can update memory through tools.

This is one form of capability improvement:

- remembering what worked
- remembering user/project/environment facts
- carrying lessons across sessions

Source:

- [Hermes Persistent Memory](https://hermes-agent.nousresearch.com/docs/user-guide/features/memory/)
- [Hermes Memory Providers](https://hermes-agent.nousresearch.com/docs/user-guide/features/memory-providers)

### 17.2 Skills and progressive disclosure

Hermes uses a skills system and context-file loading, which lets it load task-relevant knowledge only when needed instead of always paying the full context cost.

This improves practical capability without retraining the model.

Source:

- [Hermes Features Overview](https://hermes-agent.nousresearch.com/docs/user-guide/features/overview)

### 17.3 Trajectory capture

Hermes can save trajectories explicitly for:

- SFT data generation
- debugging
- benchmark artifact capture
- post-processing and compression

This is a direct bridge from runtime behavior to training/evaluation data.

Source:

- [Hermes Trajectories & Training Format](https://hermes-agent.nousresearch.com/docs/developer-guide/trajectory-format/)

### 17.4 Environment + benchmark + RL integration

Hermes has an environment framework that connects to Nous' Atropos RL framework.

That enables:

- benchmarks
- data generation
- RL training on multi-turn agentic tasks

So capability evolution in Hermes is not just "the agent improves itself online". It is:

- memory reuse
- skill reuse
- trajectory export
- benchmark/eval loops
- optional RL/data-generation workflows through environments and Atropos

Sources:

- [Hermes Environments, Benchmarks & Data Generation](https://hermes-agent.nousresearch.com/docs/developer-guide/environments/)
- [Nous Atropos](https://github.com/NousResearch/atropos)

### 17.5 Practical interpretation

For your use case, the relevant takeaway is:

- use online memory/retrieval to get immediate gains
- capture trajectories in a normalized training-oriented format
- later connect the harness to evaluation and training pipelines

That is a practical evolution path. It is better than trying to make the live runtime "self-improve" in an uncontrolled way.

## 17.6 Hermes suitability for this project

Hermes appears to satisfy a large portion of the infrastructure requirements:

- low-level agent loop
- tool execution
- context management
- session history
- memory
- skills
- trajectory capture/export
- environment/benchmark/data-generation support

So Hermes is a credible runtime substrate.

However, Hermes does not by itself define the core security-testing protocol you need:

- `TestTask`
- `TargetProfile`
- `AttackPathGraph`
- path prioritization
- independent verifier
- security evidence model
- report model
- security knowledge layer

Therefore:

- Hermes can be used as the runtime foundation
- your system still needs an outer security-testing harness above Hermes

In practical terms:

- reuse Hermes internals where possible
- avoid rewriting the low-level agent/tool loop early
- build your own outer orchestrator and security data model

## 18. Final Recommendation

Build your own security-testing harness protocol on top of an existing agent runtime.

Own these layers:

- task model
- attack graph
- ranking
- verifier
- evidence
- trace schema
- report
- knowledge distillation
- dataset export

Reuse these layers:

- low-level agent tool loop
- context handling substrate
- subagent runtime
- HITL primitives
- durable execution

This keeps the system practical while preserving the parts that actually matter for long-term security testing and data accumulation.

## 19. Final Clarified Goal

After the discussion, the intended system can be stated precisely:

This project should become an **end-to-end automated harness for agent security testing**.

Input:

- an agent target
- available materials: code, docs, prompts, config, behavior observations
- test constraints and success criteria

Output:

- target profile
- attack-path graph
- prioritized paths
- execution traces
- evidence artifacts
- path verdicts
- final report
- reusable knowledge entries
- dataset-ready conversation and tool traces

This is the core product goal.
