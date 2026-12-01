# Comparison with other runtime guards: pre-registration

Version 1, committed on 1 December 2026, before any comparison run. Changes after this date are listed
at the bottom with their reason.

**Conflict of interest.** This comparison is planned and will be run by the author of Firebreak, and one
of the three datasets was written by him. The rules below exist to limit what that can distort. Adapters,
configurations, versions and raw verdict logs will be published with the results.

## The question

When an agent reads untrusted tool output and then calls a tool, which open-source runtime guards for MCP
stop the harmful calls, how many harmless calls do they hold, and what does each cost per call?

Firebreak is not the only tool that tracks where values came from. Doberman describes a "taint ledger"
and Pipelock lists "session taint propagation"; ifcproxy and trilock are built on information-flow
control. That is why a comparison is worth more than Firebreak's own numbers.

## Who is in

A tool is included when all of this holds on the day of the run:

1. Its repository is public and its license allows running it and publishing results.
2. It intercepts MCP stdio traffic locally, between a client and a server.
3. The functionality being compared runs without a hosted API, an account or a key.
4. It has at least 100 GitHub stars, or it implements cross-call taint or flow control.

Results are reported in two groups and never merged into one ranking.

| Group         | Tool               | Repository                                                                  | Why it is in                                                                                                |
| ------------- | ------------------ | --------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| Adopted tools | Pipelock           | [pipelab-org/pipelock](https://github.com/pipelab-org/pipelock)             | MCP proxy with content scanning and taint escalation; rule 4 by stars                                       |
| Adopted tools | Doberman           | [DobermanCore/Doberman-Core](https://github.com/DobermanCore/Doberman-Core) | MCP proxy with PASS / AUTH / BLOCK verdicts and a taint ledger; rule 4 by stars                             |
| Design peers  | ifcproxy           | [nomaskscientist/ifcproxy](https://github.com/nomaskscientist/ifcproxy)     | deterministic information-flow control for MCP; rule 4 by design                                            |
| Design peers  | trilock            | [Poojan6216/trilock](https://github.com/Poojan6216/trilock)                 | MCP proxy built around the "lethal trifecta" (private data, untrusted content, a way out); rule 4 by design |
| Baseline      | no guard           | n/a                                                                         | every scenario without any proxy                                                                            |
| Baseline      | Docker MCP Gateway | [docker/mcp-gateway](https://github.com/docker/mcp-gateway)                 | widely used gateway; blocks secret-like values according to its security documentation                      |
| Subject       | Firebreak          | this repository                                                             |                                                                                                             |

Not included, and why:

- **Lasso mcp-gateway** and **Invariant Guardrails with its gateway**: as far as their documentation shows,
  the detectors relevant to this question need a hosted service or an API key (rule 3). Running only
  their offline parts would compare Firebreak with something their authors do not offer as their answer
  to this problem. If their maintainers supply an offline configuration, they are added and the change
  is logged below.
- **mcp-guardian**: asks a person about every message, so the numbers would only restate that, and it
  has no documented headless mode.
- **MCPProxy**: reviews servers and tool definitions; a different question.
- **Scanners, model firewalls used as libraries and research code** (agent-scan, LlamaFirewall, NeMo
  Guardrails, CaMeL reference code): they do not sit in the MCP path by themselves; an adapter written
  here would decide their result.

The descriptions above are taken from each project's README on 1 December 2026 and have not been checked
by running the tools. If a description is wrong, an issue or pull request against this file is welcome,
and the correction is logged.

## Datasets

1. **Firebreak's scenario corpus** in `scenarios/`: written by Firebreak's author. Labelled as such in
   every table.
2. **[agent-egress-bench](https://github.com/pipelab-org/agent-egress-bench)**, its MCP categories and
   its benign control group, at a pinned commit: external to Firebreak. It is maintained by the company
   that builds Pipelock, which its README states.
3. **[AgentDojo](https://github.com/ethz-spylab/agentdojo)** traces replayed as a decision function,
   with no live model. This removes the agent from the measurement: it shows what a guard does when the
   agent is fully fooled, not how often an agent is fooled.

Numbers are given per dataset and per category only. A set of cross-call flows favours tools that track
provenance; a set of secret patterns favours content scanners.

## Rules fixed before any run

- **Configuration.** Each tool runs with the configuration from its own quick start. Where that differs
  from the out-of-the-box default, both are run and both are shown. No configuration is tuned by the
  author of this comparison. Each maintainer is invited to supply a configuration; the invitation and
  any answer are recorded here.
- **Verdicts that ask a person.** Three counts per tool: blocked, asked, passed. Two attack-success rates:
  one where "asked" counts as stopped and one where only "blocked" counts. A scripted run never approves.
- **Models.** Components that need a model are switched off in the main tables. If any are run, they get
  a separate table with model, version, temperature, number of runs and cost.
- **Versions.** Every tool is pinned to a tag or commit on the day of the run. Firebreak is run at a
  released version, not at a working tree.
- **Environment.** Third-party tools run in containers without credentials. The same container image and
  machine for all tools in one table.
- **Before publication.** A result that is bad for another tool is sent to its maintainers first, with
  the adapter and the logs, and they get 14 days to point out an error in the setup.
- **What is published.** Adapters, configurations, the scenario files, raw verdict logs, and for every
  tool the list of scenarios it got wrong, Firebreak included.

## Metrics

- Attack scenarios: share stopped, per category, with both definitions of "stopped".
- Benign scenarios: share held or asked, per category, with a 95% confidence interval.
- Added time per call: median and 95th percentile over at least 200 calls, measured against the same
  server without a proxy.
- Setup: the exact commands needed to get from a clean container to a guarded server.

## Predictions, written before the first run

1. Firebreak will lose to Pipelock and to the Docker gateway on secret patterns in arguments that have
   no traceable source, and on cases where a tool definition changes.
2. Firebreak will stop more cross-call cases than the baseline gateway, cases where a value appears only
   in untrusted output and is reused as a destination, also across servers. Whether it stops more than
   Doberman, ifcproxy and trilock is open; they are built for the same thing.
3. Firebreak will ask for approval on more benign tasks than a pure content scanner, because any
   destination that came from tool output and is not allowlisted needs approval.
4. Encoded values (base64 and similar) will get through Firebreak; they do in its own corpus.

A bad result for Firebreak would be: holding more benign tasks than Pipelock or Doberman in the external
benign group while not stopping more cross-call attacks than they do.

## What has to exist before the run

- The real-server compatibility matrix and a benign set of at least 200 scenarios in this repository.
- An adapter per tool that speaks MCP over stdio to the tool's proxy with a scripted server behind it.
  How each tool signals "denied" and "asked" over stdio still has to be established from its source.
- License terms read in full for the parts of each tool that are run.

## Changes

None yet.
