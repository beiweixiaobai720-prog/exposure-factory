# Inside the factory

The most useful decision was to give the reviewer its own reproduction path. A green public suite did not catch a cached summary that could conceal an overdue deployment.

## Recreate the three seats

1. Use Band Desktop with three distinct coding-agent identities. Set each up with a separate Pi ACP session and its [standing instructions](mandates/). The coordinator owns sequencing and hands off a complete task. The implementer alone writes service code and commits it. The reviewer reads the committed tree and runs independent probes outside it.
2. Supply the harness with the official kickoff checkout, Docker and a Linux environment. Our Windows host used Ubuntu under WSL with Docker. Keep a separate result repository, per-seat scratch directories and unique check outputs. Keep credentials outside the repository. Use the provider and model assignments in the mandates. The coordinator started on Qwen4 35B A3B and the other two seats used Qwen4 Max through Bailian. All three switched to GLM-5.4 through Zhipu during stage 3.
3. Start with an empty result repository and fresh rooms. Dispatch one stage at a time. Give the lead the spec location, workspace and delivery contract. The lead checks the previous SHA before opening the next spec. Use explicit mentions in Band to hand over the task and the exact commit. The reviewer should independently run earlier suites, adversarial service tests and container restart checks. Return a failing input and expected result to the room on rejection.
4. Freeze each stage after review. Carry the service forward to a new folder. Preserve the commits and save a full download per room. The four supplied JSON files are unedited Band console downloads. The current exporter omits task events present in the CLI. All 372 text messages matched the paginated records.

## A failure the team caught

Room 3, reviewer message `91374f3e`, rejected `2d2e4e5`. With a severity-90 advisory due on day 7, a day-0 scan showed risk 270. A release advanced the clock to day 8 without changing the deployment. The summary still returned day 0 and zero overdue. It should have returned day 8, one overdue and risk 1,350.

The implementer repaired invalidation on day advances, reduced latency and corrected the container verification flow in `95d4517` (room 3, `8a96481a`). The coordinator requested re-review in `e9c0e67b`. The repaired baseline passed in room 4, `79fe0a9c`. In a later demonstration on the final service, rescanning the fixed version brought risk back to zero.

For stage 4, follow implementer `01930bae`, coordinator `731a6c42` and reviewer `f47785fd` in room 4. The independent run reproduced both policies' losses and request counts on 20 regular and 8 large quarters. Aggregate loss fell 20.49% and 20.70% versus the starting policy respectively. Imported legacy responses can reorder JSON keys while preserving their values. The six probe totals that could be independently added up give 828 checks. The reviewer's larger summary count could not be reconciled.

## Interruptions and human involvement

Each room began with one dispatch. Rooms 1 and 2 had no additional user text. Room 3 had two additional user messages during billing failover. Room 4 had five further user messages to resume interrupted work or review. Operators also restarted runtime components after outages. The last review was returned directly to the owner. The room history includes these interventions. This run does not meet a literal one-input-per-stage description. We leave the autonomy assessment to the organizers.

External assistance monitored quotas, restored runtime availability, checked copies, assembled evidence and prepared submission documentation and media. No service stage was edited during packaging. The original eight commits are preserved.

## Model use and elapsed time

| Room | Backend | Input | Cached reads | Output | Estimated USD |
|---|---|---:|---:|---:|---:|
| 1 | Qwen | 556,797 | 61,393,408 | 214,934 | 4.4034 |
| 2 | Qwen | 614,395 | 18,477,824 | 201,814 | 2.4349 |
| 3 | Qwen | 921,798 | 64,849,920 | 438,262 | 7.2112 |
| 3 | GLM | 242,830 | 7,550,016 | 86,483 | Subscription |
| 4 | GLM | 1,675,325 | 76,819,520 | 655,625 | Subscription |

The Qwen estimates sum to USD 14.0495, before any credits. These are estimates from per-room usage records. GLM figures count Pi assistant responses with reported usage tied to the room ID, including the final review. No invoice is available to allocate subscription cost. Cached reads are shown separately. The official usage collector covers Claude Code and Codex. Against the Pi seat directories it reported zero supported sessions in [usage.json](usage.json). The table supplies the Pi accounting.

First to last agent text by room was about 1 h 25 min, 1 h 27 min, 21 h 38 min and 81 h 54 min, including pauses. These are elapsed collaboration spans, not GPU time. Provider availability dominated the last two stages. A future run should test recovery before dispatch and report a blocker without requiring a user prompt.
