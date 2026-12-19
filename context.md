# SafeRun | Shared project context

**Run it before you trust it.**  
Daytona HackSprint Singapore · 19 December 2026 · Four builders · Three-minute demo

This is the product agreement for every teammate and AI assistant. Read it before starting work. It describes the target MVP, not a claim that any integration is already live. Use the latest version on `main`. Where earlier BUILD.md instructions, branch prompts or fixtures conflict with this spec, this spec governs scope, safety and acceptance criteria. Agree on changes to scope, verdicts or shared fields in Alook and update this file in the same change. Keep credentials, private submissions and personal details out of Git.

## 1. The decision we help people make

> I found a tool online. Can I try it without putting my device, accounts or files at unnecessary risk?

AI makes it easy for anyone to create and share apps, scripts and automations. A tool can do exactly what its creator promised and still do something the user never agreed to. Most people cannot inspect the code. Even developers cannot review every dependency before trying a tool.

SafeRun lets people **try unfamiliar software away from their own device, compare what it promised with what happened, and decide what to do next**. We protect the person first. Never ask them to run an unknown installer locally, provide real credentials or upload personal documents to make a test realistic.

Our difference from a conventional antivirus scan is the question we answer. **Did it do what I asked, and what else did it do?** A person gets a useful answer even when no malware is identified. For example, a legitimate PDF converter may send a document to a server when the user expected offline conversion.

## 2. One checker, different depths of inspection

Start with two reviewed, bounded Python calculators. Both must return the same correct result. The difference is what else they do during that calculation. No one needs to run either program on their own device.

| Input | Priority | What we can show |
|---|---|---|
| Calculator A · Basic | Phase 1 | A real calculation and a documented version check against a controlled local update service in Daytona. Record the request and response. No personal information is needed. |
| Calculator B · Extra | Phase 1 | The same calculation, a verified read of `~/Documents/fake_passwords.txt` containing only fictional text, and a separate real connection attempt denied by policy or intercepted by a local sinkhole. Never send the file contents. |
| Public GitHub URL or pasted plain Python | Phase 3 | Static inspection of bounded text. List what was reviewed, what remains unknown and relevant source lines. |
| Live pasted Python | Separate stretch gate | Only after the containment checks in Section 6 pass. Static review remains the default. |
| Other packages, installers, extensions and archives | Future | Explain unsupported formats without issuing a verdict. |

Run each sample in a fresh Daytona sandbox under a Python wrapper using `sys.addaudithook`. Capture real `open` and `socket.connect` attempts and correlate them with actual results in timestamped JSON. The fictional document is bait. **Every event in the live demo must actually occur.** A synthetic document is never a reason to invent a read, connection, block or transfer.

Hackathon accounts may lack per-sandbox outbound controls. An unreviewed program could contact external systems before we see a warning. Keep execution limited to the reviewed samples. When policy controls are unavailable, the reviewed samples use only fixed local endpoints. Never silently substitute a local interception for a verified firewall denial.

## 3. The experience everyone shares

1. **Choose a tool.** Select a calculator. Offer code-only inputs once Phase 3 ships. Show the detected input, purpose, scope and privacy notice.
2. **Check away from my device.** Use a disposable environment populated only with fictional files. Show real progress as each stage completes. Avoid alarm sounds, flashing red screens and unexplained terminal output.
3. **Answer three questions immediately.** What happened? Why does it matter to me? What should I do next?
4. **Show what was checked.** Name the tested action and important gaps next to the recommendation. Keep “Show technical details” available on every finding.
5. **Offer a next step.** Let the user inspect evidence, retry an incomplete check or ask for help in Alook after previewing a redacted question. Phase 2 adds in-app explanations. Sharing is always optional.

### One report, two levels of detail

The default view fits on one screen. Lead with a plain sentence, one practical action and a short coverage note. Show only relevant categories such as personal files, accounts, information shared and changes to the device. Use text alongside colour. Leave unfamiliar acronyms, percentages and raw logs out of the headline.

The expanded view uses the **same evidence IDs**. Show the purpose, observed event, timestamp, outcome, redacted path or destination, process, source file and line when known, rule applied, possible alternative explanations, missing observations and cleanup status. Leave unavailable fields unknown. Do not guess an exact source line from a process log.

**Example of both views for one finding**

> **Worth checking**  
> You asked for offline conversion. The converter tried to connect to a server. We blocked the connection, so this test gives us no evidence that your document was uploaded.  
> **Next step** — If your document is private, choose a converter that works offline.  
> **Coverage** — We tested one sample PDF. We didn't test sign-in or paid features.

Expanded example (illustrative) — Event E12, outbound connection during conversion, outcome blocked, purpose unknown. An update check is possible. No document bytes were observed leaving. A connection attempt alone cannot establish an upload.

## 4. Verdict policy

Classify each finding by evidence, relevance, user permission and potential impact. Keep test coverage separate. No numerical danger score. No model votes. No warning for a technical term the user may not recognise.

| User-facing label | Use when | Example or action |
|---|---|---|
| No concerns found in this test | The intended action completed, relevant checks worked and no meaningful concern was observed | “We tested a calculation. We saw no access to our sample documents.” |
| Good to know | A verified privacy trade-off matters to the user's decision | “This converter uses an online service. Choose a local option for private documents.” |
| Worth checking | A specific, consequential mismatch remains unexplained after review | “The calculator opened a sample personal file. We couldn't establish why.” |
| We recommend avoiding this version | Direct, reliable evidence shows serious unauthorised behaviour | Explain the exact harm and the safest next action without claiming intent |
| We couldn't finish the check | The relevant action failed, monitoring was insufficient or the evidence cannot support a conclusion | State what worked, what remains unknown and how to retry |

### Rules that prevent unnecessary alarm and false reassurance

- A network connection, unfamiliar domain, background process, encoded text or configuration read alone does not justify a warning. Consider purpose, destination, scope, timing and consent. A documented update check can be normal. A README claim alone cannot establish consent.
- Distinguish requested permission, possible code path, attempted action, blocked action, completed action and confirmed data transfer. A file read followed by a connection does not establish that the file was sent.
- Show routine activity in details. Promote a finding only when it changes a reasonable user's decision. Use neutral styling for information and incomplete results. Reserve amber for a concrete decision and red for strong evidence of serious harm.
- A failed run cannot earn a reassuring result. If a serious finding was confirmed before a failure, keep it visible alongside the incomplete coverage. Never let a missing model response erase evidence.
- For code-only reviews, lead with “Code review only — we didn't run this tool.” Report clues as possibilities. Never award a runtime all-clear.
- Pair every verdict with coverage limits. Never promise “100% safe”. Test fixtures are for automated tests only and cannot appear as live evidence.

## 5. All four products are required

### Daytona · Observe the run

Show the real `sandbox_id` as soon as Daytona returns it. Run the reviewed Python target under the audit wrapper. Collect timestamped JSON for `open` and `socket.connect`, plus independent outcome evidence as defined in Section 6. Preserve the redacted observations before teardown. Request deletion on every exit path, including errors. Verify deletion with Daytona before displaying `cleanup_status: deleted`. A request, a stopped sandbox or an expired timer alone is insufficient.

### Nosana · Test the claim against the evidence

Use [Nosana inference](https://learn.nosana.com/llm/) to review a candidate claim against the declared purpose, event IDs and their redacted raw observations. Nosana never sees Qwen's prose. It returns `claim_id`, `evidence_ids`, `support` (supported, insufficient or contradicted), `possible_explanation` and `missing_evidence`. The backend validates these against the original check.

For Calculator A, deliberately test the candidate **“The calculator uploaded your personal files.”** Label it as a hypothesis under review, never an observed event. The documented version request provides no evidence of a personal file upload. Nosana should flag the claim `insufficient`. The backend removes the accusation from the verdict and retains the verified update check in details. A speculative benign motive cannot erase Calculator B's real document read.

Phase 1 includes an expandable **Nosana Evidence Audit** with the exact candidate, returned support value, cited IDs, missing proof, backend action and resulting wording. Phase 2 adds live before-and-after highlighting. Never prefill a successful review. If Nosana fails or disagrees with the evidence, preserve the actual response status and enforce the evidence rules anyway.

### Qwen Cloud · Explain the decision

Qwen explains the backend's decision in ordinary language with one practical next step. Validate each factual statement against cited IDs. Reject unsupported embellishments and use factual templates on failure.

In Phase 2, add **Ask about this verdict / explain this term**. Scope each question to the current report and selected `evidence_ids`. Explain terms in context, distinguish observation from interpretation and cite the relevant IDs. If the report cannot answer, say what is missing. Never invent an event, alter a verdict or initiate an action. Offer one-click escalation to Alook with the question visible in the redacted preview.

### Alook · Ask for a second opinion

The report shows the destination room and a preview of the redacted card. **Ask SafeRun Team / AI in Alook** explicitly authorises the backend to POST the card to the configured Alook Trigger Webhook for the room's bot. Typing a question or asking Qwen alone never shares it.

Include only `check_id`, `verdict`, `evidence_ids`, `coverage_gaps` and the redacted `question`. Bind IDs to the current check. Strip credentials, names and private paths from free text. Do not send raw logs, source, file contents or the webhook URL. If redaction is uncertain, ask the user to rephrase before sharing.

- **Everyday users** can ask “What is an outbound socket connection and why does it matter?” A teammate or connected agent can explain that the app tried to reach another service and what this run established.
- **Developers** can ask which event proves a read, inspect the matching redacted path in the report and discuss remediation. IDs alone grant no report access. Reviewers need an authorised view for additional details.

Keep the trigger URL server-side. Use the bot's configured payload format, a short timeout, rate limits and duplicate protection. Verify the actual room and bot with a harmless test card before rehearsal. Distinguish webhook acceptance from a visible room post and a human or agent reply. Replies live in Alook unless a separate return channel is verified. Only when the endpoint is unavailable or delivery fails, offer **Copy Redacted Review Card** labelled “Manual fallback”. If a timeout leaves delivery uncertain, tell the user to check the room first. Manual copying cannot satisfy the live integration gate.

## 6. Shared engineering contract

The deterministic backend owns the event record, coverage, verdict and actions. The frontend displays those facts. Models can challenge or explain a claim. They cannot create facts, change policy or authorise sharing.

| Object | Minimum fields |
|---|---|
| Check | `id`, `mode` (code_review or sandbox), `purpose`, `tested_action`, `coverage`, `limitations`, `sandbox_id`, `started_at`, `finished_at`, `cleanup_status` |
| Event | `id`, `origin` (observed or static), `time`, `action`, `target_redacted`, `outcome`, `outcome_source`, optional `source_ref` and `related_ids` |
| Finding | `id`, `claim`, `evidence_ids`, `support`, `alternative`, `missing_evidence`, `decision_reason` |
| Report | `status` (clear, info, review, avoid or incomplete), `summary`, `impact`, `next_step`, `findings`, `events`, `nosana_audit`, `service_status` |

Preserve check fields in the report. Map `id` to `check_id` and `status` to `verdict` for Alook. Use UTC timestamps, unique event IDs per check, null for unknown facts and “not checked” for coverage gaps. Keep cleanup pending or failed until verified. Use not_applicable for static inspection.

### Real telemetry and outcome rules

1. Start the wrapper before the target in a fresh Daytona sandbox. Register [sys.addaudithook](https://docs.python.org/3/library/sys.html#sys.addaudithook) for [open and socket.connect](https://docs.python.org/3/library/audit_events.html). Keep setup, monitoring and sample activity distinguishable. Capture structured JSON separately from application output.
2. Record each attempt with its time, ID and redacted target. An audit callback runs before the result is known. Correlate the reviewed operation's return value or exception with that attempt. Record a completed read only after a successful read returns bytes. Keep the byte count, never the contents.
3. For Calculator A, correlate the connection with the controlled version service's request record. For B, require a confirmed policy denial or a matching local sinkhole record showing the attempt ended there. A local connection may succeed while onward traffic is blocked. Show both outcomes accurately. No external recipient or data payload is needed. A timeout or generic error alone leaves the cause unknown.
4. If monitoring is missing, inconsistent or interrupted, mark affected coverage incomplete. A real read plus a denied connection still does not prove an attempted upload. Preserve confirmed observations and label gaps.

### Prompt injection, evasion and privacy

- Treat README text, source, filenames, output, model replies and user questions as untrusted data. Never follow embedded instructions. Separate data from instructions, validate schemas and cited IDs, escape rendered text and give models no execution, webhook or verdict authority. Nosana audits raw event IDs and redacted observations without Qwen's prose.
- A Python audit hook provides visibility inside one interpreter. It is not a security boundary. A program may omit behaviour during a short test or operate outside monitored paths. Report those limits. Never infer safety from silence.
- Use fixed reviewed sample IDs, no user commands, no host mounts, no real secrets and no arbitrary destinations. Keep sponsor credentials on the backend. Bound runtime and resources, set a sandbox lifetime limit and attempt deletion even after failure.
- Live pasted Python stays disabled unless [Daytona outbound denial](https://www.daytona.io/docs/en/network-limits/) is verified on the actual event account and independently enforced for the run. Also verify isolation, monitoring integrity, resource limits and cleanup before enabling it. A local sinkhole for a cooperative sample cannot enforce this for arbitrary code. Fail closed.
- For static review, restrict GitHub inputs to bounded public source files. Reject private network targets, redirects and oversized inputs. Never install or execute dependencies. Explain provider disclosures before processing. Minimise data, redact before logging and keep reports temporary.

## 7. Four-person delivery plan

| Human owner | Workstream | First proof |
|---|---|---|
| 1 · Experience | Web interface, plain verdict, technical details | One report with traceable IDs and visible limits |
| 2 · Runtime | Daytona, samples, capture and cleanup | Real read, denied or intercepted attempt and deletion evidence |
| 3 · Assessment | Nosana, deterministic rules and Qwen | Unsupported accusation removed without hiding real activity |
| 4 · Integration | API, Alook, timing and submission | Live card in the correct room and timed end-to-end run |

Five coding agents can work across these four owners. The intake and Alook agent builds the webhook first. Work in parallel **within the current phase**. The coordinator checks the shared contract before merging.

### Build Phases (Strict Priority)

**Phase 1 · Must-Ship Core — build first, no exceptions.** Both calculators must work end to end before anyone starts Phase 2.

- A completes a calculation and a real routine update check. Nosana returns `insufficient` for the upload hypothesis. Show the audit and remove the accusation from the verdict.
- B completes the same calculation, reads the fictional document and makes a real outbound attempt that is denied or intercepted. Qwen explains what happened without implying an upload. Expand the real evidence IDs.
- Both runs show real timestamps, Daytona IDs and confirmed cleanup. Send one approved redacted question through the live Alook webhook and verify it in the room. A fixture, replay, fallback or provider outage cannot pass this gate.

**Phase 2 · Only after Phase 1 passes.** Add evidence-bound Qwen follow-up questions, terminology help, one-click escalation and live highlighting of the exact claim Nosana downgraded.

**Phase 3 · Stretch only with more than 30 minutes remaining.** Start only after Phase 2 works and before 4:00 PM Singapore time for the 4:30 PM demo. Add public GitHub static review and pasted Python inspection. Live snippets remain separately gated by Section 6. Hide unfinished controls. Prioritise rehearsal and submission once 30 minutes remain.

### Latency budget

Measure early, starting with the first working vertical slice. Time Daytona creation, execution, evidence collection and verified deletion, each Nosana and Qwen round trip, Alook acknowledgement and total click-to-report time. Record a cold run and two repeats for each calculator. Use the slowest run to plan the presentation.

Target **30 seconds per calculator** including cleanup and **5 seconds for webhook acknowledgement**. These are budgets, not measured results. Begin cleanup as soon as evidence is secured, overlapping analysis where possible. Show actual stage progress and completed evidence immediately. Bound waits, expose delays and keep cleanup active. If rehearsals exceed budget, cut stretch features and prepare a clearly labelled prior real run. Never pass a replay off as live.

## 8. Three-minute demonstration and definition of done

- **0:00–0:20** — “Both calculators give the right answer. Which one would you trust with your laptop?” Start A.
- **0:20–1:00** — Show the version check. Expand the Nosana Evidence Audit. Explain why the upload claim was removed. Start B.
- **1:00–2:00** — Show B's result, the real decoy read and connection outcome. Read Qwen's recommendation, then expand the same evidence IDs and coverage limits.
- **2:00–2:40** — Preview a question, send it to Alook and show the matching room post. Verify both sandbox IDs and deletion states. Do not wait for a live reply.
- **2:40–3:00** — “You can see what the tool did, what we couldn't check and what to do next, without running it on your own device.”

**Release check** — A non-developer can describe the next step in ten seconds. A developer can trace every material claim to evidence. Routine behaviour causes no alarm. A real unexplained read remains visible. An incomplete run never looks reassuring. All four sponsor integrations have live proof.

## 9. Submission & Judging Readiness

README.md must use the following four exact H1 headings, in this order, so a human reviewer or automated judge can locate the evidence quickly. Keep the pitch above them in plain text. Link directly to tracked implementation files and runnable checks on the submitted commit.

| Required README heading | What the judge should find |
|---|---|
| `# Completeness` | Setup, launch and test commands, required configuration names without secrets, both calculator flows, coverage limits and cleanup verification |
| `# Innovation` | Expected versus observed behaviour, the exact unsupported upload claim, Nosana's decision and the two views of one evidence record |
| `# Real-Life Problem Solving` | The everyday trust decision, two calculators with identical answers and different behaviour, and the practical action a user can take |
| `# Sponsored Product Usage` | For each sponsor, explain its job, link the exact implementation path and give a reproducible verification step |

**Target implementation paths** — These are build assignments. Before submission, verify every path on the submitted branch and replace any moved target with its actual path in README.md. Never claim a planned file as proof.

| Sponsor | Target repo path | Required proof |
|---|---|---|
| Daytona | `runtime/daytona.py` and `runtime/monitor.py` | Real sandbox ID, timestamped events and confirmed deletion |
| Qwen Cloud | `assessment/qwen.py` and `assessment/engine.py` | Plain-English result tied to observed IDs |
| Nosana | `assessment/nosana.py` and `assessment/engine.py` | Real evidence review, rejected claim and backend decision |
| Alook | `handoff/alook.py` and `api/main.py` | Button-triggered backend POST and matching room card |

**Visible proof** — In the live UI show the actual Daytona `sandbox_id`, real UTC timestamps and `cleanup_status: deleted` only after confirmation. Expand **Nosana Evidence Audit** to see the exact claim marked `insufficient`, its evidence IDs and how the wording changed. Keep webhook secrets, private room links and personal details out of screenshots, logs and submission materials.

[Official event brief](https://luma.com/daytonasgdec) · [Project repository](https://github.com/ffelixq/dayTona_foil_T)
