/* SafeRun — Phase 1 Browser Application
 * Plain ES2020 browser JavaScript, zero build step.
 * Follows frozen Phase 1 API contracts in BUILD.md and trust policy in context.md.
 * Security: All API/untrusted strings are rendered via textContent (never innerHTML).
 */
(function () {
  "use strict";

  const POLL_INTERVAL_MS = 1000;
  const POLL_FETCH_TIMEOUT_MS = 10000;
  const SEND_FETCH_TIMEOUT_MS = 12000;
  const PREVIEW_DEBOUNCE_MS = 300;
  const MAX_TRANSIENT_POLL_ERRORS = 3;

  const SAMPLE_LABELS = {
    basic: "Calculator A \u00b7 Basic",
    extra: "Calculator B \u00b7 Extra",
  };

  const STAGE_ORDER = ["queued", "collecting", "assessing", "complete"];

  const STAGE_LABELS = {
    queued: "Queued",
    collecting: "Collecting runtime evidence",
    assessing: "Reviewing & explaining",
    complete: "Complete",
    failed: "Failed",
  };

  const VERDICT_META = {
    clear: {
      label: "No concerns found in this test",
      icon: "check",
    },
    info: {
      label: "Good to know",
      icon: "info",
    },
    review: {
      label: "Worth checking",
      icon: "alert",
    },
    avoid: {
      label: "We recommend avoiding this version",
      icon: "stop",
    },
    incomplete: {
      label: "We couldn\u2019t finish the check",
      icon: "incomplete",
    },
  };

  const CLEANUP_LABELS = {
    deleted: "Deleted (verified)",
    pending: "Pending verification",
    failed: "Cleanup verification failed",
    not_applicable: "Not applicable",
  };

  const SERVICE_DISPLAY_NAMES = {
    daytona: "Daytona",
    nosana: "Nosana",
    qwen: "Qwen Cloud",
    alook: "Alook",
  };

  const EXPLANATION_PROVIDER_LABELS = {
    qwen: "Qwen Cloud (qwen)",
    nosana: "Nosana (nosana)",
    template: "Factual template (template)",
  };

  const ACTION_LABELS = {
    removed: "Removed from verdict",
    downgraded: "Downgraded in verdict",
    retained: "Retained with evidence",
  };

  // DOM References
  const el = {
    heroIntro: document.querySelector(".hero-intro"),
    healthIndicator: document.getElementById("health-indicator"),
    healthText: document.getElementById("health-text"),

    scannerSection: document.getElementById("scanner-section"),
    scanForm: document.getElementById("scan-form"),
    purposeInput: document.getElementById("purpose-input"),
    purposeCounter: document.getElementById("purpose-counter"),
    consentCheckbox: document.getElementById("consent-checkbox"),
    consentHint: document.getElementById("consent-hint"),
    runScanBtn: document.getElementById("run-scan-btn"),
    formError: document.getElementById("form-error"),

    analysisSection: document.getElementById("analysis-section"),
    analysisSampleLabel: document.getElementById("analysis-sample-label"),
    analysisHeading: document.getElementById("analysis-heading"),
    analysisElapsed: document.getElementById("analysis-elapsed"),
    analysisCheckId: document.getElementById("analysis-check-id"),
    containmentStage: document.getElementById("containment-stage"),
    analysisSandboxId: document.getElementById("analysis-sandbox-id"),
    analysisStageText: document.getElementById("analysis-stage-text"),
    analysisStartedAt: document.getElementById("analysis-started-at"),
    stageList: document.getElementById("stage-list"),
    analysisError: document.getElementById("analysis-error"),
    analysisErrorTitle: document.getElementById("analysis-error-title"),
    analysisErrorMessage: document.getElementById("analysis-error-message"),
    retryCheckBtn: document.getElementById("retry-check-btn"),
    cancelCheckBtn: document.getElementById("cancel-check-btn"),

    reportSection: document.getElementById("report-section"),
    verdictBanner: document.getElementById("verdict-banner"),
    reportSampleMeta: document.getElementById("report-sample-meta"),
    verdictIcon: document.getElementById("verdict-icon"),
    verdictLabel: document.getElementById("verdict-label"),
    calcResultText: document.getElementById("calc-result-text"),
    newCheckBtn: document.getElementById("new-check-btn"),
    reportSummary: document.getElementById("report-summary"),
    reportImpact: document.getElementById("report-impact"),
    reportNextStep: document.getElementById("report-next-step"),
    findingsContainer: document.getElementById("findings-container"),
    findingsSummaryList: document.getElementById("findings-summary-list"),
    coverageList: document.getElementById("coverage-list"),
    limitationsList: document.getElementById("limitations-list"),

    proofSandboxId: document.getElementById("proof-sandbox-id"),
    proofCleanupStatus: document.getElementById("proof-cleanup-status"),
    proofTimestamps: document.getElementById("proof-timestamps"),
    proofServices: document.getElementById("proof-services"),

    technicalDetails: document.getElementById("technical-details"),
    eventsCountBadge: document.getElementById("events-count-badge"),
    eventsContainer: document.getElementById("events-container"),
    findingsDetailBlock: document.getElementById("findings-detail-block"),
    findingsDetailList: document.getElementById("findings-detail-list"),
    runMetadataGrid: document.getElementById("run-metadata-grid"),

    nosanaDetails: document.getElementById("nosana-details"),
    nosanaBadge: document.getElementById("nosana-badge"),
    nosanaAuditBody: document.getElementById("nosana-audit-body"),

    alookSection: document.getElementById("alook-section"),
    alookAvailabilityPill: document.getElementById("alook-availability-pill"),
    alookQuestion: document.getElementById("alook-question"),
    alookCharCount: document.getElementById("alook-char-count"),
    alookEvidencePicker: document.getElementById("alook-evidence-picker"),
    alookEvidenceChips: document.getElementById("alook-evidence-chips"),
    alookPreviewStatus: document.getElementById("alook-preview-status"),
    alookPreviewError: document.getElementById("alook-preview-error"),
    alookPreviewCard: document.getElementById("alook-preview-card"),
    previewCheckId: document.getElementById("preview-check-id"),
    previewVerdict: document.getElementById("preview-verdict"),
    previewEvidenceIds: document.getElementById("preview-evidence-ids"),
    previewCoverageGaps: document.getElementById("preview-coverage-gaps"),
    previewQuestion: document.getElementById("preview-question"),
    alookSendBtn: document.getElementById("alook-send-btn"),
    alookCopyBtn: document.getElementById("alook-copy-btn"),
    alookCopyLabel: document.getElementById("alook-copy-label"),
    alookSendStatus: document.getElementById("alook-send-status"),
  };

  // Application State
  const state = {
    submitting: false,
    runToken: 0,
    pollTimerId: null,
    elapsedTimerId: null,
    startedClientMs: null,
    activeCheckId: null,
    lastRequestPayload: null,
    currentReport: null,
    alook: {
      selectedEvidenceIds: [],
      previewTimerId: null,
      previewToken: 0,
      previewLoading: false,
      previewCard: null,
      previewRequest: null,
      available: false,
      sending: false,
      sentCardJson: null,
      lastOutcome: null,
    },
  };

  // =========================================================================
  // SVG Icon Factory (static geometry only, zero dynamic interpolation)
  // =========================================================================
  function createSvgIcon(kind) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("width", "18");
    svg.setAttribute("height", "18");
    svg.setAttribute("viewBox", "0 0 18 18");
    svg.setAttribute("fill", "none");
    svg.setAttribute("aria-hidden", "true");

    function addPath(d, strokeWidth) {
      const p = document.createElementNS(ns, "path");
      p.setAttribute("d", d);
      p.setAttribute("stroke", "currentColor");
      p.setAttribute("stroke-width", String(strokeWidth || 1.6));
      p.setAttribute("stroke-linecap", "round");
      p.setAttribute("stroke-linejoin", "round");
      svg.appendChild(p);
    }

    function addCircle(cx, cy, r) {
      const c = document.createElementNS(ns, "circle");
      c.setAttribute("cx", String(cx));
      c.setAttribute("cy", String(cy));
      c.setAttribute("r", String(r));
      c.setAttribute("stroke", "currentColor");
      c.setAttribute("stroke-width", "1.6");
      svg.appendChild(c);
    }

    if (kind === "check") {
      addCircle(9, 9, 7);
      addPath("M6 9.2L8.1 11.3L12.2 6.8");
    } else if (kind === "info") {
      addCircle(9, 9, 7);
      addPath("M9 8.2V12.2");
      addPath("M9 5.8H9.01", 2);
    } else if (kind === "alert") {
      addPath("M9 2.6L15.6 14.3H2.4L9 2.6Z");
      addPath("M9 7V10.2");
      addPath("M9 12.4H9.01", 2);
    } else if (kind === "stop") {
      addPath("M6.2 2.5H11.8L15.5 6.2V11.8L11.8 15.5H6.2L2.5 11.8V6.2L6.2 2.5Z");
      addPath("M6.7 6.7L11.3 11.3M11.3 6.7L6.7 11.3");
    } else {
      addCircle(9, 9, 7);
      addPath("M6.3 9H11.7");
    }

    return svg;
  }

  // =========================================================================
  // Helpers
  // =========================================================================
  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function fetchWithTimeout(url, options, timeoutMs) {
    const controller = new AbortController();
    const timer = window.setTimeout(function () {
      controller.abort();
    }, timeoutMs);

    const merged = Object.assign({}, options || {}, { signal: controller.signal });
    return window.fetch(url, merged).finally(function () {
      window.clearTimeout(timer);
    });
  }

  async function safeParseJson(response) {
    try {
      return await response.json();
    } catch (_err) {
      return null;
    }
  }

  function extractErrorDetail(data, fallback) {
    if (data && typeof data.detail === "string" && data.detail.trim()) {
      return data.detail.trim();
    }
    if (data && typeof data.error === "string" && data.error.trim()) {
      return data.error.trim();
    }
    if (data && typeof data.message === "string" && data.message.trim()) {
      return data.message.trim();
    }
    return fallback;
  }

  function formatElapsed(ms) {
    const totalSeconds = Math.max(0, Math.floor(ms / 1000));
    const mins = Math.floor(totalSeconds / 60);
    const secs = totalSeconds % 60;
    return mins + ":" + (secs < 10 ? "0" : "") + secs;
  }

  function formatRunWindow(startedAt, finishedAt) {
    if (!startedAt && !finishedAt) {
      return "Unavailable";
    }
    if (startedAt && !finishedAt) {
      return "Started " + startedAt;
    }
    if (!startedAt && finishedAt) {
      return "Finished " + finishedAt;
    }

    const startMs = Date.parse(startedAt);
    const endMs = Date.parse(finishedAt);
    let durationSuffix = "";
    if (!Number.isNaN(startMs) && !Number.isNaN(endMs) && endMs >= startMs) {
      const diffSec = ((endMs - startMs) / 1000).toFixed(1);
      durationSuffix = " (" + diffSec + "s)";
    }

    const startDate = startedAt.slice(0, 10);
    const endDate = finishedAt.slice(0, 10);
    if (startDate === endDate && finishedAt.length > 11) {
      return startedAt + " \u2192 " + finishedAt.slice(11) + durationSuffix;
    }
    return startedAt + " \u2192 " + finishedAt + durationSuffix;
  }

  function getSelectedSample() {
    const checked = el.scanForm.querySelector('input[name="sample"]:checked');
    return checked && checked.value === "extra" ? "extra" : "basic";
  }

  function updateRunButtonState() {
    const consented = Boolean(el.consentCheckbox.checked);
    el.runScanBtn.disabled = !consented || state.submitting;
    el.consentHint.hidden = consented;
  }

  function updatePurposeCounter() {
    const len = el.purposeInput.value.length;
    el.purposeCounter.textContent = len + " / 300";
  }

  function updateAlookCounter() {
    const len = el.alookQuestion.value.length;
    el.alookCharCount.textContent = len + " / 500";
  }

  function stopActiveRunTimers() {
    if (state.pollTimerId !== null) {
      window.clearTimeout(state.pollTimerId);
      state.pollTimerId = null;
    }
    if (state.elapsedTimerId !== null) {
      window.clearInterval(state.elapsedTimerId);
      state.elapsedTimerId = null;
    }
  }

  // =========================================================================
  // Health Check
  // =========================================================================
  async function checkHealth() {
    try {
      const res = await fetchWithTimeout("/api/health", { method: "GET" }, 4000);
      const data = await safeParseJson(res);
      if (res.ok && data && data.ok === true) {
        el.healthIndicator.setAttribute("data-state", "ok");
        el.healthText.textContent = "Service ready";
      } else {
        el.healthIndicator.setAttribute("data-state", "offline");
        el.healthText.textContent = "Service unavailable";
      }
    } catch (_err) {
      el.healthIndicator.setAttribute("data-state", "offline");
      el.healthText.textContent = "Backend unreachable";
    }
  }

  // =========================================================================
  // 1. Submit Check (POST /api/checks)
  // =========================================================================
  function showFormError(message) {
    el.formError.textContent = message;
    el.formError.hidden = false;
  }

  function clearFormError() {
    el.formError.textContent = "";
    el.formError.hidden = true;
  }

  async function startCheck(payload) {
    clearFormError();
    stopActiveRunTimers();
    state.runToken += 1;
    const token = state.runToken;

    state.submitting = true;
    state.lastRequestPayload = payload;
    updateRunButtonState();

    try {
      const res = await fetchWithTimeout(
        "/api/checks",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        },
        10000
      );

      const data = await safeParseJson(res);
      if (token !== state.runToken) {
        return;
      }

      if (!res.ok) {
        const fallback =
          res.status === 422
            ? "Please verify your selection, purpose (max 300 characters), and consent."
            : "SafeRun could not start the check (HTTP " + res.status + ").";
        showFormError(extractErrorDetail(data, fallback));
        state.submitting = false;
        updateRunButtonState();
        return;
      }

      if (!data || typeof data.id !== "string" || !data.id.trim()) {
        showFormError("The server accepted the request but did not return a check ID.");
        state.submitting = false;
        updateRunButtonState();
        return;
      }

      state.submitting = false;
      updateRunButtonState();
      enterAnalysisView(data.id, payload.value, token);
    } catch (err) {
      if (token !== state.runToken) {
        return;
      }
      state.submitting = false;
      updateRunButtonState();
      const message =
        err && err.name === "AbortError"
          ? "Starting the check timed out. Please try again."
          : "Could not reach the SafeRun server. Verify the backend is running and try again.";
      showFormError(message);
    }
  }

  // =========================================================================
  // 2. Live Analysis Polling (GET /api/checks/{id})
  // =========================================================================
  function setStageVisual(stage, failed) {
    const normalized = failed ? "failed" : STAGE_ORDER.includes(stage) ? stage : "queued";
    el.containmentStage.setAttribute("data-stage", normalized);
    el.analysisStageText.textContent = STAGE_LABELS[normalized] || stage || "Running";

    const items = el.stageList.querySelectorAll(".stage-item");
    const activeIndex = STAGE_ORDER.indexOf(stage);

    items.forEach(function (item) {
      const stepKey = item.getAttribute("data-stage-step");
      const stepIndex = STAGE_ORDER.indexOf(stepKey);

      if (failed) {
        if (activeIndex >= 0 && stepIndex < activeIndex) {
          item.setAttribute("data-state", "done");
        } else if (activeIndex >= 0 && stepIndex === activeIndex) {
          item.setAttribute("data-state", "failed");
        } else if (activeIndex < 0 && stepIndex === 0) {
          item.setAttribute("data-state", "failed");
        } else {
          item.setAttribute("data-state", "pending");
        }
        return;
      }

      if (stage === "complete") {
        item.setAttribute("data-state", "done");
      } else if (activeIndex >= 0) {
        if (stepIndex < activeIndex) {
          item.setAttribute("data-state", "done");
        } else if (stepIndex === activeIndex) {
          item.setAttribute("data-state", "active");
        } else {
          item.setAttribute("data-state", "pending");
        }
      } else {
        item.setAttribute("data-state", stepIndex === 0 ? "active" : "pending");
      }
    });
  }

  function enterAnalysisView(checkId, sampleValue, token) {
    state.activeCheckId = checkId;
    state.currentReport = null;
    state.startedClientMs = Date.now();

    if (el.heroIntro) el.heroIntro.hidden = true;
    el.scannerSection.hidden = true;
    el.reportSection.hidden = true;
    el.analysisSection.hidden = false;
    el.analysisError.hidden = true;

    el.analysisSampleLabel.textContent = SAMPLE_LABELS[sampleValue] || sampleValue;
    el.analysisHeading.textContent = "Running isolated check";
    el.analysisElapsed.textContent = "0:00";
    el.analysisCheckId.textContent = "Check " + checkId;
    el.analysisCheckId.hidden = false;
    el.analysisSandboxId.textContent = "Waiting for Daytona\u2026";
    el.analysisStartedAt.textContent = "Pending";

    setStageVisual("queued", false);

    state.elapsedTimerId = window.setInterval(function () {
      if (token !== state.runToken) {
        return;
      }
      el.analysisElapsed.textContent = formatElapsed(Date.now() - state.startedClientMs);
    }, 1000);

    window.scrollTo({ top: 0, behavior: "smooth" });
    pollCheckStatus(checkId, token, 0, "queued");
  }

  function showAnalysisFailure(title, message, lastStage) {
    stopActiveRunTimers();
    el.analysisHeading.textContent = "Check interrupted";
    if (el.analysisSandboxId.textContent === "Waiting for Daytona\u2026") {
      el.analysisSandboxId.textContent = "Not created";
    }
    if (el.analysisStartedAt.textContent === "Pending") {
      el.analysisStartedAt.textContent = "Not started";
    }
    setStageVisual(lastStage || "queued", true);
    el.analysisErrorTitle.textContent = title;
    el.analysisErrorMessage.textContent = message;
    el.analysisError.hidden = false;
  }

  async function pollCheckStatus(checkId, token, transientErrors, lastKnownStage) {
    if (token !== state.runToken) {
      return;
    }

    try {
      const res = await fetchWithTimeout(
        "/api/checks/" + encodeURIComponent(checkId),
        { method: "GET" },
        POLL_FETCH_TIMEOUT_MS
      );
      const data = await safeParseJson(res);

      if (token !== state.runToken) {
        return;
      }

      if (!res.ok) {
        if (res.status === 404) {
          showAnalysisFailure(
            "Check not found or expired",
            extractErrorDetail(data, "This temporary check record is no longer available on the server."),
            lastKnownStage
          );
          return;
        }
        throw new Error(extractErrorDetail(data, "Server returned HTTP " + res.status));
      }

      if (!data || typeof data !== "object") {
        throw new Error("Received an unexpected status response from the server.");
      }

      const jobState = data.state;
      const jobStage = data.stage || lastKnownStage || "queued";

      // Surface real Daytona sandbox ID and UTC start timestamp as soon as provided
      const liveSandboxId =
        (typeof data.sandbox_id === "string" && data.sandbox_id) ||
        (data.report && typeof data.report.sandbox_id === "string" && data.report.sandbox_id) ||
        null;
      if (liveSandboxId) {
        el.analysisSandboxId.textContent = liveSandboxId;
      }

      const liveStartedAt =
        (typeof data.started_at === "string" && data.started_at) ||
        (data.report && typeof data.report.started_at === "string" && data.report.started_at) ||
        null;
      if (liveStartedAt) {
        el.analysisStartedAt.textContent = liveStartedAt;
      }

      if (jobState === "failed" || jobStage === "failed") {
        showAnalysisFailure(
          "The check could not be completed",
          extractErrorDetail(data, "The backend reported an error while running this check."),
          lastKnownStage
        );
        return;
      }

      if (jobState === "done") {
        stopActiveRunTimers();
        setStageVisual("complete", false);
        if (data.report && typeof data.report === "object") {
          renderReport(data.report);
        } else {
          showAnalysisFailure(
            "Report missing",
            "The check completed, but the server did not include a report payload.",
            "assessing"
          );
        }
        return;
      }

      // Still queued or running — reflect exact backend stage
      setStageVisual(jobStage, false);

      state.pollTimerId = window.setTimeout(function () {
        pollCheckStatus(checkId, token, 0, jobStage);
      }, POLL_INTERVAL_MS);
    } catch (err) {
      if (token !== state.runToken) {
        return;
      }

      const nextErrors = transientErrors + 1;
      if (nextErrors <= MAX_TRANSIENT_POLL_ERRORS) {
        el.analysisStageText.textContent = "Reconnecting (" + nextErrors + "/" + MAX_TRANSIENT_POLL_ERRORS + ")\u2026";
        state.pollTimerId = window.setTimeout(function () {
          pollCheckStatus(checkId, token, nextErrors, lastKnownStage);
        }, POLL_INTERVAL_MS);
        return;
      }

      const msg =
        err && err.name === "AbortError"
          ? "Status polling timed out while waiting for the SafeRun backend."
          : err && err.message
            ? err.message
            : "Lost connection to the SafeRun backend while checking progress.";
      showAnalysisFailure("Connection interrupted", msg, lastKnownStage);
    }
  }

  // =========================================================================
  // 3. Results Report Rendering
  // =========================================================================
  function createEvidenceJumpButton(eventId) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "evidence-link-pill";
    btn.textContent = eventId;
    btn.setAttribute("aria-label", "Inspect event " + eventId + " in technical details");
    btn.addEventListener("click", function () {
      jumpToEvent(eventId);
    });
    return btn;
  }

  function jumpToEvent(eventId) {
    el.technicalDetails.open = true;
    const rows = el.eventsContainer.querySelectorAll(".event-row");
    let targetRow = null;

    rows.forEach(function (row) {
      if (row.getAttribute("data-event-id") === eventId) {
        targetRow = row;
      } else {
        row.classList.remove("is-highlighted");
      }
    });

    if (targetRow) {
      targetRow.classList.add("is-highlighted");
      targetRow.scrollIntoView({ behavior: "smooth", block: "center" });
      window.setTimeout(function () {
        targetRow.classList.remove("is-highlighted");
      }, 2800);
    } else {
      el.technicalDetails.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  function renderReport(report) {
    state.currentReport = report;

    if (el.heroIntro) el.heroIntro.hidden = true;
    el.analysisSection.hidden = true;
    el.scannerSection.hidden = true;
    el.reportSection.hidden = false;

    // Reset disclosures to clean collapsed default (one-screen primary view)
    el.technicalDetails.open = false;
    el.nosanaDetails.open = false;

    // 1. Verdict Header
    const statusKey = VERDICT_META[report.status] ? report.status : "incomplete";
    const verdictInfo = VERDICT_META[statusKey];
    el.verdictBanner.setAttribute("data-status", statusKey);

    const sampleName = SAMPLE_LABELS[report.sample_id] || report.sample_id || "Reviewed sample";
    const purposeText = report.purpose ? "Expected: " + report.purpose : "Sandbox check";
    el.reportSampleMeta.textContent = sampleName + " \u00b7 " + purposeText;

    clearChildren(el.verdictIcon);
    el.verdictIcon.appendChild(createSvgIcon(verdictInfo.icon));
    el.verdictLabel.textContent = verdictInfo.label;

    // Calculation result chip
    if (report.tested_action && report.result !== null && report.result !== undefined) {
      el.calcResultText.textContent = report.tested_action + " = " + String(report.result);
    } else if (report.tested_action) {
      el.calcResultText.textContent = report.tested_action + " (no output)";
    } else if (report.result !== null && report.result !== undefined) {
      el.calcResultText.textContent = String(report.result);
    } else {
      el.calcResultText.textContent = "Not recorded";
    }

    // 2. Three Plain-Language Answers
    el.reportSummary.textContent = report.summary || "No summary was provided for this check.";
    el.reportImpact.textContent = report.impact || "Impact information was not available for this check.";
    el.reportNextStep.textContent =
      report.next_step || "Review the technical evidence and coverage limits below, or retry the check.";

    // 3. Promoted Findings Summary
    const findings = Array.isArray(report.findings) ? report.findings : [];
    clearChildren(el.findingsSummaryList);
    if (findings.length > 0) {
      findings.forEach(function (finding) {
        const li = document.createElement("li");
        li.className = "finding-row";

        const mainDiv = document.createElement("div");
        mainDiv.className = "finding-main";

        const claimSpan = document.createElement("span");
        claimSpan.className = "finding-claim";
        claimSpan.textContent = finding.claim || "Observed finding";
        mainDiv.appendChild(claimSpan);

        if (finding.decision_reason) {
          const reasonSpan = document.createElement("span");
          reasonSpan.className = "finding-reason";
          reasonSpan.textContent = finding.decision_reason;
          mainDiv.appendChild(reasonSpan);
        }

        li.appendChild(mainDiv);

        const ids = Array.isArray(finding.evidence_ids) ? finding.evidence_ids : [];
        if (ids.length > 0) {
          const pills = document.createElement("div");
          pills.className = "id-pills";
          ids.forEach(function (evId) {
            pills.appendChild(createEvidenceJumpButton(evId));
          });
          li.appendChild(pills);
        }

        el.findingsSummaryList.appendChild(li);
      });
      el.findingsContainer.hidden = false;
    } else {
      el.findingsContainer.hidden = true;
    }

    // 4. Coverage & Limitations (always visible)
    const coverage = Array.isArray(report.coverage) ? report.coverage : [];
    clearChildren(el.coverageList);
    if (coverage.length > 0) {
      coverage.forEach(function (item) {
        const li = document.createElement("li");
        li.className = "coverage-tag";
        li.textContent = String(item);
        el.coverageList.appendChild(li);
      });
    } else {
      const li = document.createElement("li");
      li.className = "coverage-tag";
      li.textContent = "Not checked";
      el.coverageList.appendChild(li);
    }

    const limitations = Array.isArray(report.limitations) ? report.limitations : [];
    clearChildren(el.limitationsList);
    if (limitations.length > 0) {
      limitations.forEach(function (lim) {
        const li = document.createElement("li");
        li.textContent = String(lim);
        el.limitationsList.appendChild(li);
      });
    } else {
      const li = document.createElement("li");
      li.textContent = "Coverage limits were not reported for this check.";
      el.limitationsList.appendChild(li);
    }

    // 5. Live Sandbox Proof & Cleanup Bar
    el.proofSandboxId.textContent = report.sandbox_id || "Unavailable";

    const cleanupKey = report.cleanup_status || "unknown";
    el.proofCleanupStatus.setAttribute("data-cleanup", cleanupKey);
    el.proofCleanupStatus.textContent = CLEANUP_LABELS[cleanupKey] || "Unknown (" + cleanupKey + ")";

    el.proofTimestamps.textContent = formatRunWindow(report.started_at, report.finished_at);

    renderServicePills(report.service_status || {});

    // 6. Expandable Technical Evidence
    renderTechnicalDetails(report, findings);

    // 7. Expandable Nosana Evidence Audit
    renderNosanaAudit(report);

    // 8. Initialize Alook Second-Opinion Section
    initAlookSection(report);

    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function renderServicePills(serviceStatus) {
    clearChildren(el.proofServices);
    ["daytona", "nosana", "qwen", "alook"].forEach(function (key) {
      const rawVal = typeof serviceStatus[key] === "string" ? serviceStatus[key] : "unknown";
      const li = document.createElement("li");
      li.className = "service-pill";
      li.setAttribute("data-service-state", rawVal);

      const dot = document.createElement("span");
      dot.className = "service-dot";
      dot.setAttribute("aria-hidden", "true");

      const label = document.createElement("span");
      label.textContent = SERVICE_DISPLAY_NAMES[key] + ": " + rawVal;

      li.appendChild(dot);
      li.appendChild(label);
      el.proofServices.appendChild(li);
    });
  }

  function renderTechnicalDetails(report, findings) {
    const events = Array.isArray(report.events) ? report.events : [];
    el.eventsCountBadge.textContent = events.length + (events.length === 1 ? " event" : " events");

    clearChildren(el.eventsContainer);
    if (events.length === 0) {
      const empty = document.createElement("p");
      empty.className = "empty-note";
      empty.textContent = "No runtime events were captured during this run.";
      el.eventsContainer.appendChild(empty);
    } else {
      const list = document.createElement("div");
      list.className = "events-list";

      events.forEach(function (ev) {
        const row = document.createElement("div");
        row.className = "event-row";
        if (ev.id) {
          row.setAttribute("data-event-id", ev.id);
        }

        const idBadge = document.createElement("span");
        idBadge.className = "event-id-badge";
        idBadge.textContent = ev.id || "\u2014";

        const main = document.createElement("div");
        main.className = "event-main";

        const topLine = document.createElement("div");
        topLine.className = "event-top-line";

        const actionSpan = document.createElement("span");
        actionSpan.className = "event-action";
        actionSpan.textContent = ev.action || "unknown";
        topLine.appendChild(actionSpan);

        if (ev.target_redacted) {
          const targetSpan = document.createElement("span");
          targetSpan.className = "event-target";
          targetSpan.textContent = ev.target_redacted;
          topLine.appendChild(targetSpan);
        }
        main.appendChild(topLine);

        const subLine = document.createElement("div");
        subLine.className = "event-sub-line";

        const originSpan = document.createElement("span");
        originSpan.textContent = "Origin: " + (ev.origin || "unknown");
        subLine.appendChild(originSpan);

        if (ev.outcome_source) {
          const sourceSpan = document.createElement("span");
          sourceSpan.textContent = "Source: " + ev.outcome_source;
          subLine.appendChild(sourceSpan);
        }

        if (typeof ev.byte_count === "number") {
          const bytesSpan = document.createElement("span");
          bytesSpan.textContent = ev.byte_count + " bytes (contents not stored)";
          subLine.appendChild(bytesSpan);
        }

        if (ev.source_ref) {
          const refSpan = document.createElement("span");
          refSpan.className = "mono";
          refSpan.textContent = "Ref: " + ev.source_ref;
          subLine.appendChild(refSpan);
        }

        const related = Array.isArray(ev.related_ids) ? ev.related_ids : [];
        if (related.length > 0) {
          const relSpan = document.createElement("span");
          relSpan.textContent = "Related: " + related.join(", ");
          subLine.appendChild(relSpan);
        }

        main.appendChild(subLine);

        const side = document.createElement("div");
        side.className = "event-side";

        const outcomePill = document.createElement("span");
        outcomePill.className = "outcome-pill";
        outcomePill.setAttribute("data-outcome", ev.outcome || "unknown");
        outcomePill.textContent = ev.outcome || "unknown";
        side.appendChild(outcomePill);

        const timeSpan = document.createElement("span");
        timeSpan.className = "event-time";
        timeSpan.textContent = ev.time || "Unknown time";
        side.appendChild(timeSpan);

        row.appendChild(idBadge);
        row.appendChild(main);
        row.appendChild(side);
        list.appendChild(row);
      });

      el.eventsContainer.appendChild(list);
    }

    // Finding detail records
    clearChildren(el.findingsDetailList);
    if (findings.length > 0) {
      findings.forEach(function (f) {
        const card = document.createElement("div");
        card.className = "detail-record-card";

        const dl = document.createElement("dl");
        dl.className = "metadata-grid";
        dl.style.padding = "0";
        dl.style.border = "0";
        dl.style.background = "transparent";

        const pairs = [
          ["Finding ID", f.id || "Unknown", true],
          ["Support", f.support || "Unknown", false],
          ["Evidence IDs", Array.isArray(f.evidence_ids) && f.evidence_ids.length ? f.evidence_ids.join(", ") : "None", true],
          ["Claim", f.claim || "Unknown", false],
          ["Decision reason", f.decision_reason || "Not specified", false],
          ["Alternative explanation", f.alternative || "None identified", false],
          ["Missing evidence", f.missing_evidence || "None reported", false],
        ];

        pairs.forEach(function (pair) {
          dl.appendChild(createMetadataItem(pair[0], pair[1], pair[2]));
        });

        card.appendChild(dl);
        el.findingsDetailList.appendChild(card);
      });
      el.findingsDetailBlock.hidden = false;
    } else {
      el.findingsDetailBlock.hidden = true;
    }

    // Run metadata grid
    clearChildren(el.runMetadataGrid);
    const providerKey = typeof report.explanation_provider === "string" ? report.explanation_provider : "";
    const providerDisplay = EXPLANATION_PROVIDER_LABELS[providerKey] || providerKey || "Not reported";
    const metaPairs = [
      ["Check ID", report.id || "Unknown", true],
      ["Mode", report.mode || "Unknown", true],
      ["Sample ID", report.sample_id || "Unknown", true],
      ["Expected purpose", report.purpose || "Not specified", false],
      ["Tested action", report.tested_action || "Unknown", true],
      ["Explanation provider", providerDisplay, false],
      ["Cleanup status", CLEANUP_LABELS[report.cleanup_status] || report.cleanup_status || "Unknown", false],
    ];
    metaPairs.forEach(function (pair) {
      el.runMetadataGrid.appendChild(createMetadataItem(pair[0], pair[1], pair[2]));
    });
  }

  function createMetadataItem(label, value, isMono) {
    const wrap = document.createElement("div");
    wrap.className = "metadata-item";

    const dt = document.createElement("dt");
    dt.textContent = label;

    const dd = document.createElement("dd");
    if (isMono) {
      dd.className = "mono";
    }
    dd.textContent = String(value);

    wrap.appendChild(dt);
    wrap.appendChild(dd);
    return wrap;
  }

  function renderNosanaAudit(report) {
    const audits = Array.isArray(report.nosana_audit) ? report.nosana_audit : [];
    const nosanaService = report.service_status && report.service_status.nosana;

    clearChildren(el.nosanaAuditBody);

    if (audits.length === 0) {
      el.nosanaBadge.textContent = nosanaService ? "Nosana: " + nosanaService : "No audit items";
      const note = document.createElement("p");
      note.className = "empty-note";
      if (nosanaService === "unavailable" || nosanaService === "failed" || nosanaService === "disabled") {
        note.textContent =
          "Nosana evidence inference was " +
          nosanaService +
          " for this check. Deterministic evidence rules were still enforced so unsupported claims could not appear in the verdict.";
      } else {
        note.textContent = "No candidate claims were recorded in the Nosana Evidence Audit for this check.";
      }
      el.nosanaAuditBody.appendChild(note);
      return;
    }

    const removedCount = audits.filter(function (a) {
      return a.action === "removed" || a.support === "insufficient" || a.support === "contradicted";
    }).length;

    el.nosanaBadge.textContent =
      audits.length +
      (audits.length === 1 ? " claim audited" : " claims audited") +
      (removedCount > 0 ? " \u00b7 " + removedCount + " unsupported" : "");

    const list = document.createElement("div");
    list.className = "audit-list";

    audits.forEach(function (item) {
      const card = document.createElement("article");
      card.className = "audit-card";

      const header = document.createElement("div");
      header.className = "audit-card-header";

      const titleGroup = document.createElement("div");
      const tag = document.createElement("span");
      tag.className = "audit-hypothesis-tag";
      tag.textContent =
        "Hypothesis under review (not an observed event)" +
        (item.claim_id ? " \u00b7 " + item.claim_id : "");

      const candidate = document.createElement("p");
      candidate.className = "audit-candidate";
      candidate.textContent = "\u201c" + (item.candidate || "Candidate claim") + "\u201d";

      titleGroup.appendChild(tag);
      titleGroup.appendChild(candidate);

      const supportVal = item.support || "unknown";
      const supportPill = document.createElement("span");
      supportPill.className = "support-pill";
      supportPill.setAttribute("data-support", supportVal);
      supportPill.textContent = "Support: " + supportVal;

      header.appendChild(titleGroup);
      header.appendChild(supportPill);
      card.appendChild(header);

      const dl = document.createElement("dl");
      dl.className = "audit-grid";

      // Evidence IDs reviewed (clickable jump links)
      const evField = document.createElement("div");
      evField.className = "audit-field";
      const evDt = document.createElement("dt");
      evDt.textContent = "Evidence IDs reviewed";
      const evDd = document.createElement("dd");
      const evIds = Array.isArray(item.evidence_ids) ? item.evidence_ids : [];
      if (evIds.length > 0) {
        const pills = document.createElement("div");
        pills.className = "id-pills";
        evIds.forEach(function (id) {
          pills.appendChild(createEvidenceJumpButton(id));
        });
        evDd.appendChild(pills);
      } else {
        evDd.textContent = "None cited";
      }
      evField.appendChild(evDt);
      evField.appendChild(evDd);
      dl.appendChild(evField);

      // Missing proof
      dl.appendChild(createAuditField("Missing proof", item.missing_evidence || "None reported", false));

      // Backend decision
      const decisionLabel = ACTION_LABELS[item.action] || item.action || "Not specified";
      dl.appendChild(createAuditField("Backend decision", decisionLabel, false));

      // Possible explanation
      dl.appendChild(createAuditField("Possible explanation", item.possible_explanation || "None stated", false));

      // Resulting wording
      dl.appendChild(
        createAuditField("Resulting wording in report", item.resulting_wording || "Not specified", true)
      );

      card.appendChild(dl);
      list.appendChild(card);
    });

    el.nosanaAuditBody.appendChild(list);
  }

  function createAuditField(label, value, fullWidth) {
    const div = document.createElement("div");
    div.className = fullWidth ? "audit-field audit-field-full" : "audit-field";

    const dt = document.createElement("dt");
    dt.textContent = label;

    const dd = document.createElement("dd");
    dd.textContent = String(value);

    div.appendChild(dt);
    div.appendChild(dd);
    return div;
  }

  // =========================================================================
  // 4. Alook Second Opinion (Preview & Explicit Send)
  // =========================================================================
  function initAlookSection(report) {
    if (state.alook.previewTimerId !== null) {
      window.clearTimeout(state.alook.previewTimerId);
      state.alook.previewTimerId = null;
    }

    state.alook.selectedEvidenceIds = [];
    state.alook.previewCard = null;
    state.alook.previewRequest = null;
    state.alook.available = false;
    state.alook.sending = false;
    state.alook.sentCardJson = null;
    state.alook.lastOutcome = null;

    el.alookQuestion.value = "";
    updateAlookCounter();
    el.alookPreviewError.hidden = true;
    el.alookPreviewCard.hidden = true;
    el.alookSendStatus.hidden = true;
    el.alookCopyBtn.hidden = true;
    el.alookSendBtn.disabled = true;
    el.alookAvailabilityPill.textContent = "Optional";

    // Build evidence ID chips from report.events
    const events = Array.isArray(report.events) ? report.events : [];
    clearChildren(el.alookEvidenceChips);

    if (events.length > 0) {
      events.forEach(function (ev) {
        if (!ev.id) {
          return;
        }
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "evidence-toggle-chip";
        chip.textContent = ev.id;
        chip.setAttribute("data-ev-id", ev.id);
        chip.setAttribute("aria-pressed", "false");
        chip.addEventListener("click", function () {
          toggleEvidenceSelection(ev.id, chip);
        });
        el.alookEvidenceChips.appendChild(chip);
      });
      el.alookEvidencePicker.hidden = false;
    } else {
      el.alookEvidencePicker.hidden = true;
    }

    requestAlookPreview();
  }

  function toggleEvidenceSelection(evId, chipEl) {
    const idx = state.alook.selectedEvidenceIds.indexOf(evId);
    if (idx >= 0) {
      state.alook.selectedEvidenceIds.splice(idx, 1);
      chipEl.setAttribute("aria-pressed", "false");
    } else {
      state.alook.selectedEvidenceIds.push(evId);
      chipEl.setAttribute("aria-pressed", "true");
    }
    scheduleAlookPreview();
  }

  function scheduleAlookPreview() {
    // Mark current preview stale immediately so user cannot send mismatched card
    state.alook.previewCard = null;
    state.alook.sentCardJson = null;
    el.alookSendBtn.disabled = true;
    el.alookPreviewStatus.textContent = "Updating preview\u2026";

    if (state.alook.previewTimerId !== null) {
      window.clearTimeout(state.alook.previewTimerId);
    }
    state.alook.previewTimerId = window.setTimeout(function () {
      state.alook.previewTimerId = null;
      requestAlookPreview();
    }, PREVIEW_DEBOUNCE_MS);
  }

  function updateAlookSendButton() {
    const hasValidPreview = Boolean(state.alook.previewCard);
    const alreadySentSameCard =
      hasValidPreview &&
      state.alook.sentCardJson !== null &&
      JSON.stringify(state.alook.previewCard) === state.alook.sentCardJson;

    el.alookSendBtn.disabled =
      !hasValidPreview ||
      !state.alook.available ||
      state.alook.previewLoading ||
      state.alook.sending ||
      alreadySentSameCard;
  }

  function setAlookStatusBanner(tone, title, body) {
    clearChildren(el.alookSendStatus);
    el.alookSendStatus.setAttribute("data-tone", tone);

    const strong = document.createElement("span");
    strong.className = "status-banner-title";
    strong.textContent = title;

    const text = document.createElement("span");
    text.textContent = body;

    el.alookSendStatus.appendChild(strong);
    el.alookSendStatus.appendChild(text);
    el.alookSendStatus.hidden = false;
  }

  async function requestAlookPreview() {
    if (!state.currentReport || !state.currentReport.id) {
      return;
    }

    state.alook.previewToken += 1;
    const token = state.alook.previewToken;
    state.alook.previewLoading = true;
    state.alook.previewCard = null;
    updateAlookSendButton();

    el.alookPreviewStatus.textContent = "Syncing preview\u2026";
    el.alookPreviewError.hidden = true;

    const reqPayload = {
      question: el.alookQuestion.value,
      evidence_ids: state.alook.selectedEvidenceIds.slice(),
    };

    try {
      const res = await fetchWithTimeout(
        "/api/checks/" + encodeURIComponent(state.currentReport.id) + "/alook/preview",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(reqPayload),
        },
        8000
      );
      const data = await safeParseJson(res);

      if (token !== state.alook.previewToken) {
        return;
      }

      state.alook.previewLoading = false;

      if (!res.ok) {
        el.alookPreviewCard.hidden = true;
        el.alookPreviewStatus.textContent = "Preview unavailable";
        el.alookPreviewError.textContent = extractErrorDetail(
          data,
          res.status === 422
            ? "Please rephrase your question without private paths, credentials, or personal details."
            : "Could not build the redacted preview (HTTP " + res.status + ")."
        );
        el.alookPreviewError.hidden = false;
        el.alookCopyBtn.hidden = true;
        updateAlookSendButton();
        return;
      }

      if (!data || !data.card || typeof data.card !== "object") {
        el.alookPreviewCard.hidden = true;
        el.alookPreviewStatus.textContent = "Preview error";
        el.alookPreviewError.textContent = "Server returned an incomplete preview card.";
        el.alookPreviewError.hidden = false;
        updateAlookSendButton();
        return;
      }

      state.alook.previewCard = data.card;
      state.alook.previewRequest = reqPayload;
      state.alook.available = Boolean(data.available);

      renderPreviewCard(data.card);
      el.alookPreviewStatus.textContent = "Up to date";

      if (state.alook.available) {
        el.alookAvailabilityPill.textContent = "Ready to share";
        if (state.alook.lastOutcome !== "failed" && state.alook.lastOutcome !== "unavailable") {
          el.alookCopyBtn.hidden = true;
        }
      } else {
        el.alookAvailabilityPill.textContent = "Live send unavailable";
        el.alookCopyBtn.hidden = false;
        setAlookStatusBanner(
          "unavailable",
          "Live Alook handoff is unavailable",
          "The Alook webhook is not enabled or configured on this server. You can copy the redacted review card below as a manual fallback."
        );
      }

      updateAlookSendButton();
    } catch (_err) {
      if (token !== state.alook.previewToken) {
        return;
      }
      state.alook.previewLoading = false;
      el.alookPreviewCard.hidden = true;
      el.alookPreviewStatus.textContent = "Connection error";
      el.alookPreviewError.textContent = "Could not reach the server to build the redacted preview.";
      el.alookPreviewError.hidden = false;
      updateAlookSendButton();
    }
  }

  function renderPreviewCard(card) {
    el.previewCheckId.textContent = card.check_id || "\u2014";
    el.previewVerdict.textContent = card.verdict || "\u2014";

    const evIds = Array.isArray(card.evidence_ids) ? card.evidence_ids : [];
    el.previewEvidenceIds.textContent = evIds.length > 0 ? evIds.join(", ") : "None";

    const gaps = Array.isArray(card.coverage_gaps) ? card.coverage_gaps : [];
    el.previewCoverageGaps.textContent = gaps.length > 0 ? gaps.join(" \u2022 ") : "None listed";

    if (typeof card.question === "string" && card.question.trim()) {
      el.previewQuestion.textContent = card.question;
    } else {
      el.previewQuestion.textContent = "No question added";
    }

    el.alookPreviewCard.hidden = false;
  }

  async function sendToAlook() {
    if (
      !state.currentReport ||
      !state.currentReport.id ||
      !state.alook.previewCard ||
      !state.alook.previewRequest ||
      !state.alook.available ||
      state.alook.sending
    ) {
      return;
    }

    const cardSnapshot = state.alook.previewCard;
    const reqSnapshot = state.alook.previewRequest;

    state.alook.sending = true;
    updateAlookSendButton();
    el.alookCopyBtn.hidden = true;
    setAlookStatusBanner("info", "Sending to Alook\u2026", "Posting the confirmed redacted card to the SafeRun Alook webhook.");

    try {
      const res = await fetchWithTimeout(
        "/api/checks/" + encodeURIComponent(state.currentReport.id) + "/alook/send",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            question: reqSnapshot.question,
            evidence_ids: reqSnapshot.evidence_ids,
            confirmed: true,
            card: cardSnapshot,
          }),
        },
        SEND_FETCH_TIMEOUT_MS
      );
      const data = await safeParseJson(res);
      state.alook.sending = false;

      if (res.status === 409) {
        state.alook.lastOutcome = "stale";
        setAlookStatusBanner(
          "info",
          "Preview refreshed",
          extractErrorDetail(data, "The redacted preview changed before sending. Review the updated preview below and click send again.")
        );
        requestAlookPreview();
        return;
      }

      if (!res.ok) {
        if (res.status === 422 || res.status === 404) {
          state.alook.lastOutcome = "invalid";
          setAlookStatusBanner(
            "failed",
            "Could not send card",
            extractErrorDetail(data, "The server rejected the request (HTTP " + res.status + ").")
          );
          updateAlookSendButton();
          return;
        }
        state.alook.lastOutcome = "failed";
        el.alookCopyBtn.hidden = false;
        setAlookStatusBanner(
          "failed",
          "Alook delivery failed",
          extractErrorDetail(data, "The server returned HTTP " + res.status + ".") +
            " You can copy the redacted review card below as a manual fallback."
        );
        updateAlookSendButton();
        return;
      }

      const sendStatus = data && typeof data.status === "string" ? data.status : "failed";
      const serverMsg = extractErrorDetail(data, "");
      state.alook.lastOutcome = sendStatus;

      if (sendStatus === "accepted") {
        state.alook.sentCardJson = JSON.stringify(cardSnapshot);
        el.alookCopyBtn.hidden = true;
        setAlookStatusBanner(
          "accepted",
          "Webhook accepted by Alook",
          (serverMsg ? serverMsg + ". " : "") +
            "This confirms the webhook accepted the request, not that a reply has arrived. Check the Alook room to verify the posted card and view any responses."
        );
      } else if (sendStatus === "uncertain") {
        // Spec: Do NOT offer manual copy fallback on uncertain; instruct user to check room first.
        el.alookCopyBtn.hidden = true;
        setAlookStatusBanner(
          "uncertain",
          "Delivery uncertain \u2014 check the Alook room first",
          (serverMsg ? serverMsg + ". " : "") +
            "The webhook timed out or returned an uncertain status. Check the Alook room before trying again to avoid duplicate posts."
        );
      } else if (sendStatus === "unavailable") {
        el.alookCopyBtn.hidden = false;
        setAlookStatusBanner(
          "unavailable",
          "Alook webhook unavailable",
          (serverMsg ? serverMsg + ". " : "The Alook integration is currently unavailable. ") +
            "Use Copy Redacted Review Card below as a manual fallback."
        );
      } else {
        el.alookCopyBtn.hidden = false;
        setAlookStatusBanner(
          "failed",
          "Could not deliver to Alook",
          (serverMsg ? serverMsg + ". " : "The webhook did not accept the request. ") +
            "Use Copy Redacted Review Card below as a manual fallback."
        );
      }

      updateAlookSendButton();
    } catch (err) {
      state.alook.sending = false;

      if (err && err.name === "AbortError") {
        state.alook.lastOutcome = "uncertain";
        el.alookCopyBtn.hidden = true;
        setAlookStatusBanner(
          "uncertain",
          "Delivery uncertain \u2014 check the Alook room first",
          "The request timed out before receiving confirmation from Alook. Check the Alook room first before sending again."
        );
      } else {
        state.alook.lastOutcome = "failed";
        el.alookCopyBtn.hidden = false;
        setAlookStatusBanner(
          "failed",
          "Network error while sending to Alook",
          "Could not reach the SafeRun server to send the card. Use Copy Redacted Review Card below as a manual fallback."
        );
      }
      updateAlookSendButton();
    }
  }

  function buildPlainTextReviewCard(card) {
    const lines = [
      "SafeRun Redacted Review Card",
      "Check ID: " + (card.check_id || "unknown"),
      "Verdict: " + (card.verdict || "unknown"),
      "Evidence IDs: " + (Array.isArray(card.evidence_ids) && card.evidence_ids.length ? card.evidence_ids.join(", ") : "none"),
      "Coverage gaps: " + (Array.isArray(card.coverage_gaps) && card.coverage_gaps.length ? card.coverage_gaps.join("; ") : "none"),
    ];
    if (typeof card.question === "string" && card.question.trim()) {
      lines.push("Question: " + card.question.trim());
    }
    return lines.join("\n");
  }

  async function copyRedactedCard() {
    if (!state.alook.previewCard) {
      return;
    }
    const text = buildPlainTextReviewCard(state.alook.previewCard);
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const tmp = document.createElement("textarea");
        tmp.value = text;
        tmp.setAttribute("readonly", "");
        tmp.style.position = "fixed";
        tmp.style.left = "-9999px";
        document.body.appendChild(tmp);
        tmp.select();
        document.execCommand("copy");
        document.body.removeChild(tmp);
      }
      el.alookCopyLabel.textContent = "Copied redacted card";
      window.setTimeout(function () {
        el.alookCopyLabel.textContent = "Copy Redacted Review Card";
      }, 2800);
    } catch (_err) {
      el.alookCopyLabel.textContent = "Copy failed \u2014 select preview text";
      window.setTimeout(function () {
        el.alookCopyLabel.textContent = "Copy Redacted Review Card";
      }, 3200);
    }
  }

  // =========================================================================
  // Navigation & Event Listeners
  // =========================================================================
  function returnToSetup() {
    stopActiveRunTimers();
    state.runToken += 1;
    state.activeCheckId = null;
    if (el.heroIntro) el.heroIntro.hidden = false;
    el.analysisSection.hidden = true;
    el.reportSection.hidden = true;
    el.scannerSection.hidden = false;
    clearFormError();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  function bindEvents() {
    el.purposeInput.addEventListener("input", updatePurposeCounter);
    el.consentCheckbox.addEventListener("change", updateRunButtonState);

    el.scanForm.addEventListener("submit", function (evt) {
      evt.preventDefault();
      if (!el.consentCheckbox.checked) {
        showFormError("Please confirm consent before running a check.");
        el.consentCheckbox.focus();
        return;
      }
      const trimmedPurpose = el.purposeInput.value.trim();
      const payload = {
        kind: "sample",
        value: getSelectedSample(),
        purpose: trimmedPurpose || "Offline calculator",
        consent: true,
      };
      startCheck(payload);
    });

    el.retryCheckBtn.addEventListener("click", function () {
      if (state.lastRequestPayload) {
        startCheck(state.lastRequestPayload);
      } else {
        returnToSetup();
      }
    });

    el.cancelCheckBtn.addEventListener("click", returnToSetup);
    el.newCheckBtn.addEventListener("click", returnToSetup);

    el.alookQuestion.addEventListener("input", function () {
      updateAlookCounter();
      scheduleAlookPreview();
    });

    document.querySelectorAll(".chip-btn[data-suggestion]").forEach(function (btn) {
      btn.addEventListener("click", function () {
        const text = btn.getAttribute("data-suggestion") || "";
        el.alookQuestion.value = text.slice(0, 500);
        updateAlookCounter();
        el.alookQuestion.focus();
        scheduleAlookPreview();
      });
    });

    el.alookSendBtn.addEventListener("click", sendToAlook);
    el.alookCopyBtn.addEventListener("click", copyRedactedCard);
  }

  // Initialize
  updatePurposeCounter();
  updateAlookCounter();
  updateRunButtonState();
  bindEvents();
  checkHealth();
})();
