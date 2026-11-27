/**
 * Minimal inline client for the Hub landing page.
 *
 * Plain browser JavaScript, no dependencies, no CDN. The page CSP allows inline
 * script and same-origin `connect-src` only. All server-provided data is
 * inserted with `textContent`, never `innerHTML`.
 */

export const HUB_CLIENT_SCRIPT = String.raw`
(function () {
  "use strict";

  var STATUS_ORDER = [
    "hub",
    "alpha",
    "beta",
    "rp_directory",
    "reference",
    "federated",
    "unverified",
    "authmd"
  ];

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function pretty(value) {
    if (typeof value === "string") return value;
    try {
      return JSON.stringify(value, null, 2);
    } catch (error) {
      return String(value);
    }
  }

  function formatTime(epochSeconds) {
    if (typeof epochSeconds !== "number") return "";
    try {
      return new Date(epochSeconds * 1000).toISOString();
    } catch (error) {
      return "";
    }
  }

  function statusLabel(status) {
    if (status === "up") return "up";
    if (status === "degraded") return "degraded";
    return "unreachable";
  }

  function renderStatus(report) {
    var strip = document.getElementById("status-strip");
    var meta = document.getElementById("status-meta");
    if (!strip) return;
    strip.textContent = "";

    var targets = (report && report.targets) || {};
    STATUS_ORDER.forEach(function (key) {
      var target = targets[key];
      if (!target) return;

      var chip = document.createElement("a");
      chip.className = "status-chip status-" + statusLabel(target.status);
      chip.href = target.origin;
      chip.target = "_blank";
      chip.rel = "noopener noreferrer";
      chip.title = target.error ? target.error : target.origin;

      chip.appendChild(el("span", "status-name", target.label || key));
      chip.appendChild(el("span", "status-state", statusLabel(target.status)));
      if (target.attestation_mode) {
        chip.appendChild(
          el(
            "span",
            "status-mode",
            target.attestation_mode === "none"
              ? "no attestation"
              : target.attestation_mode === "auth.md"
                ? "auth.md / ID-JAG"
                : target.attestation_mode + " attestation"
          )
        );
      }
      strip.appendChild(chip);
    });

    if (meta) {
      var cacheState =
        report && report.cache && report.cache.cached ? "cached" : "fresh";
      meta.textContent =
        "Checked " +
        (report && report.checked_at
          ? report.checked_at
          : new Date().toISOString()) +
        " · " +
        cacheState +
        " · " +
        (report && report.all_reachable
          ? "all eight hosts up"
          : "one or more hosts need attention");
    }
  }

  function loadStatus() {
    var strip = document.getElementById("status-strip");
    if (!strip) return;
    var url = strip.getAttribute("data-status-url") || "/api/status";
    fetch(url, { headers: { accept: "application/json" } })
      .then(function (response) {
        return response.json().then(function (body) {
          if (!response.ok) {
            throw new Error(
              (body && body.error && body.error.message) ||
                "Status request failed: HTTP " + response.status
            );
          }
          return body;
        });
      })
      .then(renderStatus)
      .catch(function (error) {
        strip.textContent = "";
        strip.appendChild(
          el("p", "status-error", "Live status unavailable: " + error.message)
        );
      });
  }

  function appendJsonSection(parent, label, value) {
    parent.appendChild(el("h4", "wire-section-title", label));
    parent.appendChild(el("pre", "wire-json", pretty(value)));
  }

  function renderWire(steps) {
    var container = document.getElementById("wire-steps");
    if (!container) return;
    container.textContent = "";

    if (!steps || !steps.length) {
      container.appendChild(el("p", null, "This run produced no trace steps."));
      return;
    }

    steps.forEach(function (step, index) {
      var details = document.createElement("details");
      details.className = step.ok ? "wire-step" : "wire-step wire-step-failed";
      if (!step.ok || index === 0) details.open = true;

      var summary = document.createElement("summary");
      summary.appendChild(el("span", "wire-index", String(index + 1)));
      summary.appendChild(el("span", "wire-actor", step.actor || ""));
      summary.appendChild(el("span", "wire-title", step.title || step.id || ""));
      summary.appendChild(el("span", "wire-method", step.method || ""));
      summary.appendChild(el("span", "wire-url", step.url || ""));
      summary.appendChild(
        el(
          "span",
          step.ok ? "wire-status wire-ok" : "wire-status wire-bad",
          step.status ? String(step.status) : "no response"
        )
      );
      summary.appendChild(
        el("span", "wire-expect", step.ok ? "expected" : "unexpected")
      );
      details.appendChild(summary);
      details.appendChild(
        el("p", "wire-explanation", step.explanation || "")
      );

      if (step.request_preview !== undefined) {
        appendJsonSection(details, "Request", step.request_preview);
      }
      if (step.response_preview !== undefined) {
        appendJsonSection(details, "Response", step.response_preview);
      }
      if (step.decoded_jwt) {
        appendJsonSection(
          details,
          "Decoded JWT header",
          step.decoded_jwt.header
        );
        appendJsonSection(
          details,
          "Decoded JWT claims",
          step.decoded_jwt.claims
        );
      }
      container.appendChild(details);
    });
  }

  function renderInbox(emails) {
    var container = document.getElementById("inbox-emails");
    if (!container) return;
    container.textContent = "";

    if (!emails || !emails.length) {
      container.appendChild(
        el(
          "p",
          "inbox-empty",
          "No virtual email was created for this run. Scenarios that mint assertions add terms copies or security notices here."
        )
      );
      return;
    }

    emails.forEach(function (email) {
      var article = el("article", "inbox-email");
      article.appendChild(el("h3", null, email.subject || "(no subject)"));
      article.appendChild(
        el(
          "p",
          "inbox-meta",
          (email.kind || "message") +
            " · to " +
            (email.recipient || "unknown") +
            (email.created_at ? " · " + formatTime(email.created_at) : "")
        )
      );
      article.appendChild(el("pre", "inbox-body", email.body || ""));
      container.appendChild(article);
    });
  }

  function renderResult(result) {
    var panel = document.getElementById("run-result");
    if (panel) panel.hidden = false;

    var summary = document.getElementById("run-summary");
    if (summary) {
      summary.textContent =
        (result.ok ? "PASS · " : "FAIL · ") + (result.summary || "");
      summary.className = result.ok ? "run-summary run-pass" : "run-summary run-fail";
    }

    var session = document.getElementById("run-session");
    if (session) session.textContent = result.session_id || "(not created)";

    renderWire(result.steps);
    renderInbox(result.inbox);
  }

  function runScenario(id, button) {
    var buttons = document.querySelectorAll(".scenario-run");
    buttons.forEach(function (candidate) {
      candidate.disabled = true;
    });
    var originalText = button.textContent;
    button.textContent = "Running...";

    fetch("/api/scenarios/run", {
      method: "POST",
      headers: {
        accept: "application/json",
        "content-type": "application/json"
      },
      body: JSON.stringify({ scenario: id })
    })
      .then(function (response) {
        return response.json().then(function (body) {
          if (!response.ok) {
            throw new Error(
              (body && body.error && body.error.message) ||
                "Scenario request failed: HTTP " + response.status
            );
          }
          return body;
        });
      })
      .then(renderResult)
      .catch(function (error) {
        renderResult({
          ok: false,
          scenario: id,
          session_id: "",
          summary: "Request failed: " + error.message,
          steps: [],
          inbox: []
        });
      })
      .finally(function () {
        buttons.forEach(function (candidate) {
          candidate.disabled = false;
        });
        button.textContent = originalText;
      });
  }

  function init() {
    loadStatus();
    var buttons = document.querySelectorAll(".scenario-run");
    buttons.forEach(function (button) {
      button.addEventListener("click", function () {
        runScenario(button.getAttribute("data-scenario"), button);
      });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
`;
