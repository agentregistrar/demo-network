/**
 * Client script for the Provider Integration Workbench.
 *
 * Plain browser JavaScript with no dependencies and no CDN. Every value that
 * comes from the Hub, a provider, or a broker is inserted with `textContent`
 * (or as an attribute on a newly created element), never with `innerHTML`.
 */

export const WORKBENCH_SCRIPT = String.raw`
(function () {
  "use strict";

  var ephemeral = { id: null, origin: null, audience: null };

  function byId(id) {
    return document.getElementById(id);
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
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

  function errorMessage(body, status) {
    if (body && body.error) {
      if (typeof body.error === "string") return body.error;
      if (body.error.message) return body.error.message;
    }
    if (body && body.message) return body.message;
    return "Request failed with HTTP " + status;
  }

  function parseResponse(response) {
    return response.text().then(function (text) {
      var body = null;
      if (text.trim() !== "") {
        try {
          body = JSON.parse(text);
        } catch (error) {
          body = null;
        }
      }
      return {
        ok: response.ok,
        status: response.status,
        body: body,
        text: text
      };
    });
  }

  function requestJson(path, options) {
    return fetch(path, options).then(function (response) {
      return parseResponse(response).then(function (result) {
        if (!result.ok) {
          var error = new Error(errorMessage(result.body, result.status));
          error.status = result.status;
          error.body = result.body;
          throw error;
        }
        return result.body;
      });
    });
  }

  function postJson(path, body) {
    return requestJson(path, {
      method: "POST",
      headers: {
        accept: "application/json",
        "content-type": "application/json"
      },
      body: JSON.stringify(body || {})
    });
  }

  function getJson(path) {
    return requestJson(path, {
      headers: { accept: "application/json" }
    });
  }

  function busy(button, label) {
    if (!button) return "";
    var original = button.textContent;
    button.textContent = label;
    button.disabled = true;
    return original;
  }

  function idle(button, original) {
    if (!button) return;
    button.textContent = original;
    button.disabled = false;
  }

  function copyText(text, button) {
    function finish(ok) {
      if (!button) return;
      var original = button.textContent;
      button.textContent = ok ? "Copied" : "Copy failed";
      setTimeout(function () {
        button.textContent = original;
      }, 1400);
    }

    function fallback() {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try {
        ok = document.execCommand("copy");
      } catch (error) {
        ok = false;
      }
      document.body.removeChild(area);
      finish(ok);
    }

    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () {
          finish(true);
        },
        fallback
      );
    } else {
      fallback();
    }
  }

  function appendKV(parent, entries) {
    var dl = el("dl", "wb-kv");
    var count = 0;
    entries.forEach(function (entry) {
      var value = entry[1];
      if (value === null || value === undefined || value === "") return;
      dl.appendChild(el("dt", null, entry[0]));
      dl.appendChild(el("dd", null, String(value)));
      count += 1;
    });
    if (count > 0) parent.appendChild(dl);
  }

  function appendPre(parent, label, text) {
    var head = el("div", "wb-code-head");
    head.appendChild(el("h3", null, label));
    var copy = el("button", "wb-button wb-button-small", "Copy");
    copy.type = "button";
    copy.addEventListener("click", function () {
      copyText(String(text), copy);
    });
    head.appendChild(copy);
    parent.appendChild(head);
    parent.appendChild(el("pre", "wb-pre", String(text)));
  }

  function appendList(parent, label, items, className, renderItem) {
    if (!items || !items.length) return;
    parent.appendChild(el("h3", null, label));
    var list = el("ul", className || "wb-list");
    items.forEach(function (item) {
      var li = el("li", null);
      if (renderItem) {
        renderItem(li, item);
      } else {
        li.textContent = String(item);
      }
      list.appendChild(li);
    });
    parent.appendChild(list);
  }

  function appendErrors(parent, errors) {
    appendList(parent, "Errors", errors, "wb-list wb-error", function (li, issue) {
      var path = issue && issue.path ? String(issue.path) : "(root)";
      var message = issue && issue.message ? String(issue.message) : String(issue);
      li.textContent = path + ": " + message;
    });
  }

  function showError(container, error) {
    clear(container);
    container.appendChild(el("p", "wb-status wb-status-bad", "Request failed"));
    container.appendChild(
      el("p", "wb-error", error && error.message ? error.message : String(error))
    );
    if (error && error.body) {
      appendPre(container, "Error response", pretty(error.body));
    }
  }

  /* --------------------------------------------------------------------- */
  /* Panel 1: discovery validation                                         */
  /* --------------------------------------------------------------------- */

  var validatePanels = {
    url: byId("wb-validate-url-panel"),
    json: byId("wb-validate-json-panel")
  };

  function selectValidateTab(name) {
    var tabs = document.querySelectorAll("[data-wb-tab]");
    Array.prototype.forEach.call(tabs, function (tab) {
      var selected = tab.getAttribute("data-wb-tab") === name;
      tab.setAttribute("aria-selected", selected ? "true" : "false");
      if (validatePanels[tab.getAttribute("data-wb-tab")]) {
        validatePanels[tab.getAttribute("data-wb-tab")].hidden = !selected;
      }
    });
  }

  function renderValidation(data) {
    var container = byId("wb-validate-result");
    clear(container);
    if (!data || typeof data !== "object") {
      container.appendChild(el("p", "wb-status wb-status-bad", "Invalid response"));
      return;
    }

    var valid = data.valid === true;
    var status = el(
      "p",
      "wb-status " + (valid ? "wb-status-good" : "wb-status-bad"),
      valid ? "VALID" : "INVALID"
    );
    container.appendChild(status);

    var summary = el("p", "wb-muted");
    summary.textContent =
      (data.mode === "json" ? "Pasted JSON" : "Live URL") +
      (data.origin ? " · " + data.origin : "") +
      (data.alpha_listed === true
        ? " · Sandbox Broker Alpha is in issuer_allowlist"
        : data.alpha_listed === false
          ? " · Sandbox Broker Alpha is NOT in issuer_allowlist"
          : "");
    container.appendChild(summary);

    appendKV(container, [
      ["Discovery URL", data.discovery_url],
      ["Alpha listed", data.alpha_listed === true ? "yes" : data.alpha_listed === false ? "no" : null]
    ]);

    if (data.errors && data.errors.length) {
      appendErrors(container, data.errors);
    }
    if (data.warnings && data.warnings.length) {
      appendList(container, "Warnings", data.warnings, "wb-list wb-status-warn");
    }
    if (data.tips && data.tips.length) {
      appendList(container, "Tips", data.tips);
    }
    if (data.terms) {
      appendPre(container, "Terms (fetched and hashed)", pretty(data.terms));
    }
    if (data.attestation) {
      appendPre(
        container,
        "Attestation source (decoded, signature not verified)",
        pretty(data.attestation)
      );
    }
    if (data.document) {
      appendPre(container, "Discovery document", pretty(data.document));
    }
  }

  function runValidation(mode, button) {
    var payload;
    if (mode === "url") {
      var url = byId("wb-validate-url").value.trim();
      if (!url) {
        showError(byId("wb-validate-result"), new Error("Enter a provider origin or discovery URL."));
        return;
      }
      payload = { url: url };
    } else {
      var raw = byId("wb-validate-json").value.trim();
      if (!raw) {
        showError(byId("wb-validate-result"), new Error("Paste the discovery JSON first."));
        return;
      }
      payload = { discovery_json: raw };
    }

    var original = busy(button, "Validating…");
    postJson("/api/workbench/validate-discovery", payload)
      .then(renderValidation)
      .catch(function (error) {
        showError(byId("wb-validate-result"), error);
      })
      .finally(function () {
        idle(button, original);
      });
  }

  /* --------------------------------------------------------------------- */
  /* Panel 2: assertion vectors and live probe                             */
  /* --------------------------------------------------------------------- */

  function renderGrade(container, grade) {
    if (!grade || typeof grade !== "object") return;
    var pass = grade.pass === true;
    container.appendChild(
      el(
        "p",
        "wb-status " + (pass ? "wb-status-good" : "wb-status-bad"),
        pass ? "LIVE PROBE: PASS" : "LIVE PROBE: FAIL"
      )
    );

    appendKV(container, [
      ["First HTTP status", grade.first_status],
      ["Second HTTP status", grade.second_status],
      [
        "Expected status",
        Array.isArray(grade.expected_status)
          ? grade.expected_status.join(" / ")
          : null
      ],
      [
        "Expected replay rejection",
        Array.isArray(grade.expected_replay_status)
          ? grade.expected_replay_status.join(" / ")
          : null
      ]
    ]);

    if (Array.isArray(grade.checks)) {
      var list = el("ul", "wb-checks");
      grade.checks.forEach(function (check) {
        var item = el(
          "li",
          "wb-check " + (check.ok ? "wb-check-ok" : "wb-check-bad")
        );
        item.appendChild(
          el("span", "wb-check-mark", check.ok ? "PASS" : "FAIL")
        );
        var body = el("div");
        body.appendChild(el("div", null, check.detail || ""));
        body.appendChild(el("div", "wb-check-id", check.id || ""));
        item.appendChild(body);
        list.appendChild(item);
      });
      container.appendChild(list);
    }

    if (grade.setup) {
      appendPre(container, "Account setup", pretty(grade.setup));
    }
    if (Array.isArray(grade.responses)) {
      grade.responses.forEach(function (response, index) {
        appendPre(
          container,
          "Probe response " +
            (index + 1) +
            " (HTTP " +
            (response.status || "no response") +
            ")",
          response.body_preview || "(empty body)"
        );
      });
    }
  }

  function renderMint(data) {
    var container = byId("wb-mint-result");
    clear(container);
    if (!data || typeof data !== "object") {
      container.appendChild(el("p", "wb-status wb-status-bad", "Invalid response"));
      return;
    }

    var mintedBy = data.minted_by === "beta" ? "Sandbox Broker Beta" : "Sandbox Broker Alpha";
    container.appendChild(
      el(
        "p",
        "wb-status wb-status-good",
        "MINTED " + String(data.vector || "").toUpperCase() + " ON " + mintedBy.toUpperCase()
      )
    );

    appendKV(container, [
      ["Minted by", data.minted_by],
      ["Broker origin", data.broker_origin],
      ["Session policy", data.session_policy],
      ["Session", data.session_id],
      ["Agent", data.agent_id],
      ["Service URL", data.service_url],
      ["Target endpoint", data.target_endpoint],
      ["Terms SHA-256", data.terms_sha256],
      ["Terms version (input)", data.terms_version]
    ]);

    if (data.expected_provider_behavior) {
      container.appendChild(el("h3", null, "What a conformant provider must do"));
      container.appendChild(el("p", null, data.expected_provider_behavior));
    }
    if (data.terms_version_note) {
      container.appendChild(el("p", "wb-muted", data.terms_version_note));
    }

    if (data.curl_command) {
      appendPre(container, "Copyable curl", data.curl_command);
    }
    if (data.assertion) {
      appendPre(container, "Contract A assertion (compact JWT)", data.assertion);
    }
    if (data.decoded_header) {
      appendPre(container, "Decoded JWT header", pretty(data.decoded_header));
    }
    if (data.decoded_claims) {
      appendPre(container, "Decoded JWT claims", pretty(data.decoded_claims));
    }

    if (data.grade) {
      renderGrade(container, data.grade);
    } else {
      container.appendChild(
        el(
          "p",
          "wb-muted",
          "No live probe was run. Add a target URL and use “Mint & run live probe”."
        )
      );
    }

    if (data.trace) {
      var details = document.createElement("details");
      details.className = "wb-subpanel";
      details.appendChild(el("summary", "wb-label", "Broker mint trace"));
      details.appendChild(el("pre", "wb-pre", pretty(data.trace)));
      container.appendChild(details);
    }
  }

  function readMintPayload(executeLive) {
    var audience = byId("wb-mint-audience").value.trim();
    if (!audience) throw new Error("Enter the provider audience.");
    var vector = byId("wb-mint-vector").value;
    var payload = { audience: audience, vector: vector };

    var target = byId("wb-mint-target-url").value.trim();
    if (target) payload.target_url = target;

    var termsUrl = byId("wb-mint-terms-url").value.trim();
    if (termsUrl) payload.terms_url = termsUrl;

    var termsHash = byId("wb-mint-terms-hash").value.trim();
    if (termsHash) payload.terms_hash = termsHash;

    var termsVersion = byId("wb-mint-terms-version").value.trim();
    if (termsVersion) payload.terms_version = termsVersion;

    if (executeLive) payload.execute_live = true;
    return payload;
  }

  function runMint(executeLive, button) {
    var payload;
    try {
      payload = readMintPayload(executeLive);
      if (executeLive && !payload.target_url) {
        throw new Error("A target URL is required for the live probe.");
      }
    } catch (error) {
      showError(byId("wb-mint-result"), error);
      return;
    }

    var original = busy(button, executeLive ? "Minting and probing…" : "Minting…");
    postJson("/api/workbench/mint-vector", payload)
      .then(renderMint)
      .catch(function (error) {
        showError(byId("wb-mint-result"), error);
      })
      .finally(function () {
        idle(button, original);
      });
  }

  /* --------------------------------------------------------------------- */
  /* Panel 3: ephemeral provider sandbox                                   */
  /* --------------------------------------------------------------------- */

  function setEphemeralButtons() {
    var enabled = ephemeral.id !== null;
    ["wb-ephemeral-verify-button", "wb-ephemeral-keygen-button",
      "wb-ephemeral-bind-button", "wb-ephemeral-attestation-button",
      "wb-ephemeral-receipts-button"].forEach(function (id) {
      var button = byId(id);
      if (button) button.disabled = !enabled;
    });
  }

  function renderEphemeralState(data) {
    var container = byId("wb-ephemeral-state");
    clear(container);
    appendKV(container, [
      ["Provider ID", data.provider_id],
      ["Challenge URL", data.challenge_url],
      ["Expires", formatTime(data.expires_at) || data.expires_at]
    ]);
    if (data.challenge_token) {
      container.appendChild(
        el(
          "p",
          null,
          "Create the file at the challenge URL with exactly this token (no extra characters):"
        )
      );
      appendPre(container, "Challenge token", data.challenge_token);
    }
  }

  function registerEphemeral(button) {
    var name = byId("wb-ephemeral-name").value.trim();
    var origin = byId("wb-ephemeral-origin").value.trim();
    var audience = byId("wb-ephemeral-audience").value.trim();
    var mode = byId("wb-ephemeral-mode").value;

    if (!name || !origin || !audience) {
      showError(
        byId("wb-ephemeral-state"),
        new Error("Provider name, origin, and audience are required.")
      );
      return;
    }

    var original = busy(button, "Registering…");
    postJson("/api/workbench/ephemeral/providers", {
      name: name,
      origin: origin,
      audience: audience,
      attestation_mode: mode
    })
      .then(function (data) {
        ephemeral.id = data.provider_id || null;
        ephemeral.origin = origin;
        ephemeral.audience = audience;
        setEphemeralButtons();
        renderEphemeralState(data);
        clear(byId("wb-ephemeral-result"));
      })
      .catch(function (error) {
        showError(byId("wb-ephemeral-state"), error);
      })
      .finally(function () {
        idle(button, original);
      });
  }

  function ephemeralPath(suffix) {
    return (
      "/api/workbench/ephemeral/providers/" +
      encodeURIComponent(ephemeral.id || "") +
      suffix
    );
  }

  function renderEphemeralJson(label, data) {
    var container = byId("wb-ephemeral-result");
    clear(container);
    container.appendChild(el("h3", null, label));
    if (data && data.provider_id) {
      appendKV(container, [
        ["Provider ID", data.provider_id],
        ["Mode", data.mode],
        ["Origin", data.origin],
        ["Audience", data.audience],
        ["Kid", data.kid],
        ["JTI", data.jti],
        ["Issued", formatTime(data.issued_at) || data.issued_at],
        ["Expires", formatTime(data.expires_at) || data.expires_at],
        ["Receipt count", data.count]
      ]);
    }
    if (data && data.api_key) {
      container.appendChild(
        el(
          "p",
          "wb-status wb-warn",
          "Provider API key (shown once by Alpha; store it locally if you need it)"
        )
      );
      appendPre(container, "Provider API key", data.api_key);
    }
    if (data && data.attestation) {
      appendPre(container, "Attestation JWT", data.attestation);
    }
    if (data && data.receipts) {
      appendPre(container, "Receipts", pretty(data.receipts));
    }
    appendPre(container, "Raw response", pretty(data));
  }

  function runEphemeralAction(label, button, promiseFactory) {
    if (ephemeral.id === null) {
      showError(
        byId("wb-ephemeral-result"),
        new Error("Register a provider before using this action.")
      );
      return;
    }
    var original = busy(button, "Working…");
    Promise.resolve()
      .then(promiseFactory)
      .then(function (data) {
        renderEphemeralJson(label, data);
      })
      .catch(function (error) {
        showError(byId("wb-ephemeral-result"), error);
      })
      .finally(function () {
        idle(button, original);
        setEphemeralButtons();
      });
  }

  function generateKeySnippet(button) {
    var original = busy(button, "Generating…");
    postJson("/api/workbench/ephemeral/generate-test-key", {
      origin: ephemeral.origin || undefined
    })
      .then(function (data) {
        var container = byId("wb-ephemeral-key-snippet");
        clear(container);
        appendKV(container, [
          ["Kid", data.kid],
          ["Provider origin", data.provider_origin],
          ["Alpha issuer", data.alpha_issuer]
        ]);
        appendPre(container, "Expected PoP claims", pretty(data.claims));
        appendPre(container, "Expected JSON shape", pretty(data.shape));
        appendPre(container, "Local Node 22 snippet", data.snippet);
        appendList(container, "Notes", data.notes);
        if (data.kid) byId("wb-ephemeral-kid").value = data.kid;
      })
      .catch(function (error) {
        showError(byId("wb-ephemeral-key-snippet"), error);
      })
      .finally(function () {
        idle(button, original);
        setEphemeralButtons();
      });
  }

  function bindEphemeralKey(button) {
    var kid = byId("wb-ephemeral-kid").value.trim();
    var publicKey = byId("wb-ephemeral-public-key").value.trim();
    var popJwt = byId("wb-ephemeral-pop-jwt").value.trim();
    if (!kid || !publicKey || !popJwt) {
      showError(
        byId("wb-ephemeral-result"),
        new Error("kid, public_key_x, and pop_jwt are required.")
      );
      return;
    }
    runEphemeralAction("Public key bound", button, function () {
      return postJson(ephemeralPath("/keys"), {
        kid: kid,
        public_key_x: publicKey,
        pop_jwt: popJwt
      });
    });
  }

  /* --------------------------------------------------------------------- */
  /* Panel 4: sandbox MCP                                                  */
  /* --------------------------------------------------------------------- */

  function renderMcp(data) {
    var container = byId("wb-mcp-result");
    clear(container);
    container.appendChild(
      el("p", "wb-status wb-status-good", "SANDBOX MCP TOKEN MINTED")
    );
    appendKV(container, [
      ["MCP URL", data.mcp_url],
      ["Session", data.session_id],
      ["Agent", data.agent_id],
      ["Expires", formatTime(data.expires_at) || data.expires_at]
    ]);
    appendPre(container, "Bearer token", data.token);

    if (data.snippets) {
      appendPre(
        container,
        "Claude Code",
        data.snippets.claude_code || ""
      );
      appendPre(container, "Cursor (.cursor/mcp.json)", data.snippets.cursor || "");
      appendPre(
        container,
        "Generic Streamable HTTP client",
        data.snippets.generic || ""
      );
      appendPre(
        container,
        "Initialize request (curl)",
        data.snippets.initialize_curl || ""
      );
    }

    if (data.inbox_url && /^https?:\/\//i.test(data.inbox_url)) {
      var link = el(
        "a",
        "wb-inbox-link",
        "Open the Virtual Inbox on Sandbox Broker Alpha →"
      );
      link.href = data.inbox_url;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      container.appendChild(link);
    }
    appendList(container, "Notes", data.notes);
  }

  function mintMcpToken(button) {
    var original = busy(button, "Minting…");
    postJson("/api/workbench/mcp-token", {})
      .then(renderMcp)
      .catch(function (error) {
        showError(byId("wb-mcp-result"), error);
      })
      .finally(function () {
        idle(button, original);
      });
  }

  /* --------------------------------------------------------------------- */
  /* Wiring                                                                */
  /* --------------------------------------------------------------------- */

  function init() {
    Array.prototype.forEach.call(
      document.querySelectorAll("form"),
      function (form) {
        form.addEventListener("submit", function (event) {
          event.preventDefault();
        });
      }
    );

    Array.prototype.forEach.call(
      document.querySelectorAll("[data-wb-tab]"),
      function (tab) {
        tab.addEventListener("click", function () {
          selectValidateTab(tab.getAttribute("data-wb-tab"));
        });
      }
    );
    selectValidateTab("url");

    var validateUrlButton = byId("wb-validate-url-button");
    if (validateUrlButton) {
      validateUrlButton.addEventListener("click", function () {
        runValidation("url", validateUrlButton);
      });
    }
    var validateJsonButton = byId("wb-validate-json-button");
    if (validateJsonButton) {
      validateJsonButton.addEventListener("click", function () {
        runValidation("json", validateJsonButton);
      });
    }

    var mintButton = byId("wb-mint-button");
    if (mintButton) {
      mintButton.addEventListener("click", function () {
        runMint(false, mintButton);
      });
    }
    var mintLiveButton = byId("wb-mint-live-button");
    if (mintLiveButton) {
      mintLiveButton.addEventListener("click", function () {
        runMint(true, mintLiveButton);
      });
    }

    var createButton = byId("wb-ephemeral-create-button");
    if (createButton) {
      createButton.addEventListener("click", function () {
        registerEphemeral(createButton);
      });
    }
    var verifyButton = byId("wb-ephemeral-verify-button");
    if (verifyButton) {
      verifyButton.addEventListener("click", function () {
        runEphemeralAction("Origin verified", verifyButton, function () {
          return postJson(ephemeralPath("/verify-origin"), {});
        });
      });
    }
    var keygenButton = byId("wb-ephemeral-keygen-button");
    if (keygenButton) {
      keygenButton.addEventListener("click", function () {
        generateKeySnippet(keygenButton);
      });
    }
    var bindButton = byId("wb-ephemeral-bind-button");
    if (bindButton) {
      bindButton.addEventListener("click", function () {
        bindEphemeralKey(bindButton);
      });
    }
    var attestationButton = byId("wb-ephemeral-attestation-button");
    if (attestationButton) {
      attestationButton.addEventListener("click", function () {
        runEphemeralAction("Attestation", attestationButton, function () {
          return postJson(ephemeralPath("/attestation"), {});
        });
      });
    }
    var receiptsButton = byId("wb-ephemeral-receipts-button");
    if (receiptsButton) {
      receiptsButton.addEventListener("click", function () {
        runEphemeralAction("Receipts", receiptsButton, function () {
          return getJson(ephemeralPath("/receipts"));
        });
      });
    }

    var mcpButton = byId("wb-mcp-button");
    if (mcpButton) {
      mcpButton.addEventListener("click", function () {
        mintMcpToken(mcpButton);
      });
    }

    setEphemeralButtons();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
`;
