// Business Readiness Check: front end. No framework, no innerHTML: every value from the
// API (which includes text copied from the scanned site) is set with textContent.
"use strict";

const BUCKET_ORDER = ["Identity & Presence", "Web Presence", "Security Posture", "Known Vulnerabilities", "Data & Compliance", "Accessibility"];
const BUCKET_TITLE = {
  "Identity & Presence": "Email & Domain Trust",
  "Web Presence": "Website Configuration",
  "Security Posture": "Encryption & Certificates",
  "Known Vulnerabilities": "Known Vulnerabilities (CVE)",
  "Data & Compliance": "Privacy & Compliance Signals",
  "Accessibility": "Accessibility",
};
const SEVERITIES = ["Critical", "High", "Medium", "Low", "Good"];
const FREE_MAIL = ["gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com",
  "yahoo.ca", "icloud.com", "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com", "gmx.com"];

const $ = (id) => document.getElementById(id);
const el = (tag, props = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else node.setAttribute(k, v);
  }
  for (const c of children) if (c) node.append(c);
  return node;
};

let current = null; // { domain, reportId }
// The operator's local version (src/internal.ts): every finding shown, the PDF a direct download.
const MODE = document.querySelector('meta[name="mode"]')?.content;
const INTERNAL = MODE === "internal";
// A static showcase (scripts/build-demo.ts): one captured public result, no form, no server.
const DEMO = MODE === "demo";
let progressTimer = null;

// --- Cloudflare Turnstile (bot check) -------------------------------------------------
// The server injects the public site key; an empty key (local dev) disables the widget.
// Each protected request needs a fresh single-use token, so we reset + execute per submit.
// Visitors verify once, on the domain check; the email request needs no second check. The box
// hides itself once ticked so a finished check never looks like it is still asking.
const SITE_KEY = (document.querySelector('meta[name="turnstile-site-key"]')?.content || "").trim();
const turnstileReady = SITE_KEY && !SITE_KEY.startsWith("{{") ? new Promise((resolve, reject) => {
  window.onTurnstileLoad = () => resolve();
  const s = document.createElement("script");
  s.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=onTurnstileLoad";
  s.async = true;
  s.onerror = () => reject(new Error("Verification failed to load. Please disable blockers for this page and retry."));
  document.head.append(s);
}) : null;
const VERIFY_TIMEOUT_MS = 60_000;
const widgets = {}; // container id → { id, pending }

/**
 * Gets a fresh Turnstile token from the widget in `containerId`. If Cloudflare needs a click,
 * the checkbox is scrolled into view and `errorId` asks for it. Never hangs: gives up after 60 s.
 */
async function humanToken(containerId, errorId) {
  if (!turnstileReady) return undefined;
  await turnstileReady;
  const w = (widgets[containerId] ??= { id: null, pending: null });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      w.pending = null;
      reject(new Error("Verification didn't complete. Please try again."));
    }, VERIFY_TIMEOUT_MS);
    w.pending = {
      resolve: (t) => { clearTimeout(timer); w.pending = null; setError(errorId, ""); $(containerId).hidden = true; resolve(t); },
      reject: (e) => { clearTimeout(timer); w.pending = null; reject(e); },
    };
    if (w.id === null) {
      w.id = window.turnstile.render(`#${containerId}`, {
        sitekey: SITE_KEY,
        execution: "execute",
        appearance: "interaction-only",
        callback: (t) => w.pending?.resolve(t),
        "error-callback": () => w.pending?.reject(new Error("Verification failed. Please try again.")),
        "expired-callback": () => window.turnstile.reset(w.id),
        "before-interactive-callback": () => {
          setError(errorId, "Please tick the verification box above.");
          $(containerId).scrollIntoView({ behavior: "smooth", block: "center" });
        },
      });
    } else {
      window.turnstile.reset(w.id);
    }
    $(containerId).hidden = false;
    window.turnstile.execute(w.id);
  });
}


function show(id, on) { $(id).hidden = !on; }
function setError(id, msg) { $(id).textContent = msg || ""; show(id, Boolean(msg)); }

function startProgress(domain) {
  $("progress-domain").textContent = domain;
  const steps = [...$("progress-steps").children];
  steps.forEach((li) => (li.className = ""));
  let i = 0;
  steps[0].className = "active";
  show("progress", true);
  progressTimer = setInterval(() => {
    if (i < steps.length - 1) {
      steps[i].className = "done";
      steps[++i].className = "active";
    }
  }, 1800);
}

function stopProgress() {
  clearInterval(progressTimer);
  show("progress", false);
}

/** POSTs JSON. With `verify`, runs the bot check first and calls `verify.onVerified` once it passes. */
async function post(path, body, verify) {
  const turnstileToken = verify ? await humanToken(verify.container, verify.error) : undefined;
  verify?.onVerified?.();
  const payload = JSON.stringify(turnstileToken ? { ...body, turnstileToken } : body);
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: payload,
  });
  let data = {};
  try { data = await res.json(); } catch { /* non-JSON error page */ }
  if (!res.ok) {
    const retry = res.headers.get("Retry-After");
    const wait = retry ? ` (about ${Math.ceil(Number(retry) / 60)} min)` : "";
    throw new Error((data.error || "Something went wrong. Please try again.") + (res.status === 429 ? wait : ""));
  }
  return data;
}

/** Same wording as refsLabel() in src/models/standards.ts (the PDF uses that one). */
function standardsText(s) {
  if (!s) return "";
  return [s.cccs.length && `CCCS ${s.cccs.join(", ")}`, s.nist.length && `NIST CSF ${s.nist.join(", ")}`].filter(Boolean).join(" · ");
}

function renderFinding(f) {
  const details = el("details", {},
    el("summary", { text: "Details and fix" }),
    el("dl", {},
      el("dt", { text: "FOUND" }), el("dd", { text: f.found }),
      el("dt", { text: "FIX" }), el("dd", { text: f.remediation }),
      ...(standardsText(f.standards) ? [el("dt", { text: "STANDARDS" }), el("dd", { text: standardsText(f.standards) })] : [])));
  return el("article", { class: `finding sev-${f.severity}` },
    el("h3", {}, el("span", { class: `pill sev-${f.severity}`, text: f.severity.toUpperCase() }), el("span", { text: f.name }),
      f.sensitive ? el("span", { class: "pill status-none", text: "SENSITIVE" }) : null),
    el("p", { text: f.businessExplanation }),
    details);
}

function renderResults(data) {
  current = { domain: data.domain, reportId: data.reportId };
  $("overall").textContent = data.overall;
  // Same sentence as ratingNote() in src/models/finding.ts (the PDF and email use that one).
  // Accessibility isn't part of the rating (ratedFindings() there).
  const rated = data.findings.filter((f) => f.bucket !== "Accessibility");
  const untested = rated.filter((f) => f.found.startsWith("Could not test")).length;
  $("overall-note").textContent = data.overall === "Limited visibility"
    ? `We could not test ${untested} of ${rated.length} checks, usually because a firewall challenged our automated requests. A rating based on the rest would look better than we can confirm, so we have not given one.`
    : "";
  show("overall-note", data.overall === "Limited visibility");
  show("cached-note", Boolean(data.cached));

  const counts = $("counts");
  counts.replaceChildren(...SEVERITIES.map((s) => el("li", { class: `sev-${s}`, text: `${data.counts[s]} ${s}` })));

  const buckets = $("buckets");
  buckets.replaceChildren();
  for (const bucket of BUCKET_ORDER) {
    const fs = data.findings.filter((f) => f.bucket === bucket);
    if (!fs.length) continue;
    const notTested = fs.filter((f) => f.found.startsWith("Could not test"));
    const issues = fs.filter((f) => f.severity !== "Good" && !notTested.includes(f))
      .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
    const passed = fs.filter((f) => f.severity === "Good");
    const section = el("section", { class: "bucket" },
      el("h2", { text: BUCKET_TITLE[bucket] }),
      el("p", { class: "meta", text: `${issues.length} to review · ${passed.length} passed${notTested.length ? ` · ${notTested.length} not tested` : ""}` }));
    issues.forEach((f) => section.append(renderFinding(f)));
    if (passed.length) section.append(el("p", { class: "passed", text: `Passed: ${passed.map((f) => f.name).join(", ")}.` }));
    if (notTested.length) {
      const reasons = [...new Set(notTested.map((f) => f.found.replace(/^Could not test:\s*/, "")))];
      section.append(el("p", { class: "passed", text: `Could not be tested (${reasons.join("; ")}): ${notTested.map((f) => f.name).join(", ")}.` }));
    }
    buckets.append(section);
  }

  renderFootprint(data.inventory || []);
  renderSovereignty(data.sovereignty);
  renderInsurance(data.insurance || []);
  renderStandards(data.standards || []);
  renderAccessibility(data.accessibility || []);

  if (DEMO) {
    $("pdf-link").href = "sample.pdf";
    $("pdf-link").textContent = "Download the sample PDF";
    show("pdf-link-chris", false);
    $("pdf-text").textContent = `The PDF a client receives for ${data.domain}, with the remediation roadmap. Security-sensitive findings are left out of this public sample.`;
    show("gate", false);
    show("again", false);
    show("pdf-panel", true);
    show("results", true);
    return;
  }
  if (INTERNAL) {
    $("pdf-link").href = `/pdf/${data.reportId}`;
    $("pdf-link-chris").href = `/pdf/${data.reportId}?for=chris`;
    show("gate", false);
    show("pdf-panel", true);
    show("results", true);
    $("results").scrollIntoView({ behavior: "smooth", block: "start" });
    return;
  }
  $("gate-domain").textContent = data.domain;
  $("email").placeholder = `you@${data.domain}`;
  $("gate-text").textContent = data.withheld > 0
    ? `${data.withheld} more finding${data.withheld === 1 ? "" : "s"}, including whether sensitive files or remote-access portals are exposed, ${data.withheld === 1 ? "is" : "are"} in the full PDF report. Because ${data.withheld === 1 ? "it is" : "they are"} security-sensitive, we only send the report to an address at ${data.domain}.`
    : `The full PDF report includes a remediation roadmap. We send it to an address at ${data.domain}.`;
  show("gate-form", true);
  show("gate-sent", false);
  setError("gate-error", "");
  show("results", true);
  $("results").scrollIntoView({ behavior: "smooth", block: "start" });
}

const READINESS_CLASS = { Ready: "sev-Good", Partly: "sev-Low", Gap: "sev-High", "Not checked": "status-none" };

function renderInsurance(items) {
  const box = $("insurance");
  box.replaceChildren();
  if (!items.length) return show("insurance", false);
  const gaps = items.filter((i) => i.status === "Gap").length;
  box.append(
    el("h2", { text: "Cyber-insurance readiness" }),
    el("p", { class: "meta", text: `The questions a cyber-insurance application asks that we can answer from outside. ${gaps ? `${gaps} gap${gaps === 1 ? "" : "s"} worth fixing before your next renewal.` : "No gaps found in what we could check."}` }),
  );
  const list = el("ul", { class: "questions" });
  for (const i of items) {
    list.append(el("li", {},
      el("span", { class: "q", text: i.question }),
      el("span", { class: `pill ${READINESS_CLASS[i.status] || "status-none"}`, text: i.status.toUpperCase() }),
      el("p", { class: "why", text: i.why }),
      ...(i.gaps.length ? [el("p", { class: "gaps", text: `To fix: ${i.gaps.join(", ")}.` })] : [])));
  }
  box.append(list, el("p", { class: "offscan", text: "Applications also ask about multi-factor authentication, backups, endpoint protection, staff training and an incident plan. Those can't be seen from outside; the emailed report lists them." }));
  show("insurance", true);
}

/** Data sovereignty: where each service is hosted and who controls it. */

function renderSovereignty(sov) {
  const box = $("sovereignty");
  box.replaceChildren();
  if (!sov || !sov.items.length) return show("sovereignty", false);
  box.append(
    el("h2", { text: "Data sovereignty" }),
    el("p", { class: "meta", text: sov.headline }),
    el("p", { class: "why", text: "Where a service is hosted and who controls it are different questions. A US company's servers in Toronto are still reachable under the US CLOUD Act." }),
  );
  const core = sov.items.filter((i) => i.role !== "Service");
  if (core.length) {
    const list = el("ul", { class: "questions sov" });
    for (const i of core) {
      const hostClass = i.inCanada ? "sev-Good" : i.hosted === "Not checked" ? "status-none" : "sev-Low";
      const ctrlClass = i.canadian ? "sev-Good" : i.us ? "sev-High" : "status-none";
      list.append(el("li", {},
        el("span", { class: "q", text: `${i.service} · ${i.provider || "unidentified provider"}` }),
        el("span", { class: "sov-pills" },
          el("span", { class: `pill ${hostClass}`, text: `HOSTED: ${i.hosted.toUpperCase()}` }),
          el("span", { class: `pill ${ctrlClass}`, text: `CONTROLLED: ${i.controlled.toUpperCase()}` })),
        el("details", { class: "vendor" }, el("summary", { text: "Evidence" }), el("span", { class: "evidence", text: i.evidence.join(" · ") }))));
    }
    box.append(el("h3", { class: "group", text: "Core infrastructure" }), list);
  }
  // Other services: where each stores data isn't visible from outside, so group them by who controls them.
  const services = sov.items.filter((i) => i.role === "Service");
  if (services.length) {
    const byControl = new Map();
    for (const i of services) {
      if (!byControl.has(i.controlled)) byControl.set(i.controlled, []);
      byControl.get(i.controlled).push(i.service);
    }
    const dl = el("dl", { class: "vendors" });
    for (const [control, names] of byControl) {
      const dd = el("dd");
      names.forEach((n) => dd.append(el("span", { class: "vendor", text: n }), " "));
      dl.append(el("dt", { text: `Controlled from ${control === "Unknown" ? "an unidentified country" : control}` }), dd);
    }
    box.append(el("h3", { class: "group", text: "Other services (where they store your data depends on your account settings)" }), dl);
  }
  if (sov.attribution) box.append(el("p", { class: "offscan", text: sov.attribution }));
  show("sovereignty", true);
}

/** Same wording as coverageSummary() in src/models/standards.ts. */
function coverageSummary(i) {
  const passed = i.checks.length - i.untested - i.gaps.length;
  return [
    i.gaps.length && `To fix: ${i.gaps.join(", ")}.`,
    passed > 0 && `${passed} related check${passed === 1 ? "" : "s"} passed.`,
    i.untested > 0 && `${i.untested} could not be tested.`,
  ].filter(Boolean).join(" ");
}

/** Standards alignment: the 13 CCCS baseline controls and what an outside review can see of each. */
function renderStandards(items) {
  const box = $("standards");
  box.replaceChildren();
  if (!items.length) return show("standards", false);
  const seen = items.filter((i) => i.status !== "Not visible");
  box.append(
    el("h2", { text: "Standards alignment" }),
    el("p", { class: "meta", text: `The Canadian Centre for Cyber Security's 13 baseline controls for small and medium organizations, the basis of CyberSecure Canada certification. We check for evidence on ${seen.length} of them from outside. Ready means our checks passed, not that the whole control is met.` }),
  );
  const list = el("ul", { class: "questions" });
  for (const i of seen) {
    list.append(el("li", {},
      el("span", { class: "q", text: `${i.id} ${i.title}` }),
      el("span", { class: `pill ${READINESS_CLASS[i.status] || "status-none"}`, text: i.status.toUpperCase() }),
      el("p", { class: "gaps", text: coverageSummary(i) }),
      el("p", { class: "why", text: `Also confirm: ${i.note}` })));
  }
  const hidden = items.filter((i) => i.status === "Not visible");
  box.append(list, el("p", { class: "offscan", text: `Not visible from outside: ${hidden.map((i) => `${i.id} ${i.title}`).join("; ")}. Each finding above lists the CCCS and NIST CSF 2.0 controls it relates to.` }));
  show("standards", true);
}

const A11Y_CLASS = { "Issues found": "sev-Medium", "None found": "sev-Good", "Not checked": "status-none" };

/** Canadian accessibility rules, and how the homepage checks compare with each. Same words as src/pdf/accessibilityPage.ts. */
function renderAccessibility(items) {
  const box = $("accessibility");
  box.replaceChildren();
  if (!items.length) return show("accessibility", false);
  box.append(
    el("h2", { text: "Canadian accessibility requirements" }),
    el("p", { class: "meta", text: "Which rule applies depends on where you employ people, how many, and whether you are federally regulated. We can't see those from outside, so here are the homepage checks compared with each rule. \"None found\" means our automated checks found no problem, not that the site meets the rule." }),
  );
  const list = el("ul", { class: "questions" });
  for (const r of items) {
    list.append(el("li", {},
      el("span", { class: "q", text: `${r.name}: ${r.standard}` }),
      el("span", { class: `pill ${A11Y_CLASS[r.status] || "status-none"}`, text: r.status.toUpperCase() }),
      el("p", { class: "gaps", text: r.summary }),
      el("p", { class: "why", text: `${r.appliesTo} ${r.timing}` })));
  }
  box.append(list, el("p", { class: "offscan", text: "Colour contrast, keyboard use and every page other than the homepage need a full audit. The emailed report lists what these checks can't test." }));
  show("accessibility", true);
}

/** Technology & vendor footprint: grouped by category, evidence one click away. */
function renderFootprint(inventory) {
  const box = $("footprint");
  box.replaceChildren();
  if (!inventory.length) return show("footprint", false);
  const groups = new Map();
  for (const v of inventory) {
    if (!groups.has(v.category)) groups.set(v.category, []);
    groups.get(v.category).push(v);
  }
  box.append(
    el("h2", { text: "Technology & vendor footprint" }),
    el("p", { class: "meta", text: `${inventory.length} providers visible in your public DNS records and website. Attackers use this list to make phishing look like your real tools.` }),
  );
  const list = el("dl", { class: "vendors" });
  for (const [category, vs] of groups) {
    const dd = el("dd");
    vs.forEach((v, i) => {
      const chip = el("details", { class: "vendor" }, el("summary", { text: v.vendor }), el("span", { class: "evidence", text: v.evidence.join(" · ") }));
      dd.append(chip);
      if (i < vs.length - 1) dd.append(" ");
    });
    list.append(el("dt", { text: category }), dd);
  }
  box.append(list);
  show("footprint", true);
}

$("check-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const domain = $("domain").value.trim();
  if (!domain) return setError("check-error", "Enter a domain name, such as example.com.");
  setError("check-error", "");
  show("results", false);
  $("check-btn").disabled = true;
  try {
    // Progress starts only once verification passes, so it never ticks while a checkbox waits.
    renderResults(await post("/generate", { domain }, { container: "turnstile", error: "check-error", onVerified: () => startProgress(domain) }));
  } catch (err) {
    setError("check-error", err.message);
  } finally {
    stopProgress();
    $("check-btn").disabled = false;
  }
});

$("gate-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!current) return;
  const email = $("email").value.trim();
  const host = email.split("@").pop().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return setError("gate-error", "Enter a valid email address.");
  if (FREE_MAIL.includes(host)) {
    return setError("gate-error", `Please use an address at ${current.domain}. Personal mailboxes can't receive the full report, but you're welcome to book a call below.`);
  }
  if (!$("consent").checked) return setError("gate-error", "Please tick the box so we can email you the report.");
  setError("gate-error", "");
  $("gate-btn").disabled = true;
  try {
    await post("/report-request", { reportId: current.reportId, email, consent: true });
    show("gate-form", false);
    $("gate-sent").textContent = `Sent. Check ${email} for your report (and your spam folder, just in case).`;
    show("gate-sent", true);
  } catch (err) {
    setError("gate-error", err.message);
  } finally {
    $("gate-btn").disabled = false;
  }
});

$("again").addEventListener("click", () => {
  show("results", false);
  current = null;
  $("domain").value = "";
  $("domain").focus();
  window.scrollTo({ top: 0, behavior: "smooth" });
});

if (DEMO) {
  show("check-form", false);
  fetch("sample.json")
    .then((res) => { if (!res.ok) throw new Error(`sample.json: ${res.status}`); return res.json(); })
    .then((data) => {
      $("demo-domain").textContent = data.domain;
      $("demo-date").textContent = new Date(data.generatedAt).toLocaleDateString("en-CA", { year: "numeric", month: "long", day: "numeric" });
      show("demo-note", true);
      renderResults(data);
    })
    .catch(() => {
      $("demo-note").textContent = "The sample result could not be loaded.";
      show("demo-note", true);
    });
}
