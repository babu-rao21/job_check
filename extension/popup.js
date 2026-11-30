const API_URL = "http://127.0.0.1:5000/api/analyze";

function showPopError(msg) {
  const errEl = document.getElementById("popError");
  errEl.textContent = msg;
  errEl.style.display = "block";
}

function clearPopError() {
  const errEl = document.getElementById("popError");
  errEl.textContent = "";
  errEl.style.display = "none";
}

document.getElementById("btnScanTab").onclick = async () => {
  clearPopError();
  const btn = document.getElementById("btnScanTab");
  btn.disabled = true;
  btn.textContent = "Checking active tab…";

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.id) throw new Error("No active browser tab found.");

    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: extractJobFromDOM
    });

    const jobData = results && results[0] && results[0].result ? results[0].result : null;
    if (!jobData || (!jobData.text && !jobData.title)) {
      throw new Error("Could not detect job details on this page. Paste the text below instead.");
    }

    await analyzeJob(jobData.text, jobData.company, tab.url);
  } catch (err) {
    showPopError(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "Scan Current Tab";
  }
};

document.getElementById("btnScanManual").onclick = async () => {
  clearPopError();
  const text = document.getElementById("popText").value.trim();
  const company = document.getElementById("popCompany").value.trim();
  if (!text) {
    showPopError("Paste a job description or recruiter message before analyzing.");
    return;
  }
  const btn = document.getElementById("btnScanManual");
  btn.disabled = true;
  btn.textContent = "Analyzing…";
  try {
    await analyzeJob(text, company, "");
  } catch (err) {
    showPopError(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "Analyze Text";
  }
};

function extractJobFromDOM() {
  let company = "";
  let title = "";
  let text = "";

  const liDesc = document.querySelector(".jobs-description__content") || document.querySelector(".jobs-box__html-content") || document.querySelector("#job-details");
  if (liDesc) {
    text = liDesc.innerText;
    const coEl = document.querySelector(".job-details-jobs-unified-top-card__company-name") || document.querySelector(".jobs-unified-top-card__company-name");
    if (coEl) company = coEl.innerText.trim();
    const tEl = document.querySelector(".job-details-jobs-unified-top-card__job-title") || document.querySelector("h1");
    if (tEl) title = tEl.innerText.trim();
  }

  if (!text) {
    const indDesc = document.querySelector("#jobDescriptionText");
    if (indDesc) {
      text = indDesc.innerText;
      const coEl = document.querySelector('[data-testid="inlineHeader-companyName"]') || document.querySelector(".jobsearch-CompanyInfoContainer");
      if (coEl) company = coEl.innerText.trim();
      const tEl = document.querySelector(".jobsearch-JobInfoHeader-title") || document.querySelector("h1");
      if (tEl) title = tEl.innerText.trim();
    }
  }

  if (!text) {
    const nkDesc = document.querySelector(".job-desc") || document.querySelector(".styles_JDC__dang-inner-html__h0K4t");
    if (nkDesc) {
      text = nkDesc.innerText;
      const coEl = document.querySelector(".styles_company-name__hmjJm") || document.querySelector(".company-name");
      if (coEl) company = coEl.innerText.trim();
      const tEl = document.querySelector(".styles_jd-header-title__rZwM1") || document.querySelector("h1");
      if (tEl) title = tEl.innerText.trim();
    }
  }

  if (!text) {
    const sel = window.getSelection().toString().trim();
    if (sel.length > 30) {
      text = sel;
    } else {
      text = document.body ? document.body.innerText.slice(0, 3000) : "";
    }
  }

  return { company, title, text };
}

async function analyzeJob(text, company, url) {
  const r = await fetch(API_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text, company, url })
  });
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || "Analysis failed.");

  renderResult(d, company);
}

function renderResult(d, company) {
  const resDiv = document.getElementById("popResult");
  resDiv.style.display = "block";

  const L = d.level;
  const col = { high: "var(--danger)", medium: "var(--warning)", low: "var(--success)" };
  const cls = { high: "hi", medium: "md", low: "lo" };
  const lab = { high: "High Risk", medium: "Moderate Risk", low: "Low Risk" };
  const topHits = (d.indicators || []).slice(0, 3);

  resDiv.innerHTML = `
    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px">
        <b style="font-size:13px;color:var(--text)">${company ? escapeHtml(company) : "Verification Results"}</b>
        <span class="badge ${cls[L]}">${lab[L]}</span>
      </div>

      <div style="display:flex;justify-content:space-between;align-items:baseline">
        <span style="font-size:12px;color:var(--text-muted)">Risk Score</span>
        <span style="font-size:18px;font-weight:600;color:var(--text);font-variant-numeric:tabular-nums">${d.score}<span style="font-size:12px;color:var(--text-muted);font-weight:400">/100</span></span>
      </div>
      <div class="meter-track">
        <div class="meter-fill" style="width:${d.score}%;background:${col[L]}"></div>
      </div>

      <div style="display:flex;justify-content:space-between;font-size:11.5px;color:var(--text-muted);margin-top:6px;font-variant-numeric:tabular-nums">
        <span>Text Analysis: ${d.ml_score != null ? d.ml_score + "%" : "N/A"}</span>
        <span>Rules & Domain: ${d.rule_score}%</span>
      </div>
    </div>

    <div style="font-size:11px;font-weight:600;letter-spacing:0.05em;text-transform:uppercase;color:var(--text-muted)">Findings (${d.indicators.length})</div>
    <ul>
      ${topHits.length ? topHits.map((h) => `
        <li>
          <div>
            <b>${escapeHtml(h.title)}</b>
            <small>${escapeHtml(h.detail)}</small>
          </div>
          <span class="badge ${h.severity === "high" ? "hi" : "md"}">${escapeHtml(h.severity)}</span>
        </li>
      `).join("") : "<li><span>No risk indicators found.</span></li>"}
    </ul>
  `;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}
