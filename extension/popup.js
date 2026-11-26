const API_URL = "http://127.0.0.1:5000/api/analyze";

document.getElementById("btnScanTab").onclick = async () => {
  const btn = document.getElementById("btnScanTab");
  btn.disabled = true;
  btn.textContent = "Scanning active tab…";

  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (!tab || !tab.id) throw new Error("No active tab found.");

    const results = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: extractJobFromDOM
    });

    const jobData = results && results[0] && results[0].result ? results[0].result : null;
    if (!jobData || (!jobData.text && !jobData.title)) {
      throw new Error("Could not detect a job posting on this page. Try pasting text below.");
    }

    await analyzeJob(jobData.text, jobData.company, tab.url);
  } catch (err) {
    alert(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "🔍 Scan Current Job Page";
  }
};

document.getElementById("btnScanManual").onclick = async () => {
  const text = document.getElementById("popText").value.trim();
  const company = document.getElementById("popCompany").value.trim();
  if (!text) {
    alert("Please paste some job text first.");
    return;
  }
  const btn = document.getElementById("btnScanManual");
  btn.disabled = true;
  btn.textContent = "Analyzing…";
  try {
    await analyzeJob(text, company, "");
  } catch (err) {
    alert(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = "Analyze Pasted Text";
  }
};

function extractJobFromDOM() {
  let company = "";
  let title = "";
  let text = "";

  // LinkedIn
  const liDesc = document.querySelector(".jobs-description__content") || document.querySelector(".jobs-box__html-content") || document.querySelector("#job-details");
  if (liDesc) {
    text = liDesc.innerText;
    const coEl = document.querySelector(".job-details-jobs-unified-top-card__company-name") || document.querySelector(".jobs-unified-top-card__company-name");
    if (coEl) company = coEl.innerText.trim();
    const tEl = document.querySelector(".job-details-jobs-unified-top-card__job-title") || document.querySelector("h1");
    if (tEl) title = tEl.innerText.trim();
  }

  // Indeed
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

  // Naukri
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

  // Fallback: Selected text or document body text snippet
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
  const col = { high: "var(--bad)", medium: "var(--warn)", low: "var(--ok)" };
  const cls = { high: "hi", medium: "md", low: "lo" };
  const lab = { high: "High Risk Scam", medium: "Suspicious", low: "Low Risk (Likely Safe)" };
  const C = 2 * Math.PI * 55 * 0.5;

  const topHits = (d.indicators || []).slice(0, 3);

  resDiv.innerHTML = `
    <div style="background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px;margin-bottom:10px">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">
        <b style="font-size:13px;color:var(--ink)">${company ? escapeHtml(company) : "Job Posting Result"}</b>
        <span class="badge ${cls[L]}">${lab[L]}</span>
      </div>

      <div class="gauge">
        <svg viewBox="0 0 140 80">
          <path d="M15 70A55 55 0 0 1 125 70" fill="none" stroke="#18333e" stroke-width="10" stroke-linecap="round"/>
          <path d="M15 70A55 55 0 0 1 125 70" fill="none" stroke="${col[L]}" stroke-width="10" stroke-linecap="round"
                stroke-dasharray="${C}" stroke-dashoffset="${C * (1 - d.score / 100)}"/>
        </svg>
        <div class="n">
          <b class="${cls[L]}">${d.score}%</b>
          <span>Scam Risk</span>
        </div>
      </div>

      <div style="display:flex;justify-content:space-between;font-size:11px;color:var(--mute);margin-top:4px">
        <span>ML Model: ${d.ml_score != null ? d.ml_score + "%" : "N/A"}</span>
        <span>Rules: ${d.rule_score}%</span>
      </div>
    </div>

    <div style="font-size:11.5px;font-weight:700;color:var(--mute);margin-bottom:4px">KEY RISK INDICATORS (${d.indicators.length})</div>
    <ul>
      ${topHits.length ? topHits.map(h => `
        <li>
          <div>
            <b>${escapeHtml(h.title)}</b>
            <small>${escapeHtml(h.detail)}</small>
          </div>
          <span class="badge ${h.severity === 'high' ? 'hi' : 'md'}">${h.severity}</span>
        </li>
      `).join("") : '<li>No obvious red flags detected.</li>'}
    </ul>
  `;
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}
