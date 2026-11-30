(function () {
  if (document.getElementById("jobcheck-floating-pill")) return;

  const esc = (s) => String(s || "").replace(/[&<>"]/g, (c) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;"
  }[c]));

  const markSvg = '<svg width="18" height="18" viewBox="0 0 32 32" fill="none" aria-hidden="true"><rect width="32" height="32" rx="8" fill="#3B82F6"/><path d="M9.5 11.5V17.5L13.5 21.5L22.5 11" stroke="#FFFFFF" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>';

  const pill = document.createElement("button");
  pill.id = "jobcheck-floating-pill";
  pill.type = "button";
  pill.setAttribute("aria-label", "Verify job posting with JobCheck");
  pill.innerHTML = `${markSvg}<span><b style="font-weight:700">Job</b><span style="font-weight:500;color:#D1D5DB">Check</span></span>`;
  document.body.appendChild(pill);

  let card = null;

  function closeCard() {
    if (card) card.style.display = "none";
  }

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && card && card.style.display !== "none") {
      closeCard();
    }
  });

  pill.onclick = async () => {
    if (card && card.style.display !== "none") {
      closeCard();
      return;
    }

    if (!card) {
      card = document.createElement("div");
      card.id = "jobcheck-slideover-card";
      card.setAttribute("role", "dialog");
      card.setAttribute("aria-label", "JobCheck Verification Results");
      document.body.appendChild(card);
    }

    card.style.display = "block";
    card.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;border-bottom:1px solid #2A3441;padding-bottom:10px">
        <div style="display:flex;align-items:center;gap:8px;color:#FFFFFF;font-weight:600;font-size:13.5px">${markSvg}<span>JobCheck Analysis</span></div>
        <button class="jc-close-btn" id="jcClose" aria-label="Close">&times;</button>
      </div>
      <div style="color:#9CA3AF;font-size:12.5px;padding:12px 0">
        Checking job posting signals…
      </div>
    `;

    document.getElementById("jcClose").onclick = closeCard;

    const jobData = extractJobDetails();

    try {
      const resp = await fetch("http://127.0.0.1:5000/api/analyze", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: jobData.text,
          company: jobData.company,
          url: window.location.href
        })
      });
      const d = await resp.json();
      if (!resp.ok) throw new Error(d.error || "Analysis failed.");

      renderInPageResult(d, jobData.company);
    } catch (err) {
      card.innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;border-bottom:1px solid #2A3441;padding-bottom:8px">
          <b style="color:#EF4444;font-size:13.5px">Verification Unavailable</b>
          <button class="jc-close-btn" id="jcClose" aria-label="Close">&times;</button>
        </div>
        <p style="color:#FCA5A5;font-size:12.5px;margin:0 0 8px">${esc(err.message)}</p>
        <small style="color:#9CA3AF;display:block">Ensure the JobCheck local service is running at http://127.0.0.1:5000</small>
      `;
      document.getElementById("jcClose").onclick = closeCard;
    }
  };

  function extractJobDetails() {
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
      }
    }

    if (!text) {
      const sel = window.getSelection().toString().trim();
      text = sel.length > 20 ? sel : (document.body ? document.body.innerText.slice(0, 3000) : "");
    }

    return { company, title, text };
  }

  function renderInPageResult(d, company) {
    const isBad = d.level === "high";
    const isWarn = d.level === "medium";
    const badgeBg = isBad ? "rgba(239,68,68,0.14)" : isWarn ? "rgba(245,158,11,0.14)" : "rgba(34,197,94,0.14)";
    const badgeColor = isBad ? "#EF4444" : isWarn ? "#F59E0B" : "#22C55E";
    const levelLabel = isBad ? "High Risk" : isWarn ? "Moderate Risk" : "Low Risk";

    const indicatorsHtml = (d.indicators || []).slice(0, 3).map((h) => `
      <div style="background:#0B0F14;border:1px solid #2A3441;border-radius:6px;padding:8px 10px;margin-bottom:6px;font-size:12px">
        <b style="color:#FFFFFF;font-weight:500">${esc(h.title)}</b>
        <small style="display:block;color:#9CA3AF;font-size:11.5px;margin-top:2px">${esc(h.detail)}</small>
      </div>
    `).join("");

    card.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;border-bottom:1px solid #2A3441;padding-bottom:10px">
        <div style="display:flex;align-items:center;gap:8px;color:#FFFFFF;font-weight:600;font-size:13.5px">${markSvg}<span>Verification Results</span></div>
        <button class="jc-close-btn" id="jcClose" aria-label="Close">&times;</button>
      </div>

      <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:10px">
        <span style="font-weight:600;color:#FFFFFF;font-size:13px">${esc(company || "Job Listing")}</span>
        <span style="background:${badgeBg};color:${badgeColor};padding:2px 9px;border-radius:9999px;font-size:11.5px;font-weight:500">${levelLabel}</span>
      </div>

      <div style="padding:12px;background:#0B0F14;border:1px solid #2A3441;border-radius:8px;margin-bottom:12px">
        <div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:8px">
          <span style="font-size:12px;color:#9CA3AF">Risk Score</span>
          <span style="font-size:20px;font-weight:600;color:#FFFFFF;font-variant-numeric:tabular-nums">${d.score}<span style="font-size:12px;color:#9CA3AF;font-weight:400">/100</span></span>
        </div>
        <div style="height:6px;background:#1E293B;border-radius:9999px;overflow:hidden">
          <div style="height:100%;width:${d.score}%;background:${badgeColor};border-radius:9999px"></div>
        </div>
      </div>

      <div style="font-size:11px;font-weight:600;letter-spacing:0.05em;text-transform:uppercase;color:#9CA3AF;margin-bottom:6px">Findings (${(d.indicators || []).length})</div>
      ${indicatorsHtml || '<div style="color:#9CA3AF;font-size:12px;padding:6px 0">No risk signals detected.</div>'}

      <div style="margin-top:12px;padding-top:10px;border-top:1px solid #2A3441;text-align:right">
        <a href="http://127.0.0.1:5000" target="_blank" rel="noopener" style="color:#3B82F6;font-size:12.5px;text-decoration:none;font-weight:500">Open in JobCheck</a>
      </div>
    `;

    document.getElementById("jcClose").onclick = closeCard;
  }
})();
