(function () {
  if (document.getElementById("jobcheck-floating-pill")) return;

  // Create floating trigger button
  const pill = document.createElement("button");
  pill.id = "jobcheck-floating-pill";
  pill.innerHTML = `<span>🛡️</span> <span>JobCheck Scan</span>`;
  document.body.appendChild(pill);

  let card = null;

  pill.onclick = async () => {
    if (card && card.style.display !== "none") {
      card.style.display = "none";
      return;
    }

    if (!card) {
      card = document.createElement("div");
      card.id = "jobcheck-slideover-card";
      document.body.appendChild(card);
    }

    card.style.display = "block";
    card.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;border-bottom:1px solid #18333e;padding-bottom:8px">
        <b style="color:#5cc8e0;font-size:14px">🛡️ JobCheck Scanner</b>
        <button class="jc-close-btn" id="jcClose">✕</button>
      </div>
      <div style="color:#7d96a1;font-size:12.5px;text-align:center;padding:16px 0">
        Scanning current job posting…
      </div>
    `;

    document.getElementById("jcClose").onclick = () => { card.style.display = "none"; };

    // Extract job details from current page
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
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
          <b style="color:#ef6f61">Scan Error</b>
          <button class="jc-close-btn" id="jcClose">✕</button>
        </div>
        <p style="color:#ff988c;font-size:12px">${err.message}</p>
        <small style="color:#7d96a1">Make sure the JobCheck local backend is running at http://127.0.0.1:5000</small>
      `;
      document.getElementById("jcClose").onclick = () => { card.style.display = "none"; };
    }
  };

  function extractJobDetails() {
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
      }
    }

    // Fallback selection / body
    if (!text) {
      const sel = window.getSelection().toString().trim();
      text = sel.length > 20 ? sel : (document.body ? document.body.innerText.slice(0, 3000) : "");
    }

    return { company, title, text };
  }

  function renderInPageResult(d, company) {
    const isBad = d.level === "high";
    const isWarn = d.level === "medium";
    const badgeBg = isBad ? "#ef6f6125" : isWarn ? "#e3a94a25" : "#4cc38a25";
    const badgeColor = isBad ? "#ef6f61" : isWarn ? "#e3a94a" : "#4cc38a";
    const levelLabel = isBad ? "High Risk Scam" : isWarn ? "Suspicious" : "Likely Safe";

    const indicatorsHtml = (d.indicators || []).slice(0, 3).map(h => `
      <div style="background:#0c1d24;border:1px solid #18333e;border-radius:6px;padding:6px 10px;margin-bottom:6px;font-size:12px">
        <b style="color:#eaf1f4">${h.title}</b>
        <small style="display:block;color:#7d96a1;font-size:11px;margin-top:2px">${h.detail}</small>
      </div>
    `).join("");

    card.innerHTML = `
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;border-bottom:1px solid #18333e;padding-bottom:8px">
        <b style="color:#5cc8e0;font-size:14px">🛡️ JobCheck Risk Report</b>
        <button class="jc-close-btn" id="jcClose">✕</button>
      </div>

      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px">
        <span style="font-weight:700;font-size:13px">${company || "Job Listing"}</span>
        <span style="background:${badgeBg};color:${badgeColor};padding:3px 8px;border-radius:12px;font-size:11px;font-weight:700">${levelLabel}</span>
      </div>

      <div style="text-align:center;padding:10px 0;background:#0c1d24;border-radius:8px;margin-bottom:10px">
        <div style="font-size:28px;font-weight:800;color:${badgeColor}">${d.score}%</div>
        <div style="font-size:11px;color:#7d96a1;text-transform:uppercase">Fraud Probability</div>
      </div>

      <div style="font-size:11px;font-weight:700;color:#7d96a1;margin-bottom:6px">KEY FINDINGS:</div>
      ${indicatorsHtml || '<div style="color:#7d96a1;font-size:12px">No major red flags detected.</div>'}

      <div style="margin-top:12px;text-align:center">
        <a href="http://127.0.0.1:5000" target="_blank" style="color:#5cc8e0;font-size:12px;text-decoration:none;font-weight:600">Open Full Dossier in JobCheck ↗</a>
      </div>
    `;

    document.getElementById("jcClose").onclick = () => { card.style.display = "none"; };
  }
})();
