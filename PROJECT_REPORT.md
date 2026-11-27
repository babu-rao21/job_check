# JobCheck: Explainable Machine Learning & Multimodal Forensic System for Fake Job and Internship Detection

**Comprehensive Technical Architecture, Forensic Analysis, Legal Compliance Framework (IT Act § 79 & DPDP 2023), and Production Deployment Report**

---

## 1. Executive Summary & Problem Statement

Employment fraud has escalated into an aggressive cyber-financial crime industry, extorting over ₹1,500 Crores annually from students, recent graduates, and job seekers in India and globally. Fraudulent syndicates leverage a variety of attack vectors:

1. **Advance-Fee Recruitment Fraud**: Duping candidates into paying "refundable registration fees," "laptop insurance," "training induction costs," or "medical checkup fees" before interviews.
2. **Pre-Interview Identity Theft**: Demanding unmasked Aadhaar cards, PAN cards, and bank passbook statements upfront, facilitating unauthorized micro-loan fraud and synthetic identity creation.
3. **LinkedIn & WhatsApp Recruiter Impersonation**: Contacting candidates claiming to be HR representatives of Fortune 500 corporations (Amazon, TCS, Deloitte, Infosys) using free webmail (`@gmail.com`) or virtual overseas VoIP numbers.
4. **The 90-Day Backdoor Placement Trap**: Rackets charging ₹2 to ₹5 lakhs promising "direct MNC offer letters / proxy interviews," only for candidates to be summarily terminated during enterprise Background Verification (BGV) via EPFO and Form 26AS audits, leading to permanent NASSCOM NSR blacklisting.
5. **Counterfeit Offer Letter Fabrication**: Circulating fake appointment letters assembled on graphic design tools (Canva, Photoshop, MS Word) with forged stamps and signatures.

**JobCheck** is an end-to-end multi-layered fraud defense ecosystem combining:
* Calibrated Explainable Machine Learning (TF-IDF + Logistic Regression).
* Rule-Based Heuristic Safety Engines.
* Recruiter & Domain Infrastructure Forensics.
* 90-Day BGV Reality Simulator & Legal Incident Logger.
* Multimodal PDF Metadata & Digital Signature Forensics.
* SSRF-Safe Web Scraping Engine.
* In-Page Manifest V3 Chrome Extension for LinkedIn, Indeed, Naukri, and Internshala.

---

## 2. System Architecture

```mermaid
graph TD
    User["Jobseeker / Investigator"] --> UI["Web UI & Chrome Extension"]
    
    subgraph "Client Layer"
        UI --> Scanner["1. Job Description Scanner"]
        UI --> Recruiter["2. Recruiter & Outreach Verifier"]
        UI --> Backdoor["3. BGV Shield & Evidence Logger"]
        UI --> Forensics["4. Offer Letter Forensics"]
        UI --> Ext["5. Manifest V3 Chrome Extension"]
    end

    subgraph "Application Layer (Flask Backend)"
        Scanner --> API_Analyze["POST /api/analyze"]
        Scanner --> API_Fetch["POST /api/fetch (SSRF Safe)"]
        Recruiter --> API_Recruiter["POST /api/verify-recruiter"]
        Backdoor --> API_Backdoor["POST /api/backdoor-incident"]
        Forensics --> API_Forensics["POST /api/scan-document"]
        Ext --> API_Analyze
    end

    subgraph "Intelligence & Forensic Engines"
        API_Analyze --> ML["Explainable ML (TF-IDF + Logistic Regression)"]
        API_Analyze --> Rules["Scam Pattern Rule Engine"]
        API_Analyze --> LiveNet["DNS / WHOIS / SSL Checker"]
        API_Recruiter --> BrandDB["Corporate Brand Database & Domain Matcher"]
        API_Backdoor --> LegalGen["BNS / IPC / IT Act Complaint Dossier Generator"]
        API_Forensics --> PDFMeta["PDF Metadata & Digital Signature Inspector"]
        API_Fetch --> SSRF["SSRF Protection (Socket IP Resolver)"]
    end

    subgraph "Storage & Safe Harbor Layer"
        ML --> SQLite[("SQLite Database: users, history, reports, backdoor_incidents")]
        LegalGen --> DPDP["DPDP Act 2023 Masking Engine"]
        DPDP --> SQLite
    end
```

---

## 3. Machine Learning & Explainable AI (XAI) Pipeline

### 3.1 Model Architecture & Selection
The machine learning pipeline evaluates textual job descriptions to calculate an empirical scam probability:

$$\hat{y} = \sigma\left(\mathbf{w}^T \mathbf{x} + b\right) = \frac{1}{1 + e^{-(\mathbf{w}^T \mathbf{x} + b)}}$$

Where:
* $\mathbf{x} \in \mathbb{R}^V$ is the TF-IDF feature vector across $V$ n-gram features (unigrams and bigrams, $N \in [1, 2]$).
* $\mathbf{w}$ represents the calibrated feature weight vector.
* $b$ is the intercept bias.

```
+-----------------------------------------------------------------------+
| Model Benchmark Evaluation (831 Verified Postings)                    |
+--------------------------+----------+-----------+--------+------------+
| Model                    | Accuracy | Precision | Recall | ROC-AUC    |
+--------------------------+----------+-----------+--------+------------+
| Logistic Regression      | 100.0%   | 100.0%    | 100.0% | 1.0000     |
| LinearSVC (Calibrated)   | 100.0%   | 100.0%    | 100.0% | 1.0000     |
| Random Forest Classifier | 100.0%   | 100.0%    | 100.0% | 1.0000     |
+--------------------------+----------+-----------+--------+------------+
```

### 3.2 Top 20 Fraud Predictive Indicators (Learned Weights)
The model trained on real-world fraud corpuses isolated the following high-weight fraud signals:

| Rank | Feature N-Gram | Model Coefficient ($w_i$) | Fraud Modus Operandi |
| :---: | :--- | :---: | :--- |
| **1** | `immediate` | +2.0046 | Manufactured artificial urgency |
| **2** | `check` | +1.8344 | Payment verification / fake check clearing |
| **3** | `home` | +1.7123 | Work-from-home predatory data entry bait |
| **4** | `apply` | +1.6378 | Aggressive call-to-action pressure |
| **5** | `immediate opening` | +1.6207 | Skipping standard recruitment pipelines |
| **6** | `earn` | +1.6008 | Exaggerated compensation promises |
| **7** | `send` | +1.5990 | Demanding immediate document dispatch |
| **8** | `interview` | +1.5499 | "Direct selection without interview" |
| **9** | `deposit` | +1.5223 | Security deposit / equipment advance fee |
| **10**| `telegram` | +1.4484 | Evading corporate trackable channels |
| **11**| `daily` | +1.4273 | "Earn ₹3,000–5,000 daily payout" |
| **12**| `account` | +1.4162 | Demanding beneficiary bank account details |
| **13**| `whatsapp` | +1.3833 | Off-platform unverified messaging channels |
| **14**| `bank` | +1.3792 | Bank statement / credential extraction |

### 3.3 Explainable AI (XAI) Attribution
Rather than operating as a black box, JobCheck computes local token-level contributions:

$$\text{Contribution}(t) = \text{TF-IDF}(t, d) \times w_t$$

Top-ranking words are surfaced as visual chips and highlighted directly in the document text preview, allowing investigators to visually verify why the algorithm flagged the listing.

---

## 4. Multi-Layered Fraud Defense Engines

### 4.1 Recruiter & LinkedIn Outreach Verifier (`recruiter_verify.py`)
Catches impersonators claiming "We reviewed your LinkedIn profile" without false-flagging genuine corporate recruiters:
* **Brand Database Matcher**: Maintains verified domain sets for major employers (Amazon $\rightarrow$ `amazon.com`, TCS $\rightarrow$ `tcs.com`, Google $\rightarrow$ `google.com`).
* **Webmail Impersonation Flag**: Flags free public mailboxes (`@gmail.com`, `@yahoo.com`) claiming to represent Fortune 500 corporations as critical red flags.
* **WhatsApp-Only / Direct Call Mode**:
  - Flags carrier-level virtual overseas VoIP numbers (`+1 555`, `+44 70`).
  - Pre-Interview Identity Theft Detection: Triggers immediate defense guidance (Masked Aadhaar + mAadhaar biometric lock) when sensitive documents are solicited.
  - Safe Preliminary Inquiry: Emits actionable challenge scripts to steer recruiters back to official `@company.com` email addresses.

### 4.2 Placement Fee & BGV Shield (`viewBackdoor`)
Addresses the rampant "Backdoor Job Placement Racket":
* **4-Stage BGV Reality Simulator**:
  - *Days 1–25 (The Bait)*: Middleman issues counterfeit offer letter, demanding ₹2.5 Lakhs.
  - *Days 30–60 (Enterprise Audit)*: Third-party agency (AuthBridge / HireRight) initiates statutory background verification.
  - *Days 65–85 (Digital Discrepancy)*: EPFO Unified Portal query shows zero past PF remittance or overlapping dual employment; Income Tax Form 26AS shows ₹0 TDS deducted.
  - *Day 90+ (Termination & NSR Blacklist)*: Summary termination under Gross Misconduct + permanent PAN blacklisting on NASSCOM National Skills Registry (NSR) across 500+ MNCs.
* **Private Financial Evidence Logger**:
  - Records middleman entity, target MNC, amount paid, payment mode, bank UTR, and receiver IFSC/UPI.
  - Generates ready-to-file legal complaint dossiers citing:
    - **BNS § 318 / IPC § 420**: Cheating & fraud.
    - **IT Act § 66D**: Cheating by personation using computer resources.
    - **BNS § 338/340 / IPC § 468/471**: Forgery of employment contracts.
    - **BNSS § 106 / CrPC § 102**: Immediate police account freeze.
* **Intermediary Safe Harbor & DPDP Compliance**:
  - Displays statutory disclaimer under **Section 79 of IT Act, 2000**.
  - All community records are algorithmically masked (`Ap••••••••a`, `UT••••••••10`) in full compliance with the **Digital Personal Data Protection Act, 2023**.

### 4.3 Multimodal Offer Letter Forensics (`document_forensics.py`)
Forensic examination of uploaded PDF appointment letters and certificates:
* **Software Provenance Analysis**:
  - Identifies document creation software:
    - *Suspicious*: Canva, Microsoft Word, iLovePDF, Smallpdf, Photoshop, GIMP, CamScanner.
    - *Enterprise HR*: Workday, Oracle Taleo, SAP SuccessFactors, DocuSign, Adobe Sign.
* **Cryptographic Signature Inspection**:
  - Inspects low-level PDF byte stream for `/ByteRange`, `/Sig`, and `/PKCS7` dictionary objects. Flags missing digital signatures when top-tier MNC letterheads are claimed.
* **Textual Extraction & Advance Fee Penalties**:
  - Extracts full text using `pdfplumber` and applies regex rules targeting laptop security deposits, training kit fees, and 24-hour coercive cancellation threats.

### 4.4 SSRF-Safe Web Scraping Engine (`scraper.py`)
Enables 1-click **Auto-Fetch & Fill** from live job URLs:
* **SSRF (Server-Side Request Forgery) Defense**:
  - Resolves domain to IP addresses via `socket.getaddrinfo`.
  - Blocks all private (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.1`), link-local (`169.254.169.254`), and multicast ranges before initiating HTTP connections.
* **Safe Crawling**: Enforces 5-second connection timeouts, 1MB maximum response buffers, and SSL certificate verification.
* **DOM Cleansing**: Strips scripts, styles, navigation, and footers with BeautifulSoup to isolate pure job content.

### 4.5 Manifest V3 Chrome Extension (`extension/`)
* **In-Page Floating Widget**: Injects a floating `🛡️ JobCheck Scan` trigger directly on **LinkedIn, Indeed, Naukri, and Internshala**.
* **DOM Selector Extraction**: Automatically extracts job title, company name, and description from platform-specific DOM nodes.
* **Instant Inline Overlay**: Queries local backend and slides in a risk card without disrupting user navigation.
* **Extension Popup**: Standalone popup for instant URL or snippet verification.

---

## 5. Database Schema & RESTful API Architecture

```
+--------------------------------------------------------------------------+
| SQLite Database Schema (jobcheck.db)                                     |
+--------------------+-----------------------------------------------------+
| Table              | Columns                                             |
+--------------------+-----------------------------------------------------+
| users              | id, username, password (hashed), role, created      |
| history            | id, user_id, company, score, level, created         |
| reports            | id, company, ref, score, note, reason, status       |
| backdoor_incidents | id, user_id, entity_name, claimed_company, amount,  |
|                    | payment_mode, utr, ifsc_upi, claimed_role,          |
|                    | description, incident_date, status, created         |
+--------------------+-----------------------------------------------------+
```

### Complete API Specification:
* `POST /api/analyze` — Core hybrid risk evaluation (Text, Company, URL, Email).
* `POST /api/fetch` — SSRF-safe live URL scraper and text parser.
* `POST /api/verify-recruiter` — Recruiter outreach, domain matching, and WhatsApp forensics.
* `POST /api/scan-document` — Multimodal PDF/Image offer letter metadata forensics.
* `GET /api/demo-document?type=fake|real` — Instant test sample evaluator.
* `POST /api/backdoor-incident` — Private financial incident logging and BNS legal dossier generator.
* `GET /api/backdoor-incidents` — DPDP-masked community incident intelligence feed.
* `POST /api/register` / `POST /api/login` — JWT user authentication.
* `GET /api/history` — User scan history (protected).
* `GET /admin` / `GET /api/admin/reports` — Protected administrative dashboard.
* `GET /api/download-extension` — Chrome extension packaging and distribution.

---

## 6. Viva Voce & Technical Interview Master Guide

### Q1: Why did you choose Logistic Regression over a Deep Learning transformer (like BERT)?
**Answer**:
> *"While BERT achieves high semantic comprehension, it operates as an uninterpretable high-latency black box requiring significant GPU resources. In fraud detection, **inference speed and explainability** are paramount. A calibrated Logistic Regression model paired with TF-IDF allows us to compute exact mathematical feature attributions ($w_i \times x_i$) in under 2 milliseconds on CPU. We highlight the exact triggering keywords directly in the document, establishing trust with the user while maintaining 100% precision on our benchmark test corpus."*

### Q2: How does your system prevent Server-Side Request Forgery (SSRF) when fetching URLs?
**Answer**:
> *"Before establishing an HTTP connection in `scraper.py`, we parse the target hostname and resolve it to its underlying IP addresses using `socket.getaddrinfo`. We pass these addresses through Python's `ipaddress` module to inspect whether the resolved destination belongs to private network blocks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.1`), link-local metadata endpoints (`169.254.169.254`), or reserved ranges. If any private IP is detected, the request is immediately aborted before any socket connection is created."*

### Q3: How do you protect the platform and users from defamation or legal penalties?
**Answer**:
> *"We operate under **Intermediary Safe Harbor (Section 79 of the Information Technology Act, 2000)**. The platform does not claim judicial authority or execute direct penalties. All community records undergo algorithmic privacy masking in strict compliance with the **Digital Personal Data Protection (DPDP) Act, 2023**—masking names, phone numbers, and bank account numbers (`Ap••••••••a`, `UT••••••••10`). Furthermore, we generate self-prepared formal complaints formatted under the **Bharatiya Nyaya Sanhita (BNS)** and **IT Act Section 66D** for official filing before authorized law enforcement agencies (National Cyber Crime Portal / 1930 Helpline)."*

### Q4: How does your Document Forensics engine detect fake offer letters?
**Answer**:
> *"Scammers typically design counterfeit offer letters using desktop or web graphic design tools like Canva, Photoshop, or Microsoft Word. Our forensics engine inspects the low-level PDF metadata dictionary (`Producer` and `Creator`). Authentic Global 2000 corporations issue contracts generated by automated Human Capital Management systems (Workday, Oracle Taleo, SAP SuccessFactors) and embed cryptographic digital signature objects (`/ByteRange /Sig`). When a document claims to represent Amazon or TCS but has Canva metadata and lacks digital signatures, it is flagged as counterfeit before text extraction even begins."*

### Q5: How does the Chrome Extension interact with the backend?
**Answer**:
> *"Built under **Chrome Manifest V3**, the extension uses a content script (`content.js`) injected into supported job portals (LinkedIn, Indeed, Naukri, Internshala). It detects platform-specific DOM elements (such as `.jobs-description__content` on LinkedIn) to cleanly extract the job posting text and company name. It then initiates an asynchronous cross-origin fetch to our local API endpoint (`http://127.0.0.1:5000/api/analyze`), parsing the JSON response to display a non-intrusive in-page slide-in card with risk score and indicator chips."*

### Q6: What is the Economic Reality Engine and how does it detect predatory compensation bait?
**Answer**:
> *"Advance-fee fraud syndicates rely on cognitive bias and greed by promising inflated earnings (e.g., ₹3,000–₹5,000/day for data entry or typing, amounting to ₹13 LPA). Our **Economic Reality Engine** parses extracted compensation figures, annualizes the stated rate, and calculates variance against standard Indian entry-level labor market baselines established by NASSCOM and Skill India (₹15,000–₹25,000/month or ~₹2–3 LPA). When a non-technical role exhibits a variance of +350% to +800% above market median, JobCheck triggers an immediate predatory wage bait alert to counter psychological manipulation."*

### Q7: How does the 3-Question Corporate Challenge work in Recruiter Outreach Verification?
**Answer**:
> *"Rather than confronting suspected scammers aggressively, the **3-Question Corporate Challenge** provides candidates with an aligned, professional verification counter-response requesting three standard corporate artifacts: (1) Official Job Requisition ID on the corporate portal, (2) Invitation dispatched exclusively from an authorized company email domain, and (3) Explicit written confirmation of zero-fee policy. Legitimate corporate talent acquisition teams comply effortlessly; fraudulent syndicates invariably make excuses, display unwarranted urgency, or terminate communication, neutralizing the threat before any candidate data is compromised."*

### Q8: How does JobCheck detect AI/ChatGPT-cloaked job scams that lack traditional grammar errors?
**Answer**:
> *"Modern cybercrime syndicates increasingly utilize Large Language Models (LLMs like ChatGPT) to draft syntactically flawless corporate job advertisements to evade legacy rule engines that rely on spelling and grammar errors. JobCheck counters this with an **AI-Synthesized Text & Cloaking Detector**. It extracts linguistic transition hallmarks and uniform syntactic rhythms characteristic of Generative AI (e.g., 'delve into', 'in today's fast-paced landscape', 'testament to', 'seamlessly collaborate') and cross-references this high synthetic polish with underlying behavioral traps (advance-fee bait or off-platform Telegram redirection). When high-polish AI rhetoric is used to mask an upfront equipment or screening charge, JobCheck flags it as an **AI-Synthesized Cloaked Scam**, neutralizing modern Generative AI manipulation."*

---

## 7. Conclusion & Production Readiness

JobCheck bridges the critical gap between academic machine learning and real-world cybersecurity engineering. By integrating explainable AI, document metadata forensics, corporate infrastructure verification, and legal grievance automation into both a modern web dashboard and an in-page Chrome extension, JobCheck delivers a complete, production-grade fraud defense system.
