# JobCheck: Fake Job, Internship & Employment Verification Platform
## Complete Project Report & System Specification

### 1. Executive Summary
JobCheck is a hybrid Machine Learning (TF-IDF + Logistic Regression) and Rule-Based Employment Verification Platform designed to safeguard students, recent graduates, and job seekers from recruitment scams, phishing campaigns, fake internships, and manipulated offer letters.

### 2. Core Architecture & Modules
- **Module 1: Job Scam Risk Analysis** (NLP feature extraction, salary sanity check, urgent scam pattern matching)
- **Module 2: ML Prediction Engine** (Trained on real/fake job postings dataset via Scikit-Learn TF-IDF + Logistic Regression)
- **Module 3: Rule-Based Detection Engine** (Registration fee traps, security deposits, WhatsApp/Telegram redirection flags)
- **Module 4: Recruiter Verification** (Corporate domain MX lookup, free email heuristics, message parsing)
- **Module 5: Company Verification** (Domain age, web reachability, SSL/DNS posture, registrar scrutiny)
- **Module 6 & 7: Offer Letter Audit & Document Forensics** (PDF metadata scrutiny, author modification history, font tampering)
- **Module 8: Chrome Browser Extension** (One-click instant DOM scanning via Manifest V3)
- **Module 9: Incident & Risk Reports System** (Auditable report archive with exportable PDF summaries)

### 3. Recommended UI Sitemap
1. **Overview / Executive Dashboard**: Real-time scam threat index, recent scans, risk breakdown metrics, quick scan widget.
2. **Job Scanner (Deep Analysis & ML Inspection)**: Paste description/URL, instant ML confidence score + rule flags + phrase highlights.
3. **Recruiter & Company Verifier**: Cross-checks recruiter email/LinkedIn against authenticated company domain & MX records.
4. **Offer Letter Forensic Audit**: Drag-and-drop PDF offer letters for metadata, signature integrity, and font/layout anomalies.
5. **Comprehensive Verification Report**: Detailed case file with composite trust score, itemized risks, and guidance checklist.
