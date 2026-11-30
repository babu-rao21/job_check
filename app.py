import os, sqlite3, math, joblib
from flask import Flask, request, jsonify, send_from_directory, g
from flask_cors import CORS
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity, verify_jwt_in_request
from werkzeug.security import generate_password_hash, check_password_hash
from rules import run_rules, FREE
from verify import verify_company
from recruiter_verify import verify_recruiter_outreach, identify_known_brand, extract_email_domain
from document_forensics import evaluate_document
from scraper import fetch_job_url

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
DB = os.path.join(BASE_DIR, "jobcheck.db")
MODEL_PATH = os.path.join(BASE_DIR, "model.joblib")

app = Flask(__name__, static_folder=STATIC_DIR)
CORS(app)
app.config["JWT_SECRET_KEY"] = os.environ.get("JWT_SECRET_KEY", "jobcheck-super-secret-jwt-key-2026-secure-token")
jwt = JWTManager(app)
MODEL = None
def get_model():
    global MODEL
    if MODEL is None and os.path.exists(MODEL_PATH):
        try:
            MODEL = joblib.load(MODEL_PATH)
        except Exception:
            pass
    return MODEL

def explain_ml(model, text):
    """Return top 5 words/phrases contributing most to fraud score."""
    if not model or not text:
        return []
    try:
        tfidf = getattr(model, "named_steps", {}).get("tfidf")
        clf = getattr(model, "named_steps", {}).get("clf")
        if not tfidf or not clf:
            return []
        coef = None
        if hasattr(clf, "coef_"):
            coef = clf.coef_[0]
        elif hasattr(clf, "calibrated_classifiers_"):
            import numpy as np
            coef = np.mean([cc.estimator.coef_[0] for cc in clf.calibrated_classifiers_], axis=0)
        if coef is None:
            return []
        vec = tfidf.transform([text])
        _, cols = vec.nonzero()
        feature_names = tfidf.get_feature_names_out()
        contribs = []
        for c in cols:
            val = vec[0, c]
            weight = coef[c]
            score = float(val * weight)
            if score > 0:
                contribs.append({"word": str(feature_names[c]), "score": round(score, 4), "contribution": round(score, 4)})
        contribs.sort(key=lambda x: x["score"], reverse=True)
        return contribs[:5]
    except Exception:
        return []

def mask_text(val, show_start=2, show_end=2):
    if not val:
        return "••••"
    s = str(val).strip()
    if len(s) <= 4:
        return "•" * len(s)
    if len(s) <= show_start + show_end:
        return s[0] + ("•" * (len(s) - 2)) + s[-1]
    return s[:show_start] + ("•" * max(3, len(s) - show_start - show_end)) + s[-show_end:]

def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB); g.db.row_factory = sqlite3.Row
        g.db.execute("CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL, password TEXT NOT NULL, role TEXT DEFAULT 'user', created TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
        g.db.execute("CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, company TEXT, score INT, level TEXT, created TIMESTAMP DEFAULT CURRENT_TIMESTAMP, FOREIGN KEY(user_id) REFERENCES users(id))")
        g.db.execute("CREATE TABLE IF NOT EXISTS reports(id INTEGER PRIMARY KEY, company TEXT, ref TEXT, score INT, note TEXT, reason TEXT DEFAULT 'other', status TEXT DEFAULT 'pending', created TIMESTAMP DEFAULT CURRENT_TIMESTAMP)")
        cols = [r[1] for r in g.db.execute("PRAGMA table_info(reports)").fetchall()]
        if "reason" not in cols:
            g.db.execute("ALTER TABLE reports ADD COLUMN reason TEXT DEFAULT 'other'")
        if "status" not in cols:
            g.db.execute("ALTER TABLE reports ADD COLUMN status TEXT DEFAULT 'pending'")
        g.db.execute("""
            CREATE TABLE IF NOT EXISTS backdoor_incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                entity_name TEXT,
                claimed_company TEXT,
                amount INT,
                payment_mode TEXT,
                utr TEXT,
                ifsc_upi TEXT,
                claimed_role TEXT,
                description TEXT,
                incident_date TEXT,
                status TEXT DEFAULT 'logged',
                created TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        # Seed realistic educational incidents if empty to populate masked intelligence feed
        cnt = g.db.execute("SELECT COUNT(*) c FROM backdoor_incidents").fetchone()["c"]
        if cnt == 0:
            g.db.execute("""
                INSERT INTO backdoor_incidents (entity_name, claimed_company, amount, payment_mode, utr, ifsc_upi, claimed_role, description, incident_date)
                VALUES 
                ('Apex Career Tech Solutions', 'Global IT Consultancy', 250000, 'IMPS Bank Transfer', 'UTR883920194821', 'SBIN0001827 / 9876543210@paytm', 'Associate Software Engineer', 'Promised direct offer letter and interview proxy. Candidate terminated in 3rd month after EPFO UAN check showed fake experience certificate. Middleman switched off phone.', '2026-09-15'),
                ('CloudBridge Recruitment Racket', 'Tech Services MNC', 180000, 'UPI Transfer', 'UPI948201847192', 'cloudbridge@okaxis', 'QA Automation Engineer', 'Demanded Rs 1.8 Lakhs for backdoor release of offer letter. Candidate joined, but failed Form 26AS tax TDS cross-verification in 90-day BGV. Zero refund provided.', '2026-10-04'),
                ('Nexus Talent Hub', 'Tier-1 IT Solutions', 320000, 'NEFT', 'NEFT819284719283', 'HDFC0000241 / 50100492817264', 'Cloud DevOps Trainee', 'Broker collected advance deposit claiming HR tie-up. Sent forged offer letter. MNC security flagged forged signature at physical reporting gate.', '2026-10-22')
            """)
        g.db.commit()
    return g.db

def ensure_admin():
    with app.app_context():
        d = db()
        admin = d.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()
        if not admin:
            d.execute("INSERT INTO users(username, password, role) VALUES(?, ?, 'admin')",
                      ("admin", generate_password_hash("admin123")))
            d.commit()

@app.teardown_appcontext
def close(_): d = g.pop("db", None); d and d.close()
@app.get("/")
def index(): return send_from_directory(app.static_folder, "index.html")
@app.get("/manifest.json")
def pwa_manifest():
    return send_from_directory(app.static_folder, "manifest.json")
@app.get("/sw.js")
def pwa_sw():
    res = send_from_directory(app.static_folder, "sw.js")
    res.headers["Service-Worker-Allowed"] = "/"
    return res
@app.get("/admin")
def admin_page(): return send_from_directory(app.static_folder, "admin.html")
@app.get("/api/download-extension")
def download_extension():
    ext_dir = os.path.join(BASE_DIR, "extension")
    return send_from_directory(ext_dir, "jobcheck-extension.zip", as_attachment=True)

@app.post("/api/register")
def register():
    j = request.get_json(force=True)
    username = (j.get("username") or "").strip()
    password = (j.get("password") or "").strip()
    if len(username) < 3:
        return jsonify(error="Username must be at least 3 characters."), 400
    if len(password) < 6:
        return jsonify(error="Password must be at least 6 characters."), 400
    try:
        cur = db().execute("INSERT INTO users(username, password) VALUES(?, ?)",
                           (username, generate_password_hash(password)))
        db().commit()
        user_id = cur.lastrowid
        token = create_access_token(identity=str(user_id))
        return jsonify(ok=True, access_token=token, username=username, user_id=user_id), 201
    except sqlite3.IntegrityError:
        return jsonify(error="Username already taken."), 400

@app.post("/api/login")
def login():
    j = request.get_json(force=True)
    username = (j.get("username") or "").strip()
    password = (j.get("password") or "").strip()
    user = db().execute("SELECT id, username, password, role FROM users WHERE username = ?", (username,)).fetchone()
    if not user or not check_password_hash(user["password"], password):
        return jsonify(error="Invalid username or password."), 401
    token = create_access_token(identity=str(user["id"]))
    return jsonify(ok=True, access_token=token, username=user["username"], user_id=user["id"], role=user["role"])

@app.get("/api/me")
@jwt_required()
def me():
    user_id = int(get_jwt_identity())
    user = db().execute("SELECT id, username, role, created FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user:
        return jsonify(error="User not found."), 404
    return jsonify(id=user["id"], username=user["username"], role=user["role"], created=user["created"])

@app.get("/api/history")
@jwt_required()
def get_history():
    user_id = int(get_jwt_identity())
    rows = db().execute("SELECT id, company, score, level, created FROM history WHERE user_id = ? ORDER BY id DESC LIMIT 50", (user_id,)).fetchall()
    return jsonify(history=[dict(r) for r in rows])

@app.post("/api/verify-recruiter")
def verify_recruiter():
    j = request.get_json(force=True)
    co = (j.get("company") or "").strip()
    title = (j.get("job_title") or "").strip()
    email = (j.get("email") or "").strip()
    phone = (j.get("phone") or "").strip()
    msg = (j.get("message") or "").strip()
    if not co and not email and not msg:
        return jsonify(error="Please provide a company name, recruiter email, or outreach message."), 400
    wa_only = bool(j.get("whatsapp_only"))
    res = verify_recruiter_outreach(company=co, job_title=title, email=email, phone=phone, message=msg, whatsapp_only=wa_only)
    return jsonify(res)

def _count_verified_reports(co, dom):
    verified_count = 0
    if co and co.strip():
        r_co = db().execute(
            "SELECT COUNT(*) c FROM reports WHERE status = 'verified scam' AND LOWER(TRIM(company)) = LOWER(TRIM(?))",
            (co.strip(),)
        ).fetchone()
        verified_count += (r_co["c"] if r_co else 0)
    if dom and dom.strip():
        r_dom = db().execute(
            "SELECT COUNT(*) c FROM reports WHERE status = 'verified scam' AND LOWER(ref) LIKE LOWER(?)",
            (f"%{dom.strip()}%",)
        ).fetchone()
        verified_count += (r_dom["c"] if r_dom else 0)
    return verified_count

@app.post("/api/verify-company")
def api_verify_company():
    j = request.get_json(force=True)
    co = (j.get("company") or "").strip()
    em = (j.get("email") or "").strip()
    url = (j.get("url") or "").strip()
    if not co and not em and not url:
        return jsonify(error="Provide a company name, website URL, or HR email address."), 400

    checks, pen, dom = verify_company(co, em, url)
    findings = []
    score = 15 + round(pen * 18)

    email_dom = extract_email_domain(em)
    if email_dom and email_dom in FREE:
        score += 30
        findings.append({
            "title": "Free webmail address used for hiring",
            "detail": f"@{email_dom} is a consumer email provider rather than an official corporate domain.",
            "severity": "high"
        })

    known_brand, valid_domains = identify_known_brand(co)
    if known_brand and email_dom and email_dom not in valid_domains and email_dom not in FREE:
        score += 25
        findings.append({
            "title": "Domain does not match official employer",
            "detail": f"@{email_dom} does not match known domains for {co} ({', '.join(valid_domains)}).",
            "severity": "high"
        })
    elif known_brand and email_dom in valid_domains:
        score = max(5, score - 15)

    for c in checks:
        if c["status"] == "bad":
            findings.append({"title": c["name"], "detail": c["detail"], "severity": "high"})
        elif c["status"] == "warn":
            findings.append({"title": c["name"], "detail": c["detail"], "severity": "medium"})

    verified_count = _count_verified_reports(co, dom)
    if verified_count > 0:
        score = min(100, score + (30 if verified_count >= 3 else 15))
        findings.insert(0, {
            "title": "Reported by community users",
            "detail": f"{verified_count} verified fraud report(s) match this company or domain.",
            "severity": "high"
        })

    score = max(5, min(98, score))
    level = "high" if score >= 70 else "medium" if score >= 40 else "low"
    if level == "high":
        recommendation = "Do not proceed or share personal documents until you independently confirm this company's registration and official careers portal."
    elif level == "medium":
        recommendation = "Verify the company through its official website, business registry, or LinkedIn company page before scheduling interviews."
    else:
        recommendation = "Domain and website checks passed. Still confirm the specific job opening on the company's official careers page."

    return jsonify(
        company=co or "(unnamed)",
        domain=dom,
        score=score,
        level=level,
        checks=checks,
        findings=findings,
        verified_reports=verified_count,
        recommendation=recommendation
    )

@app.post("/api/analyze")
def analyze():
    j = request.get_json(force=True)
    text, co, em, url = j.get("text","")[:20000], j.get("company",""), j.get("email",""), j.get("url","")
    if len(text.strip())<20 and not em and not url: return jsonify(error="Provide a description, email or link."),400
    z, hits, _, comp_anomaly, ai_cloaking = run_rules(text, co, em, url)
    checks, pen, dom = verify_company(co, em, url)
    rule_p = 1/(1+math.exp(-(z+pen-2.6)))
    m = get_model()
    ml_p = float(m.predict_proba([f"{co} {text}"])[0][1]) if m and len(text)>40 else None
    p = rule_p if ml_p is None else 0.55*ml_p + 0.45*rule_p
    score = round(p*100)
    top_words = explain_ml(m, f"{co} {text}".strip()) if m and len(text)>40 else []

    verified_count = _count_verified_reports(co, dom)

    if verified_count >= 3:
        score = min(100, score + 30)
        hits.insert(0, {
            "id": "community_reports",
            "title": "Reported by other users",
            "detail": f"This company or domain has {verified_count} verified scam reports from our community.",
            "severity": "high"
        })

    level = "high" if score>=70 else "medium" if score>=40 else "low"

    # Save to history if user is authenticated via JWT
    saved = False
    try:
        verify_jwt_in_request(optional=True)
        ident = get_jwt_identity()
        if ident is not None:
            user_id = int(ident)
            db().execute("INSERT INTO history(user_id, company, score, level) VALUES(?,?,?,?)",
                         (user_id, co.strip() or "(unnamed)", score, level))
            db().commit()
            saved = True
    except Exception:
        pass

    return jsonify(score=score, level=level,
                   ml_score=None if ml_p is None else round(ml_p*100), rule_score=round(rule_p*100),
                   indicators=hits, checks=checks, domain=dom, model_loaded=m is not None,
                   top_words=top_words, saved_to_history=saved, verified_reports=verified_count,
                   comp_anomaly=comp_anomaly, ai_cloaking=ai_cloaking)
@app.post("/api/report")
def report():
    j = request.get_json(force=True)
    reason = (j.get("reason") or "other").strip()
    if reason not in ["asked for money", "fake company", "phishing link", "other"]:
        reason = "other"
    db().execute(
        "INSERT INTO reports(company, ref, score, note, reason, status) VALUES(?,?,?,?,?, 'pending')",
        (j.get("company", "")[:200], j.get("ref", "")[:300], int(j.get("score", 0)), j.get("note", "")[:500], reason)
    )
    db().commit()
    return jsonify(ok=True)

@app.get("/api/reports")
def reports():
    rows = db().execute("SELECT id, company, ref, score, note, reason, status, created FROM reports ORDER BY id DESC LIMIT 30").fetchall()
    n = db().execute("SELECT COUNT(*) c, COALESCE(AVG(score),0) a FROM reports").fetchone()
    return jsonify(reports=[dict(r) for r in rows], total=n["c"], avg=round(n["a"]))

@app.get("/api/admin/reports")
@jwt_required()
def admin_reports():
    user_id = int(get_jwt_identity())
    user = db().execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user or user["role"] != "admin":
        return jsonify(error="Admin privileges required."), 403
    rows = db().execute("SELECT id, company, ref, score, note, reason, status, created FROM reports ORDER BY id DESC").fetchall()
    reasons = {"asked for money": 0, "fake company": 0, "phishing link": 0, "other": 0}
    for r in db().execute("SELECT reason, COUNT(*) c FROM reports GROUP BY reason").fetchall():
        r_name = r["reason"] or "other"
        if r_name in reasons:
            reasons[r_name] = r["c"]
        else:
            reasons["other"] += r["c"]
    total = len(rows)
    pending = sum(1 for r in rows if r["status"] == "pending")
    verified = sum(1 for r in rows if r["status"] == "verified scam")
    dismissed = sum(1 for r in rows if r["status"] == "dismissed")
    return jsonify(
        reports=[dict(r) for r in rows],
        stats={"total": total, "pending": pending, "verified": verified, "dismissed": dismissed},
        reasons=reasons
    )

@app.post("/api/admin/reports/<int:rep_id>/status")
@jwt_required()
def admin_update_status(rep_id):
    user_id = int(get_jwt_identity())
    user = db().execute("SELECT role FROM users WHERE id = ?", (user_id,)).fetchone()
    if not user or user["role"] != "admin":
        return jsonify(error="Admin privileges required."), 403
    j = request.get_json(force=True)
    status = (j.get("status") or "").strip().lower()
    if status not in ["pending", "verified scam", "dismissed"]:
        return jsonify(error="Invalid status. Must be pending, verified scam, or dismissed."), 400
    cur = db().execute("UPDATE reports SET status = ? WHERE id = ?", (status, rep_id))
    db().commit()
    if cur.rowcount == 0:
        return jsonify(error="Report not found."), 404
    return jsonify(ok=True, id=rep_id, status=status)

@app.post("/api/backdoor-incident")
def log_backdoor_incident():
    user_id = None
    try:
        verify_jwt_in_request(optional=True)
        ident = get_jwt_identity()
        if ident:
            user_id = int(ident)
    except Exception:
        pass

    j = request.get_json(force=True)
    entity_name = (j.get("entity_name") or "").strip()
    claimed_company = (j.get("claimed_company") or "").strip()
    amount_raw = j.get("amount", 0)
    try:
        amount = int(float(amount_raw))
    except (ValueError, TypeError):
        amount = 0
    payment_mode = (j.get("payment_mode") or "Bank Transfer").strip()
    utr = (j.get("utr") or "").strip()
    ifsc_upi = (j.get("ifsc_upi") or "").strip()
    claimed_role = (j.get("claimed_role") or "").strip()
    description = (j.get("description") or "").strip()
    incident_date = (j.get("incident_date") or "").strip()

    if not entity_name and not utr:
        return jsonify(error="Please provide either the Middleman/Consultancy name or Transaction UTR number."), 400

    cur = db().execute(
        """INSERT INTO backdoor_incidents (user_id, entity_name, claimed_company, amount, payment_mode, utr, ifsc_upi, claimed_role, description, incident_date)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (user_id, entity_name[:200], claimed_company[:200], amount, payment_mode[:50], utr[:100], ifsc_upi[:100], claimed_role[:100], description[:1000], incident_date[:50])
    )
    db().commit()
    incident_id = cur.lastrowid

    complaint_draft = f"""FORMAL GRIEVANCE COMPLAINT: EMPLOYMENT FRAUD & BACKDOOR PLACEMENT EXTORTION
TO: THE STATION HOUSE OFFICER (CYBER CRIME POLICE) / NATIONAL CYBER CRIME REPORTING PORTAL (cybercrime.gov.in)

1. DETAILS OF THE ACCUSED / BENEFICIARY:
- Entity / Broker Name: {entity_name or 'Unverified Middleman'}
- Target Company Falsely Claimed: {claimed_company or 'Not specified'}
- Claimed Job Role: {claimed_role or 'Not specified'}
- Receiver Bank Account / UPI / IFSC: {ifsc_upi or 'Details in UTR statement'}

2. FINANCIAL TRANSACTION EVIDENCE:
- Amount Extorted / Defrauded: INR {amount:,.2f}
- Payment Mode: {payment_mode}
- Bank Transaction Reference (UTR / IMPS Ref): {utr or 'Pending verification'}
- Date of Transaction: {incident_date or 'Recent'}

3. STATEMENT OF FACTS & MODUS OPERANDI:
The accused represented themselves as authorized facilitators guaranteeing backdoor employment / proxy selection at {claimed_company or 'an MNC'} in exchange for an illicit advance sum of INR {amount:,.2f}. 
Relying on these fraudulent representations, the complainant transferred the aforesaid funds via {payment_mode} under UTR {utr}. 
Subsequent to the payment, {description or 'the candidate was terminated during mandatory Background Verification (BGV) / the offer was found to be forged / the accused absconded and refused to refund the extorted sum.'}

4. OFFENCES COMMITTED UNDER APPLICABLE INDIAN LAW:
- Section 318 of Bharatiya Nyaya Sanhita (BNS), 2023 / Section 420 of Indian Penal Code (IPC): Cheating and dishonestly inducing delivery of property.
- Section 66D of Information Technology Act, 2000: Punishment for cheating by personation using computer resource or electronic messaging.
- Section 338 & 340 of BNS / Section 468 & 471 of IPC: Forgery of documents of employment and using forged records as genuine.
- Section 106 of Bharatiya Nagarik Suraksha Sanhita (BNSS), 2023 / Section 102 of CrPC: Authority to immediately seize/freeze the recipient bank account linked to UTR {utr}.

5. PRAYER / RELIEF SOUGHT:
a) Register a formal First Information Report (FIR) under the aforementioned provisions.
b) Issue an urgent notice to the nodal cyber crime cell and beneficiary bank to place a debit freeze / lien on the beneficiary account receiving UTR {utr}.
c) Take necessary punitive action to recover the defrauded sum of INR {amount:,.2f}.

Complainant Name: [Applicant to sign upon submission]
Contact / Phone: [Applicant Contact]
Date: [Date of Filing]
"""

    return jsonify(
        ok=True,
        id=incident_id,
        grievance_draft=complaint_draft,
        masked_entity=mask_text(entity_name, 2, 2),
        masked_utr=mask_text(utr, 2, 2),
        amount=amount,
        legal_sections=[
            {"code": "BNS § 318 / IPC § 420", "desc": "Cheating and dishonestly inducing delivery of property (up to 7 years imprisonment)."},
            {"code": "IT Act § 66D", "desc": "Cheating by personation through computer resources / messaging apps."},
            {"code": "BNS § 338/340 / IPC § 468/471", "desc": "Forgery of corporate offer letters & fake experience certificates."},
            {"code": "BNSS § 106 / CrPC § 102", "desc": "Immediate police power to freeze recipient bank account/UPI wallet."}
        ]
    )

@app.get("/api/backdoor-incidents")
def list_backdoor_incidents():
    rows = db().execute(
        """SELECT id, entity_name, claimed_company, amount, payment_mode, utr, ifsc_upi, claimed_role, description, incident_date, status, created
           FROM backdoor_incidents ORDER BY id DESC LIMIT 25"""
    ).fetchall()

    masked_list = []
    total_amount = 0
    for r in rows:
        amt = r["amount"] or 0
        total_amount += amt
        masked_list.append({
            "id": r["id"],
            "masked_entity": mask_text(r["entity_name"], 2, 2),
            "masked_company": mask_text(r["claimed_company"], 2, 1),
            "amount": amt,
            "payment_mode": r["payment_mode"],
            "masked_utr": mask_text(r["utr"], 2, 2),
            "masked_ifsc": mask_text(r["ifsc_upi"], 2, 2),
            "claimed_role": r["claimed_role"],
            "description": (r["description"][:160] + "...") if len(r["description"] or "") > 160 else (r["description"] or ""),
            "created": r["created"],
            "status": r["status"]
        })

    total_count = len(rows)
    avg_amount = round(total_amount / total_count) if total_count > 0 else 0

    return jsonify(
        incidents=masked_list,
        stats={
            "total_incidents": total_count,
            "total_loss_reported": total_amount,
            "avg_loss": avg_amount
        }
    )

@app.post("/api/scan-document")
def scan_document():
    claimed_company = request.form.get("company", "").strip()
    if "file" not in request.files:
        return jsonify(error="No file uploaded. Please attach an offer letter (PDF, PNG, or JPG)."), 400
    f = request.files["file"]
    if not f or not f.filename:
        return jsonify(error="Empty file uploaded."), 400
    
    filename = f.filename
    ext = os.path.splitext(filename)[1].lower()
    if ext not in [".pdf", ".png", ".jpg", ".jpeg"]:
        return jsonify(error="Unsupported format. Only PDF, PNG, and JPG files are supported."), 400

    file_bytes = f.read()
    if len(file_bytes) > 15 * 1024 * 1024:
        return jsonify(error="File too large. Maximum size is 15MB."), 400

    result = evaluate_document(file_bytes, filename, claimed_company, model=get_model(), explain_fn=explain_ml)
    return jsonify(result)

@app.get("/api/demo-document")
def demo_document():
    doc_type = request.args.get("type", "fake").strip().lower()
    samples_dir = os.path.join(BASE_DIR, "samples")
    if doc_type == "real":
        filepath = os.path.join(samples_dir, "real_enterprise_offer.pdf")
        filename = "Amazon_Offer_Letter_AMZ849201.pdf"
        company = "Amazon"
    else:
        filepath = os.path.join(samples_dir, "fake_offer_canva.pdf")
        filename = "GlobalTech_Appointment_Letter.pdf"
        company = "Global Tech Solutions"

    if not os.path.exists(filepath):
        return jsonify(error="Sample file not found."), 404

    with open(filepath, "rb") as f:
        file_bytes = f.read()

    result = evaluate_document(file_bytes, filename, company, model=get_model(), explain_fn=explain_ml)
    return jsonify(result)

@app.post("/api/fetch")
def api_fetch_url():
    j = request.get_json(force=True)
    raw_url = (j.get("url") or "").strip()
    if not raw_url:
        return jsonify(error="Please provide a valid job posting URL."), 400
    res = fetch_job_url(raw_url)
    if "error" in res:
        return jsonify(error=res["error"]), 400
    return jsonify(res)

with app.app_context():
    try:
        ensure_admin()
    except Exception as e:
        print("Initial admin setup notice:", e)

if __name__=="__main__":
    port = int(os.environ.get("PORT", 5000))
    host = os.environ.get("HOST", "0.0.0.0" if os.environ.get("PORT") else "127.0.0.1")
    app.run(host=host, port=port, debug=False)
