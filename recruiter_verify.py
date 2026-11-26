"""
Recruiter & Ghost Job Verifier:
Distinguishes between legitimate recruiter outreach (e.g., real talent acquisition on LinkedIn/WhatsApp)
and fraudulent impersonators, generating dynamic, context-aware suggestions, warnings, and tailored replies.
"""

import re
import socket
from urllib.parse import urlparse
from rules import FREE

# Map of major corporate employers to their official domains
KNOWN_BRANDS = {
    "google": ["google.com", "alphabet.com"],
    "microsoft": ["microsoft.com", "linkedin.com"],
    "amazon": ["amazon.com", "amazon.jobs"],
    "apple": ["apple.com"],
    "meta": ["meta.com", "facebook.com"],
    "tcs": ["tcs.com"],
    "tata consultancy": ["tcs.com"],
    "infosys": ["infosys.com"],
    "wipro": ["wipro.com"],
    "accenture": ["accenture.com"],
    "deloitte": ["deloitte.com"],
    "cognizant": ["cognizant.com"],
    "ibm": ["ibm.com"],
    "tech mahindra": ["techmahindra.com"],
    "hcl": ["hcltech.com", "hcl.com"],
    "capgemini": ["capgemini.com"],
    "oracle": ["oracle.com"],
    "cisco": ["cisco.com"],
    "ey": ["ey.com"],
    "ernst & young": ["ey.com"],
    "pwc": ["pwc.com"],
    "pricewaterhousecoopers": ["pwc.com"],
    "kpmg": ["kpmg.com"],
    "reliance": ["ril.com", "jio.com"],
    "jio": ["jio.com"],
    "uber": ["uber.com"],
    "flipkart": ["flipkart.com"],
    "adobe": ["adobe.com"],
    "salesforce": ["salesforce.com"],
    "goldman sachs": ["goldmansachs.com", "gs.com"],
    "jpmorgan": ["jpmorgan.com", "jpmorganchase.com"],
    "morgan stanley": ["morganstanley.com"]
}

LOOKALIKE_PATTERNS = [
    r"-careers?\b", r"-jobs?\b", r"-hiring\b", r"-portal\b", r"-hr\b",
    r"-interview\b", r"-talent\b", r"-recruitment\b", r"-apply\b"
]

def extract_email_domain(email):
    if not email:
        return None
    m = re.search(r"@([\w.-]+\.[a-z]{2,})", email.lower())
    return m.group(1) if m else None

def identify_known_brand(company_name):
    if not company_name:
        return None, []
    clean = re.sub(r"[^\w\s]", "", company_name.lower()).strip()
    for brand, domains in KNOWN_BRANDS.items():
        if re.search(rf"\b{re.escape(brand)}\b", clean):
            return brand, domains
    return None, []

def verify_recruiter_outreach(company="", job_title="", email="", phone="", message="", whatsapp_only=False):
    checks = []
    points = 60  # Base neutral authenticity score
    scam_triggers = 0
    genuine_signals = 0

    company = (company or "").strip()
    job_title = (job_title or "").strip()
    email = (email or "").strip().lower()
    phone = (phone or "").strip()
    msg = (message or "").lower()

    # Detect WhatsApp-only mode if no email provided or explicit flag set
    is_whatsapp_mode = whatsapp_only or (not email and (bool(phone) or "whatsapp" in msg or "call" in msg))

    # Signal flags for dynamic context-aware suggestions
    has_fee = False
    has_id_theft = False
    has_voip = False
    has_telegram = False
    has_instant_selection = False
    has_resume_request = False
    is_corporate_email = False
    is_free_impersonator = False

    # 1. Phone Number Country & Carrier Forensics
    if phone:
        clean_phone = re.sub(r"[^\d+]", "", phone)
        if clean_phone.startswith("+91") or (len(clean_phone) == 10 and clean_phone[0] in "6789"):
            checks.append({
                "name": "Phone Number Origin",
                "status": "ok",
                "detail": "Domestic Indian mobile number format (+91). Standard for local recruitment outreach."
            })
            points += 10
            genuine_signals += 1
        elif clean_phone.startswith("+1"):
            has_voip = True
            checks.append({
                "name": "Virtual VoIP Number Detected",
                "status": "bad",
                "detail": "High Risk: Overseas virtual VoIP number (+1 US/Canada). Scammers frequently purchase online virtual numbers to hide their physical identity while pretending to be Indian HRs."
            })
            points -= 45
            scam_triggers += 2
        elif any(clean_phone.startswith(prefix) for prefix in ["+234", "+84", "+62", "+48", "+44"]):
            has_voip = True
            checks.append({
                "name": "Overseas Virtual Number",
                "status": "bad",
                "detail": f"High Risk: Overseas country code ({clean_phone[:4]}). Foreign numbers hiring for domestic Indian jobs is a known cybercrime syndicate pattern."
            })
            points -= 45
            scam_triggers += 2
        else:
            checks.append({
                "name": "Phone Number Format",
                "status": "warn",
                "detail": f"Contact number format: {phone}. Always verify sender corporate credentials before sharing files."
            })

    # 2. Company Brand & Email Domain Check
    recruiter_domain = extract_email_domain(email)
    known_brand, valid_domains = identify_known_brand(company)

    if is_whatsapp_mode:
        if known_brand:
            checks.append({
                "name": "Corporate Identity Check",
                "status": "warn",
                "detail": f"Sender claims to represent {company.title()}, but contacted only via WhatsApp/Phone with zero official corporate email confirmation."
            })
            points -= 20
        else:
            checks.append({
                "name": "WhatsApp / Phone-Only Contact",
                "status": "warn",
                "detail": "No official company email provided. Standard for local placement consultancies or startup founders, but requires verification."
            })
            points -= 10
    else:
        if known_brand:
            if recruiter_domain in valid_domains:
                is_corporate_email = True
                checks.append({
                    "name": "Corporate Domain Verification",
                    "status": "ok",
                    "detail": f"Official verified domain (@{recruiter_domain}) for {company}. Strong indicator of legitimate recruiter."
                })
                points += 35
                genuine_signals += 2
            elif recruiter_domain in FREE:
                is_free_impersonator = True
                checks.append({
                    "name": "Corporate Domain Verification",
                    "status": "bad",
                    "detail": f"Impersonation Alert: Real talent acquisition recruiters from {company} NEVER hire via free webmail (@{recruiter_domain})."
                })
                points -= 50
                scam_triggers += 2
            elif recruiter_domain:
                is_lookalike = any(re.search(p, recruiter_domain) for p in LOOKALIKE_PATTERNS)
                if is_lookalike:
                    checks.append({
                        "name": "Lookalike Domain Spoofing",
                        "status": "bad",
                        "detail": f"Phishing / Spoofing Alert: Domain @{recruiter_domain} is a deceptive lookalike imitating {company}."
                    })
                    points -= 50
                    scam_triggers += 2
                else:
                    checks.append({
                        "name": "Domain Mismatch",
                        "status": "warn",
                        "detail": f"Email domain @{recruiter_domain} does not match {company}'s official domains ({', '.join(valid_domains)})."
                    })
                    points -= 15
        else:
            if recruiter_domain and recruiter_domain not in FREE:
                try:
                    socket.gethostbyname(recruiter_domain)
                    is_corporate_email = True
                    checks.append({
                        "name": "Custom Domain Verification",
                        "status": "ok",
                        "detail": f"Corporate custom domain (@{recruiter_domain}) is active and configured."
                    })
                    points += 20
                    genuine_signals += 1
                except Exception:
                    checks.append({
                        "name": "Domain Resolution",
                        "status": "bad",
                        "detail": f"Domain @{recruiter_domain} does not resolve to a live server."
                    })
                    points -= 30
                    scam_triggers += 1
            elif recruiter_domain in FREE:
                checks.append({
                    "name": "Email Provider",
                    "status": "warn",
                    "detail": f"Recruiter contacted using free email (@{recruiter_domain})."
                })
                points -= 15

    # 3. Sensitive Document & Identity Theft Trap (Aadhaar / PAN / Bank Account / OTP)
    id_theft_patterns = [
        r"\b(?:aadhaar|aadhar|pan card|pan number|bank account|passbook|bank details|otp|biometric|cancelled cheque)\b",
        r"\b(?:share aadhar|send aadhar|send pan|share pan)\b"
    ]
    if any(re.search(p, msg) for p in id_theft_patterns):
        has_id_theft = True
        checks.append({
            "name": "Identity Theft Risk",
            "status": "bad",
            "detail": "CRITICAL RISK: Asking for Aadhaar, PAN card, or bank passbook over WhatsApp before a formal interview is illegal and used to open fraudulent mule bank accounts."
        })
        points -= 55
        scam_triggers += 3

    # 4. Financial Demands (Absolute Red Flag)
    fee_patterns = [
        r"\b(?:fee|deposit|registration|kit|training|laptop fee|charge|pay|rupees|rs\.?|inr|stipend fee)\b",
        r"\b(?:refundable|processing fee|security deposit|upi|gpay|phonepe)\b"
    ]
    if any(re.search(p, msg) for p in fee_patterns) and re.search(r"\b(?:pay|send|transfer|deposit|₹|\d{3,})\b", msg):
        has_fee = True
        checks.append({
            "name": "Payment / Fee Demand",
            "status": "bad",
            "detail": "Illegal Advance Fee: Genuine recruiters NEVER ask candidates to pay registration, onboarding, kit, or training fees."
        })
        points -= 60
        scam_triggers += 3
    else:
        checks.append({
            "name": "Zero Fee Policy",
            "status": "ok",
            "detail": "No upfront monetary demands detected in message."
        })
        points += 10
        genuine_signals += 1

    # 5. Telegram Redirection
    if re.search(r"\b(?:telegram|t\.me)\b", msg):
        has_telegram = True
        checks.append({
            "name": "Telegram Redirection",
            "status": "bad",
            "detail": "Directs candidate to Telegram. Legitimate corporate recruiters do not conduct hiring on anonymous Telegram channels."
        })
        points -= 35
        scam_triggers += 2

    # 6. Evaluation Process & Resume Request
    if re.search(r"\b(?:direct selection|no interview|instant selection|immediate offer|confirm slot without interview)\b", msg):
        has_instant_selection = True
        checks.append({
            "name": "Interview Rigor",
            "status": "bad",
            "detail": "Bypasses standard interview. Real companies do not make hiring offers without screening or technical assessment."
        })
        points -= 35
        scam_triggers += 2
    elif re.search(r"\b(?:share resume|send cv|send resume|share your cv|share portfolio)\b", msg):
        has_resume_request = True
        checks.append({
            "name": "Document Request Assessment",
            "status": "ok",
            "detail": "Standard Preliminary Inquiry: The sender only asked for your resume/CV and has not demanded fees or sensitive identity cards."
        })
        points += 15
        genuine_signals += 1
    elif re.search(r"\b(?:interview|assessment|screening|round|resume|call|portfolio|discussion|scheduled|hiring manager)\b", msg):
        checks.append({
            "name": "Standard Hiring Workflow",
            "status": "ok",
            "detail": "Mentions standard evaluation steps (screening, technical assessment, or interview rounds)."
        })
        points += 15
        genuine_signals += 1

    # 7. Final Verdict Calculation
    points = max(5, min(98, points))

    if scam_triggers >= 2 or points < 40:
        verdict = "scam"
        verdict_label = "Suspected Impersonator / Scam"
        verdict_color = "hi"
        confidence_text = f"High Scam Probability ({100 - points}%)"
    elif is_whatsapp_mode and scam_triggers == 0 and points >= 55:
        verdict = "unverified"
        verdict_label = "Unverified Outreach / Exercise Caution"
        verdict_color = "md"
        confidence_text = "WhatsApp Contact (Verification Recommended)"
    elif genuine_signals >= 3 and scam_triggers == 0 and points >= 75:
        verdict = "genuine"
        verdict_label = "Likely Genuine Recruiter"
        verdict_color = "lo"
        confidence_text = f"{points}% Authenticity Confidence"
    else:
        verdict = "unverified"
        verdict_label = "Unverified / Exercise Caution"
        verdict_color = "md"
        confidence_text = "Verification Needed (Medium Confidence)"

    # 8. Dynamic, Context-Aware Suggestions & Action Steps
    company_display = company if company else "your company"
    job_display = job_title if job_title else "this opportunity"

    if has_fee:
        smart_tip = {
            "title": "🚨 Illegal Advance Fee Demand Detected",
            "type": "danger",
            "text": f"The sender is asking for an upfront payment (registration, training fee, or kit deposit). Real employers and verified recruitment agencies NEVER charge job seekers. Under Indian labor regulations and Supreme Court rulings, charging candidates for employment is illegal."
        }
        action_steps = [
            "Do NOT transfer any money via UPI, QR code, netbanking, or payment links.",
            "If you already transferred money, immediately dial 1930 (National Cyber Crime Helpline) or contact your bank's fraud desk within 2 hours to freeze the transaction.",
            "Block the sender on WhatsApp/phone and report their contact as spam/fraud."
        ]
        safe_reply = f"Hi, thank you for reaching out. As a strict policy, I do not pay registration, onboarding, or training fees for employment opportunities. Legitimate employers fund recruitment directly. Please cancel my application and remove my contact from your database."
        summary = f"Confirmed Scam Pattern: Upfront monetary payment was demanded for the {job_display} role. Do NOT send money."

    elif has_id_theft:
        smart_tip = {
            "title": "🛡️ Critical Warning: Pre-Interview Identity Theft Risk",
            "type": "danger",
            "text": "The sender is asking for sensitive identity documents (Aadhaar, PAN card, or bank passbook photos) over WhatsApp before conducting any formal interview. Cyber fraud syndicates use leaked unmasked documents to open fraudulent 'mule' bank accounts and SIM cards in victims' names."
        }
        action_steps = [
            "Never send photocopies of your unmasked Aadhaar card or PAN card over WhatsApp.",
            "If an employer legitimately needs Aadhaar for post-offer verification, only share a Masked Aadhaar (where the first 8 digits are hidden: XXXX-XXXX-1234) downloaded from myaadhaar.uidai.gov.in.",
            "Lock your Aadhaar biometric authentication immediately on the official mAadhaar mobile app."
        ]
        safe_reply = f"Hi, thank you for the opportunity. As a security precaution, I do not share government identity cards (Aadhaar/PAN) or banking details over WhatsApp prior to a formal interview and an official corporate offer letter. Please email the formal interview call letter to my email address first."
        summary = "Identity Theft Threat: The sender requested sensitive identity documents over WhatsApp before an interview. Do NOT send documents."

    elif has_voip:
        smart_tip = {
            "title": "🌐 Overseas Virtual VoIP Number Alert",
            "type": "danger",
            "text": f"The sender is contacting you from an overseas virtual number ({phone[:4] or 'foreign number'}) for a domestic position. Scammers purchase cheap online virtual numbers (+1 US/Canada, +234, +84) to conceal their true location while claiming to be local HRs in India."
        }
        action_steps = [
            "Ask why an Indian recruiter is operating from an international virtual VoIP number.",
            "Do NOT click any short links (bit.ly, t.me) sent from overseas WhatsApp numbers.",
            "Demand an official corporate email and landline number to verify their employer."
        ]
        safe_reply = f"Hi, I noticed you are contacting me from an overseas number ({phone[:4] or 'foreign country code'}) regarding a domestic position at {company_display}. Could you please share your official corporate email address and company office landline so I can verify this opening?"
        summary = f"Virtual Number Warning: The outreach originates from an overseas virtual number ({phone[:4] or 'foreign code'}). High risk of identity concealment."

    elif is_free_impersonator:
        smart_tip = {
            "title": "⚠️ Corporate Impersonation Alert",
            "type": "danger",
            "text": f"The sender claims to represent {company.title()}, but contacted you using a free webmail address (@{recruiter_domain}). Real talent acquisition teams at major multinational corporations are strictly prohibited from using personal Gmail/Yahoo accounts for recruitment."
        }
        action_steps = [
            f"Never accept an offer letter or job proposal sent from a free @{recruiter_domain} address claiming to be {company.title()}.",
            "Search the company's official career portal for the formal Job Requisition ID.",
            "Send the corporate verification challenge below to demand communication from their official corporate domain."
        ]
        safe_reply = f"Hi, thank you for reaching out regarding the {job_display} role at {company_display}. Could you please send this communication from your official corporate email address (@{valid_domains[0] if valid_domains else 'company.com'}) and share the official Job Requisition ID from your career portal?"
        summary = f"Impersonation Risk: The recruiter claimed to represent {company.title()} but used a free webmail address (@{recruiter_domain})."

    elif has_instant_selection:
        smart_tip = {
            "title": "⚠️ Zero-Screening / Instant Selection Warning",
            "type": "warning",
            "text": "The outreach claims you are 'directly selected' without any technical evaluation, screening call, or interview. Legitimate companies never hire candidates without an interview. This tactic is used to build false excitement before springing a training or kit fee."
        }
        action_steps = [
            "Ask what the formal evaluation process involves before celebrating any offer.",
            "Do not pay any fee or share bank details if they subsequently claim an 'offer letter' has been issued.",
            "Request to speak with the hiring manager or technical team leader."
        ]
        safe_reply = f"Hi, thank you for the update. Could you please clarify the official interview and screening process for the {job_display} position at {company_display}? I would like to schedule an introductory discussion with the hiring manager before reviewing any offer terms."
        summary = "Zero-Screening Warning: Claimed immediate selection without interview. Watch out for subsequent fee demands."

    elif is_whatsapp_mode:
        smart_tip = {
            "title": "💡 Safe Preliminary Inquiry (The WhatsApp-to-Email Challenge)",
            "type": "info",
            "text": f"The recruiter contacted you on WhatsApp from a domestic number and only asked for your resume/CV (no fees or Aadhaar requested). This is common for local Indian placement agencies or startup coordinators. Because WhatsApp has no corporate domain, verify their employer using the challenge below."
        }
        action_steps = [
            "It is generally safe to share your standard resume, but ensure your CV does NOT list your Aadhaar number, PAN card, date of birth, or home address (only Name, Email, Phone, and LinkedIn).",
            "Send the 'WhatsApp-to-Email Challenge' below to see if they can provide a corporate email and official Job Description.",
            "A real recruiter will gladly email you. A scammer will get defensive or push you with urgency."
        ]
        safe_reply = f"Hi, thank you for reaching out regarding the {job_display} role at {company_display}. I am open to exploring suitable opportunities.\n\nAs a standard security practice, I only share my resume and documents for formal corporate openings. Could you please send the formal Job Description and Company profile to my email from your official corporate email address?\n\nMy Email: [your.email@gmail.com]\n\nOnce I receive the formal corporate email, I will gladly share my updated CV. Thank you!"
        summary = "WhatsApp Preliminary Inquiry: Sender requested a resume/CV from a domestic number. Send the verification reply to request an official corporate email."

    elif is_corporate_email:
        smart_tip = {
            "title": "🟢 Verified Corporate Recruiter Outreach",
            "type": "success",
            "text": f"The sender's domain (@{recruiter_domain}) matches the official corporate domain for {company.title()}. The outreach format is professional and aligns with legitimate talent acquisition practices."
        }
        action_steps = [
            "It is safe to reply with your resume and discuss the opportunity.",
            f"Ensure any subsequent interview invitations or video call links originate from the same corporate domain (@{recruiter_domain}).",
            "Remember: Even real companies will never ask you to pay any fee at any stage of the interview process."
        ]
        safe_reply = f"Hi,\n\nThank you for reaching out regarding the {job_display} position at {company_display}. I am very interested in learning more about how my background aligns with your team's objectives.\n\nI have attached my updated resume for your review. Please let me know what times work best for an introductory discussion.\n\nBest regards,"
        summary = f"Authentic Corporate Recruiter: Outreach verified from official domain (@{recruiter_domain}) for {company.title()}."

    else:
        smart_tip = {
            "title": "🔍 Unverified Outreach (Verification Recommended)",
            "type": "warning",
            "text": "This could be an external placement agency or startup recruiter, but there are unverified details. Before sharing sensitive information or scheduling calls, request an official Job Requisition ID and corporate email."
        }
        action_steps = [
            "Ask for the company's official careers portal link and Job Requisition ID.",
            "Do not share government identity cards (Aadhaar/PAN) or pay any fee.",
            "Use the safe verification reply below to verify their identity."
        ]
        safe_reply = f"Hi, thank you for reaching out regarding the {job_display} role at {company_display}.\n\nTo help me prepare and review the formal opening, could you please share the formal Job Requisition ID or career portal link for this opening, and confirm this opportunity from your corporate email address?\n\nLooking forward to hearing from you.\n\nBest regards,"
        summary = "Unverified Outreach: Request formal corporate email confirmation before proceeding."

    corporate_challenge = {
        "title": "3-Question Corporate Challenge",
        "explanation": "Paste this polite, professional verification response back to the recruiter on WhatsApp, Telegram, or LinkedIn. Legitimate talent scouts will readily comply; fraudulent scammers will make excuses, display urgency, or block you.",
        "questions": [
            f"1. Official Requisition ID: What is the formal Job Requisition ID on the {company_display} career portal so I can review the detailed requirements?",
            f"2. Corporate Email Verification: Could you please send the formal interview/assessment invitation to my email from your official @{company.lower().replace(' ', '') if company else 'company'}.com corporate domain?",
            "3. Zero-Fee Policy Confirmation: As standard procedure, can you confirm that no advance deposits, laptop fees, or document charges are required at any stage?"
        ],
        "full_reply": (
            f"Hi,\n\n"
            f"Thank you for reaching out regarding the {job_display} opening at {company_display}.\n\n"
            f"I am interested in learning more about this opportunity. Before we proceed further, as standard security practice, could you kindly confirm three quick details:\n\n"
            f"1. Could you share the official Job Requisition ID on the {company_display} careers portal?\n"
            f"2. Could you send the formal assessment / interview details from your official corporate email address for my records?\n"
            f"3. Can you confirm that no registration, training, or equipment deposits are required at any stage, in accordance with standard hiring policy?\n\n"
            f"Once received via your corporate email, I will be pleased to share my updated resume and schedule an introductory call.\n\n"
            f"Best regards,\n[Your Name]"
        )
    }

    return {
        "verdict": verdict,
        "verdict_label": verdict_label,
        "verdict_color": verdict_color,
        "confidence_text": confidence_text,
        "authenticity_score": points,
        "summary": summary,
        "checks": checks,
        "smart_tip": smart_tip,
        "action_steps": action_steps,
        "safe_reply": safe_reply,
        "corporate_challenge": corporate_challenge,
        "is_whatsapp_mode": is_whatsapp_mode
    }
