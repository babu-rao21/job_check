import os, io, re
from datetime import datetime
import pypdf
try:
    import pdfplumber
except ImportError:
    pdfplumber = None
from PIL import Image

SUSPICIOUS_SOFTWARE = {
    "canva": ("Canva Online Graphic Design Tool", "high", "MNCs do not design legally binding appointment letters on Canva. Commonly used by scammers to forge letterheads."),
    "word": ("Microsoft Word Desktop", "medium", "Raw conversion from Microsoft Word. Enterprise HR suites generate offer letters directly from HCM systems rather than desktop Word."),
    "winword": ("Microsoft Word Desktop", "medium", "Generated via desktop Word converter."),
    "ilovepdf": ("iLovePDF Web Utility", "high", "Online PDF editing tool frequently used to erase watermarks and splice fraudulent pages."),
    "smallpdf": ("Smallpdf Web Utility", "high", "Online PDF editing tool frequently used to splice signatures and merge documents."),
    "sejda": ("Sejda PDF Editor", "high", "Online PDF editing tool used for manual signature placement."),
    "photoshop": ("Adobe Photoshop", "high", "Raster image editor. Genuine corporate contracts are never assembled as raster graphics in Photoshop."),
    "gimp": ("GIMP Image Editor", "high", "Image manipulation software used for counterfeit stamp manipulation."),
    "camscanner": ("CamScanner Mobile App", "high", "Mobile scanning app. Authentic corporate appointment letters are issued as digital PDFs, not phone camera scans."),
    "wps": ("WPS Office Suite", "medium", "Consumer office application."),
    "libreoffice": ("LibreOffice Desktop", "medium", "Open-source consumer office suite.")
}

ENTERPRISE_SOFTWARE = {
    "workday": ("Workday Enterprise HCM", "Authentic enterprise human capital management system used by Global 2000 companies."),
    "oracle": ("Oracle HCM Cloud / Taleo", "Tier-1 enterprise recruitment and HR software suite."),
    "successfactors": ("SAP SuccessFactors", "Enterprise corporate human resources platform."),
    "sap": ("SAP Document Management", "Enterprise ERP document generator."),
    "docusign": ("DocuSign Digital Transaction System", "Cryptographically validated enterprise contract platform."),
    "adobesign": ("Adobe Acrobat Sign Enterprise", "Legitimate cryptographically certified e-signature platform."),
    "itext": ("iText Enterprise PDF Engine", "Enterprise automated document generation library."),
    "pdflib": ("PDFlib Automated Publishing Engine", "Corporate bulk document generator.")
}

SPECIFIC_OFFER_SCAM_PATTERNS = [
    {
        "pattern": r"(?:refundable|security|registration|training|induction|laptop|equipment|anti[- ]?virus|medical|courier|uniform|gate pass)\s*(?:fee|deposit|charges?|amount|cost)",
        "title": "Advance Deposit / Fee Demand Detected in Letter",
        "detail": "Legitimate employers never require candidates to pay for training, laptops, onboarding, or security deposits.",
        "severity": "high",
        "penalty": 40
    },
    {
        "pattern": r"(?:paytm|gpay|google pay|phonepe|upi id|qr code|scan and pay|transfer the amount to account)",
        "title": "Direct Payment / UPI Instruction in Offer Letter",
        "detail": "Formal corporate appointment letters never contain personal UPI IDs or bank transfer requests for job confirmation.",
        "severity": "high",
        "penalty": 45
    },
    {
        "pattern": r"(?:fail(?:ure|ing)? to (?:pay|deposit|transfer)|offer (?:stands )?cancelled if not paid|legal action (?:will be )?initiated if not deposited)",
        "title": "Coercive Payment Deadline / Cancellation Threat",
        "detail": "Scammers enforce arbitrary 24-hour payment deadlines to panic victims into paying before verifying.",
        "severity": "high",
        "penalty": 35
    },
    {
        "pattern": r"\b[a-zA-Z0-9._%+-]+@(gmail|yahoo|hotmail|outlook|protonmail)\.com\b",
        "title": "Free Public Webmail Listed as Corporate HR Contact",
        "detail": "Offer letter claims to represent a recognized company but provides an unverified public mailbox.",
        "severity": "high",
        "penalty": 30
    },
    {
        "pattern": r"(?:no interview|direct (?:selection|appointment|hiring)|without (?:any )?test|immediate placement)",
        "title": "Unrealistic Zero-Assessment Selection",
        "detail": "Reputable firms require multi-stage technical or behavioral evaluations before issuing formal offer letters.",
        "severity": "medium",
        "penalty": 20
    }
]

def analyze_pdf(file_bytes, claimed_company=""):
    metadata = {}
    has_signature = False
    raw_str = file_bytes[:100000] if len(file_bytes) > 100000 else file_bytes
    if b"/Sig" in file_bytes or b"/ByteRange" in file_bytes or b"/PKCS7" in file_bytes:
        has_signature = True

    try:
        reader = pypdf.PdfReader(io.BytesIO(file_bytes))
        doc_info = reader.metadata or {}
        for k, v in doc_info.items():
            clean_k = str(k).replace("/", "").lower()
            metadata[clean_k] = str(v) if v else ""
    except Exception:
        pass

    extracted_text = ""
    if pdfplumber is not None:
        try:
            with pdfplumber.open(io.BytesIO(file_bytes)) as pdf:
                for page in pdf.pages[:8]:
                    txt = page.extract_text()
                    if txt:
                        extracted_text += txt + "\n"
        except Exception:
            pass

    if not extracted_text.strip():
        try:
            reader = pypdf.PdfReader(io.BytesIO(file_bytes))
            for page in reader.pages[:8]:
                txt = page.extract_text()
                if txt:
                    extracted_text += txt + "\n"
        except Exception:
            pass

    producer = metadata.get("producer", "").strip()
    creator = metadata.get("creator", "").strip()
    author = metadata.get("author", "").strip()
    creation_date = metadata.get("creationdate", "").strip()
    mod_date = metadata.get("moddate", "").strip()

    forensic_flags = []
    software_verdict = {
        "software": producer or creator or "Standard PDF Generator",
        "status": "neutral",
        "details": "Document produced with standard PDF generation software."
    }

    combined_meta = f"{producer} {creator}".lower()
    
    # Check suspicious software
    for kw, (name, sev, desc) in SUSPICIOUS_SOFTWARE.items():
        if kw in combined_meta:
            software_verdict = {
                "software": name,
                "status": "suspicious",
                "details": desc
            }
            forensic_flags.append({
                "title": f"Document Created Using {name}",
                "detail": desc,
                "severity": sev,
                "penalty": 35 if sev == "high" else 20
            })
            break

    # Check enterprise software
    if software_verdict["status"] != "suspicious":
        for kw, (name, desc) in ENTERPRISE_SOFTWARE.items():
            if kw in combined_meta:
                software_verdict = {
                    "software": name,
                    "status": "legitimate",
                    "details": desc
                }
                forensic_flags.append({
                    "title": f"Verified Enterprise Generation Suite: {name}",
                    "detail": desc,
                    "severity": "low",
                    "penalty": -25
                })
                break

    # Digital Signature Check
    top_tier_brands = ["amazon", "google", "microsoft", "tcs", "tata", "infosys", "wipro", "accenture", "cognizant", "deloitte", "ibm", "capgemini"]
    claims_top_tier = any(b in (claimed_company or "").lower() for b in top_tier_brands) or any(b in extracted_text.lower() for b in top_tier_brands)

    if has_signature:
        forensic_flags.append({
            "title": "Cryptographic Digital Signature Container Present",
            "detail": "Document embeds a digital signature dictionary (/ByteRange /Sig) standard in authentic enterprise contracts.",
            "severity": "low",
            "penalty": -20
        })
    elif claims_top_tier:
        forensic_flags.append({
            "title": "Missing Cryptographic Digital Signature",
            "detail": "Fortune 500 corporations issue digitally signed cryptographically verified PDFs. This document lacks any digital signature container.",
            "severity": "medium",
            "penalty": 15
        })

    # Content pattern checks
    content_penalties = 0
    # Clean out negative disclaimer phrases so ethical policies aren't false-flagged
    clean_text = re.sub(r"(?:never|not|does not|do not|no)\s+(?:charge|ask for|require|solicit|demand)\s+[^.\n]+", "", extracted_text, flags=re.IGNORECASE)
    
    for pat in SPECIFIC_OFFER_SCAM_PATTERNS:
        if re.search(pat["pattern"], clean_text, re.IGNORECASE):
            forensic_flags.append({
                "title": pat["title"],
                "detail": pat["detail"],
                "severity": pat["severity"],
                "penalty": pat["penalty"]
            })
            content_penalties += pat["penalty"]

    return {
        "file_type": "pdf",
        "metadata": {
            "producer": producer or "Not Specified",
            "creator": creator or "Not Specified",
            "author": author or "Not Specified",
            "creation_date": creation_date or "Unknown",
            "mod_date": mod_date or "Unknown",
            "has_digital_signature": has_signature
        },
        "software_verdict": software_verdict,
        "forensic_flags": forensic_flags,
        "extracted_text": extracted_text.strip(),
        "content_penalties": content_penalties
    }

def analyze_image(file_bytes, filename, claimed_company=""):
    extracted_text = ""
    metadata = {}
    
    try:
        img = Image.open(io.BytesIO(file_bytes))
        metadata["format"] = img.format
        metadata["dimensions"] = f"{img.width}x{img.height}"
        metadata["mode"] = img.mode
        exif = img.getexif()
        if exif:
            for k, v in exif.items():
                metadata[str(k)] = str(v)
    except Exception:
        pass

    # Attempt OCR if pytesseract is usable
    try:
        import pytesseract
        extracted_text = pytesseract.image_to_string(Image.open(io.BytesIO(file_bytes)))
    except Exception:
        pass

    forensic_flags = []
    forensic_flags.append({
        "title": "Offer Letter Submitted as Raster Image",
        "detail": "Authentic enterprise employment offers are delivered as digitally compiled vector PDFs with selectable text, not compressed flat images.",
        "severity": "medium",
        "penalty": 20
    })

    content_penalties = 0
    if extracted_text:
        clean_text = re.sub(r"(?:never|not|does not|do not|no)\s+(?:charge|ask for|require|solicit|demand)\s+[^.\n]+", "", extracted_text, flags=re.IGNORECASE)
        for pat in SPECIFIC_OFFER_SCAM_PATTERNS:
            if re.search(pat["pattern"], clean_text, re.IGNORECASE):
                forensic_flags.append({
                    "title": pat["title"],
                    "detail": pat["detail"],
                    "severity": pat["severity"],
                    "penalty": pat["penalty"]
                })
                content_penalties += pat["penalty"]

    return {
        "file_type": "image",
        "metadata": metadata,
        "software_verdict": {
            "software": "Image File (" + (metadata.get("format") or "Raster") + ")",
            "status": "suspicious",
            "details": "Flat image offer letter. Scammers frequently circulate photos or screenshot flyers instead of formal PDFs."
        },
        "forensic_flags": forensic_flags,
        "extracted_text": extracted_text.strip(),
        "content_penalties": content_penalties
    }

def evaluate_document(file_bytes, filename, claimed_company="", model=None, explain_fn=None):
    is_pdf = filename.lower().endswith(".pdf")
    
    if is_pdf:
        analysis = analyze_pdf(file_bytes, claimed_company)
    else:
        analysis = analyze_image(file_bytes, filename, claimed_company)

    text = analysis["extracted_text"]
    flags = analysis["forensic_flags"]

    base_score = 15
    for f in flags:
        base_score += f.get("penalty", 0)

    # ML Model scoring if text extracted
    ml_score = None
    top_words = []
    if model and text and len(text.strip()) > 30:
        try:
            proba = model.predict_proba([text])[0][1]
            ml_score = round(float(proba) * 100)
            if explain_fn:
                top_words = explain_fn(model, text)
        except Exception:
            pass

    if ml_score is not None:
        final_score = int(round(0.55 * base_score + 0.45 * ml_score))
    else:
        final_score = base_score

    final_score = max(5, min(98, final_score))

    if final_score >= 70:
        level = "high"
        verdict_label = "🚨 Counterfeit / High-Risk Document"
        verdict_color = "hi"
        summary = "Critical forensic red flags identified. The document exhibits indicators of amateur desktop creation, advance fee solicitation, or forged letterheads."
    elif final_score >= 40:
        level = "medium"
        verdict_label = "⚠️ Suspicious Document (Manual Verification Needed)"
        verdict_color = "md"
        summary = "Anomalies detected in document provenance or terminology. Cross-check directly with the employer's official career portal before responding."
    else:
        level = "low"
        verdict_label = "✔ Likely Authentic Enterprise Document"
        verdict_color = "lo"
        summary = "The document exhibits professional corporate structural patterns and enterprise metadata consistent with legitimate enterprise HR generation."

    return {
        "filename": filename,
        "file_type": analysis["file_type"],
        "metadata": analysis["metadata"],
        "software_verdict": analysis["software_verdict"],
        "forensic_flags": flags,
        "extracted_text_preview": (text[:600] + "...") if len(text) > 600 else text,
        "full_text_length": len(text),
        "ml_score": ml_score,
        "forensic_score": max(0, min(100, base_score)),
        "score": final_score,
        "level": level,
        "verdict_label": verdict_label,
        "verdict_color": verdict_color,
        "summary": summary,
        "top_words": top_words
    }
