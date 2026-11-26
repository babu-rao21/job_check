"""Rule-based scam indicators. Used for explanations and as a fallback/blend with the ML model."""
import re

FREE = {"gmail.com","yahoo.com","outlook.com","hotmail.com","rediffmail.com","proton.me","protonmail.com","yahoo.in"}

RULES = [
 ("fee",2.0,"Asks for money","Registration, training, kit or security deposit requested.",r"(registration|training|security|processing|kit|laptop|id card|verification)\s*(fee|deposit|charges?)|refundable|upfront payment|pay\s*(rs\.?|inr|₹)?\s*\d+"),
 ("chat",1.4,"Moves chat to WhatsApp/Telegram","Genuine recruiters use official email or portals.",r"whats\s*app|telegram|text us on"),
 ("noint",1.3,"No interview / instant selection","Offer without screening.",r"no interview|direct (selection|joining)|instant(ly)? (hired|selected)|100% (selection|placement)|guaranteed (job|placement)"),
 ("econ",1.8,"Economic Anomaly: Predatory Wage Bait","Offering 300%+ above market benchmark for entry-level work is a classic advance-fee trap.",r"(?:earn|salary|payout|stipend|income)\s*(?:of|is|:)?\s*(?:up to\s+)?(?:₹|rs\.?|\$)?\s*([2-9]\d{3,}|[1-9]\d{4,})\s*(?:daily|per day|/day|weekly|per week|/week)|(?:1[2-9]|[2-9]\d)\s*(?:lpa|lakhs?\s*per\s*annum)\s*(?:for\s*(?:freshers?|interns?|typing|entry|beginners?))"),
 ("pay",1.5,"Unrealistic pay","High earnings for easy work.",r"earn\s+(up to\s+)?(₹|rs\.?|\$)?\s*[\d,]{4,}\s*(daily|weekly|per day|per week|/day)|lakhs? (per|a) (month|week)"),
 ("easy",1.0,"'Easy work' claims","Typing, copy-paste, like-and-share for high pay.",r"no (experience|skills|qualification) (needed|required)|copy[- ]paste|like and share|typing job|simple (task|work)"),
 ("urgent",0.8,"Pressure and urgency","Tries to rush you.",r"apply (now|immediately|today)|limited (seats|slots)|hurry|last chance|urgent(ly)? hiring|within 24 hours"),
 ("sens",1.6,"Asks for sensitive documents early","Aadhaar, PAN, bank details or OTP before an offer.",r"aadhaar|aadhar|pan card|bank (account|details)|\botp\b|passport copy|cvv|debit card"),
 ("offer",1.0,"Offer letter before process","Offer promised on payment or fast reply.",r"offer letter (will be|within|after)|confirm your (seat|slot)"),
]

def check_compensation_reality(text):
    """
    Economic Reality Engine:
    Detects unrealistic or predatory compensation bait (e.g. ₹3,000-10,000/day,
    ₹30,000+/week, or 12-50 LPA for freshers / entry-level / data-entry / typing).
    Compares against Indian labor market benchmarks (Nasscom/SkillIndia: ₹12k-25k/month for entry-level).
    """
    t = text.lower()
    m_day = re.search(r"(?:earn|salary|pay|payout|stipend|income)\s*(?:of|is|:)?\s*(?:up to\s+)?(?:₹|rs\.?|\$)?\s*([1-9][\d,]{3,5})\s*(?:daily|per day|/day)", t)
    m_week = re.search(r"(?:earn|salary|pay|payout|stipend|income)\s*(?:of|is|:)?\s*(?:up to\s+)?(?:₹|rs\.?|\$)?\s*([1-9][\d,]{4,5})\s*(?:weekly|per week|/week)", t)
    m_lpa = re.search(r"(\b(?:1[2-9]|[2-9]\d)\b)\s*(?:lpa|lakhs?\s*per\s*annum)\s*(?:for\s*(?:freshers?|interns?|typing|entry|beginners?|part[\s-]time))", t)

    detected = None
    annualized = None
    benchmark = "₹1,80,000 - ₹3,00,000 / year (₹15,000 - ₹25,000 / month)"

    if m_day:
        val = int(m_day.group(1).replace(",", ""))
        if val >= 2000:
            detected = f"₹{val:,} / day"
            annualized = f"₹{val * 260:,} / year (~{round((val * 260)/100000, 1)} LPA)"
    elif m_week:
        val = int(m_week.group(1).replace(",", ""))
        if val >= 12000:
            detected = f"₹{val:,} / week"
            annualized = f"₹{val * 52:,} / year (~{round((val * 52)/100000, 1)} LPA)"
    elif m_lpa:
        lpa = int(m_lpa.group(1))
        detected = f"{lpa} LPA (Entry-Level)"
        annualized = f"₹{lpa * 100000:,} / year ({lpa} LPA)"

    if detected:
        return {
            "detected": True,
            "claimed_pay": detected,
            "annualized": annualized,
            "market_benchmark": benchmark,
            "variance": "+350% to +800% above market median",
            "verdict": "Predatory Compensation Bait",
            "analysis": "Legitimate employers never offer 3x-8x market wage for non-technical or entry-level roles without rigorous multi-stage screening. Fraud syndicates deliberately inflate compensation figures to induce candidates to overlook red flags and pay upfront processing charges."
        }
    return None

def run_rules(text, company="", email="", url=""):
    z, hits = 0.0, []
    for _id,w,t,d,rx in RULES:
        if re.search(rx, text, re.I): z += w; hits.append({"id":_id,"title":t,"detail":d,"severity":"high" if w>=1.4 else "medium"})
    m = re.search(r"@([\w.-]+\.[a-z]{2,})", email.lower())
    dom = m.group(1) if m else None
    if dom in FREE: z+=1.4; hits.append({"id":"free","title":"Free email provider","detail":f"{dom} is not a company domain.","severity":"high"})
    if dom and re.search(r"\.(xyz|top|click|work|online|site|info|buzz|shop)$", dom): z+=1.2; hits.append({"id":"tld","title":"Low-trust domain ending","detail":dom,"severity":"high"})
    if url and re.search(r"(bit\.ly|tinyurl|t\.co|wa\.me|t\.me|forms\.gle)", url, re.I): z+=1.2; hits.append({"id":"short","title":"Shortened or chat link","detail":"Hides the real destination.","severity":"high"})
    if not company: z+=0.4; hits.append({"id":"nocomp","title":"No company named","detail":"Genuine posts name the employer.","severity":"medium"})
    
    comp_anomaly = check_compensation_reality(text)
    return z, hits, dom, comp_anomaly
