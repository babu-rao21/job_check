"""Live company checks: DNS, MX records, domain age (WHOIS), HTTPS website reachability."""
import socket, datetime, re
from urllib.parse import urlparse
import requests
from rules import FREE
def _domain(email, url):
    m = re.search(r"@([\w.-]+\.[a-z]{2,})", (email or "").lower())
    if m and m.group(1) not in FREE: return m.group(1)
    if url:
        h = urlparse(url if "://" in url else "https://"+url).hostname
        if h and not re.search(r"(bit\.ly|tinyurl|t\.me|wa\.me|forms\.gle)", h): return h
    return None
def verify_company(company, email, url):
    checks, penalty = [], 0.0
    dom = _domain(email, url)
    if not dom:
        return [{"name":"Company domain","status":"warn","detail":"No company domain found to verify."}], 0.5, None
    try: socket.gethostbyname(dom); checks.append({"name":"Domain resolves","status":"ok","detail":dom})
    except Exception: checks.append({"name":"Domain resolves","status":"bad","detail":dom+" does not exist"}); penalty+=1.5
    try:
        import dns.resolver; dns.resolver.resolve(dom,"MX",lifetime=4)
        checks.append({"name":"Email server (MX)","status":"ok","detail":"Domain can receive mail"})
    except Exception: checks.append({"name":"Email server (MX)","status":"warn","detail":"No mail records found"}); penalty+=0.6
    try:
        import whois; c = whois.whois(dom).creation_date
        c = c[0] if isinstance(c,list) else c
        if c is not None:
            if hasattr(c, "tzinfo") and c.tzinfo is not None:
                c = c.replace(tzinfo=None)
            days = (datetime.datetime.now()-c).days
            if days<180: checks.append({"name":"Domain age","status":"bad","detail":f"Registered only {days} days ago"}); penalty+=1.5
            else: checks.append({"name":"Domain age","status":"ok","detail":f"{days//365} yr {(days%365)//30} mo old"})
        else:
            checks.append({"name":"Domain age","status":"warn","detail":"WHOIS date unavailable"})
    except Exception: checks.append({"name":"Domain age","status":"warn","detail":"WHOIS unavailable"})
    try:
        r = requests.get("https://"+dom, timeout=5, headers={"User-Agent":"JobCheck/1.0"})
        checks.append({"name":"HTTPS website","status":"ok" if r.ok else "warn","detail":f"HTTP {r.status_code}"})
    except Exception: checks.append({"name":"HTTPS website","status":"bad","detail":"Website unreachable over HTTPS"}); penalty+=0.8
    return checks, penalty, dom
