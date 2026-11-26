import re, socket, ipaddress, urllib.parse
import urllib.request
import ssl
from bs4 import BeautifulSoup

def is_private_ip(hostname):
    try:
        # Resolve hostname to IP addresses
        addr_info = socket.getaddrinfo(hostname, None)
        for _, _, _, _, sockaddr in addr_info:
            ip_str = sockaddr[0]
            ip = ipaddress.ip_address(ip_str)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return True, ip_str
        return False, None
    except Exception as e:
        return True, f"Unresolvable hostname: {str(e)}"

def fetch_job_url(raw_url):
    url = raw_url.strip()
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urllib.parse.urlparse(url)
    hostname = parsed.hostname
    if not hostname:
        return {"error": "Invalid URL provided."}

    # SSRF Check
    blocked, ip = is_private_ip(hostname)
    if blocked:
        return {"error": f"Security Alert (SSRF Protection): Target host resolves to private/internal IP address ({ip})."}

    # Fetch content with limit & timeout
    headers = {
        "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9"
    }

    req = urllib.request.Request(url, headers=headers)
    ctx = ssl.create_default_context()
    
    try:
        with urllib.request.urlopen(req, timeout=5, context=ctx) as response:
            content_type = response.headers.get("Content-Type", "").lower()
            if "text/html" not in content_type and "application/xhtml" not in content_type and "text/plain" not in content_type:
                return {"error": f"URL did not return HTML content (Content-Type: {content_type})."}
            
            raw_bytes = response.read(1024 * 1024) # Max 1MB
            charset = response.headers.get_content_charset() or "utf-8"
            html = raw_bytes.decode(charset, errors="replace")
    except urllib.error.HTTPError as e:
        return {"error": f"HTTP Error {e.code}: {e.reason}"}
    except urllib.error.URLError as e:
        return {"error": f"Network Error: {str(e.reason)}"}
    except socket.timeout:
        return {"error": "Connection timed out (5s limit exceeded)."}
    except Exception as e:
        return {"error": f"Fetch failed: {str(e)}"}

    # Parse HTML with BeautifulSoup
    soup = BeautifulSoup(html, "html.parser")

    # Clean out scripts, styles, nav, footer
    for tag in soup(["script", "style", "nav", "footer", "header", "noscript", "svg"]):
        tag.decompose()

    # Extract Title
    title = ""
    og_title = soup.find("meta", property="og:title")
    if og_title and og_title.get("content"):
        title = og_title["content"].strip()
    elif soup.title and soup.title.string:
        title = soup.title.string.strip()
    elif soup.find("h1"):
        title = soup.find("h1").get_text(strip=True)

    # Extract Company
    company = ""
    og_site = soup.find("meta", property="og:site_name")
    if og_site and og_site.get("content"):
        company = og_site["content"].strip()
    else:
        # Fallback to domain name heuristics (e.g. careers.google.com -> Google)
        parts = hostname.split(".")
        if len(parts) >= 2:
            main_domain = parts[-2].capitalize()
            if main_domain not in ["Com", "Org", "Net", "Co", "In", "Io"]:
                company = main_domain

    # Extract Main Body Text
    main_el = soup.find("article") or soup.find("main") or soup.find(class_=re.compile(r"job[-_]?(description|detail|body|content)", re.I)) or soup.body
    
    if main_el:
        text = main_el.get_text(separator=" ", strip=True)
    else:
        text = soup.get_text(separator=" ", strip=True)

    # Collapse multiple whitespaces
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) > 3500:
        text = text[:3500] + "..."

    return {
        "ok": True,
        "url": url,
        "hostname": hostname,
        "is_https": url.startswith("https://"),
        "title": title[:150],
        "company": company[:100],
        "text": text,
        "text_length": len(text)
    }
