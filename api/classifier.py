import math
import urllib.parse
from collections import Counter
from sqlalchemy.orm import Session
from models import DomainList

# Map of major brands to their official domains for spoofing detection
BRAND_DOMAINS = {
    "paypal": "paypal.com",
    "netflix": "netflix.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "twitter": "twitter.com",
    "linkedin": "linkedin.com",
    "github": "github.com",
    "steam": "steampowered.com",
    "yahoo": "yahoo.com",
    "outlook": "outlook.com",
    "chase": "chase.com",
    "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com"
}

# Keywords commonly found in phishing domains
PHISHING_KEYWORDS = [
    "login", "signin", "verification", "verify", "secure", "account", 
    "update", "billing", "support", "portal", "recover", "refund",
    "security", "confirm", "wallet", "signin-alert", "claims"
]

# TLDs frequently used for malicious or low-cost domain campaigns
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "buzz", "club", 
    "work", "fit", "icu", "info", "date", "loan", "men", "win", "bid"
}

def get_domain_variations(domain: str):
    """
    Returns all parent domain variations for matching whitelists/blacklists.
    e.g. "sub.login.paypal.com" -> ["sub.login.paypal.com", "login.paypal.com", "paypal.com"]
    """
    domain = domain.lower().strip()
    # Handle brackets for IPv6 addresses
    if domain.startswith('[') and domain.endswith(']'):
        return [domain]
    
    parts = domain.split('.')
    variations = []
    for i in range(len(parts)):
        sub = '.'.join(parts[i:])
        if len(parts[i:]) >= 2:  # Ignore top-level domains like "com", "org"
            variations.append(sub)
    return variations

def calculate_entropy(domain_body: str) -> float:
    """
    Calculates the Shannon entropy of the main part of the domain.
    Higher entropy indicates random/algorithmically generated strings.
    """
    if not domain_body:
        return 0.0
    counts = Counter(domain_body)
    entropy = 0.0
    for char, count in counts.items():
        prob = count / len(domain_body)
        entropy -= prob * math.log2(prob)
    return entropy

def check_url(url: str, db: Session):
    """
    Evaluates a URL and returns (score, status, reasons)
    Score: 0.0 (Safe) to 1.0 (Dangerous)
    Status: 'safe', 'suspicious', 'dangerous'
    reasons: List of strings detailing why the rating was assigned.
    """
    # Parse URL
    try:
        parsed = urllib.parse.urlparse(url.strip())
        domain = parsed.netloc.lower()
        if ":" in domain:
            domain = domain.split(":")[0]  # Remove port if present
    except Exception:
        return 1.0, "dangerous", ["Malformed URL structure"]

    if not domain:
        return 1.0, "dangerous", ["No domain or hostname specified in URL"]

    # 1. Database Check (Whitelist / Blacklist)
    variations = get_domain_variations(domain)
    
    # Check Blacklist first
    blacklist_match = db.query(DomainList).filter(
        DomainList.domain.in_(variations), 
        DomainList.list_type == "blacklist"
    ).first()
    
    if blacklist_match:
        reason = f"Matches blacklisted domain in safety database: {blacklist_match.domain}"
        if blacklist_match.reason:
            reason += f" ({blacklist_match.reason})"
        return 1.0, "dangerous", [reason]

    # Check Whitelist
    whitelist_match = db.query(DomainList).filter(
        DomainList.domain.in_(variations), 
        DomainList.list_type == "whitelist"
    ).first()
    
    if whitelist_match:
        return 0.0, "safe", [f"Verified safe website: {whitelist_match.domain}"]

    # 2. Heuristics Check
    score = 0.0
    reasons = []

    # IP Address Check (Phishing sites often use direct IPs)
    is_ip = False
    clean_domain = domain.replace('[', '').replace(']', '')
    # Check IPv4
    parts = clean_domain.split('.')
    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        is_ip = True
    # Check IPv6 (basic check for colons)
    elif ":" in clean_domain:
        is_ip = True
        
    if is_ip:
        score += 0.4
        reasons.append("Uses raw IP address instead of domain name")

    # Brand Spoofing Check
    for brand, official_domain in BRAND_DOMAINS.items():
        if brand in domain:
            # Check if this domain is a variation of the official domain
            # e.g., if official is "paypal.com", variations include "paypal.com", "service.paypal.com"
            official_variations = get_domain_variations(official_domain)
            is_official = False
            for var in variations:
                if var in official_variations:
                    is_official = True
                    break
            
            if not is_official:
                score += 0.6
                reasons.append(f"Contains brand name '{brand}' but is NOT the official domain ({official_domain})")

    # Phishing Keywords Check
    matched_keywords = []
    for kw in PHISHING_KEYWORDS:
        if kw in domain or kw in parsed.path.lower():
            matched_keywords.append(kw)
    if matched_keywords:
        kw_count = len(matched_keywords)
        weight = min(0.15 * kw_count, 0.4)
        score += weight
        reasons.append(f"Contains security-sensitive keyword(s): {', '.join(matched_keywords)}")

    # URL Length Check
    if len(url) > 100:
        score += 0.2
        reasons.append(f"URL is excessively long ({len(url)} characters)")
    elif len(url) > 75:
        score += 0.1
        reasons.append(f"URL is long ({len(url)} characters)")

    # Subdomain Count Check
    dot_count = domain.count('.')
    if dot_count > 3:
        score += 0.2
        reasons.append(f"Unusually high number of subdomains ({dot_count} subdomains)")

    # Special Characters Check
    if '-' in domain:
        score += 0.1
        reasons.append("Domain name contains suspicious hyphens")
    if '@' in parsed.netloc or '@' in parsed.path:
        score += 0.3
        reasons.append("URL contains '@' symbol, which is used to mask the true destination")

    # Suspicious TLD Check
    tld = domain.split('.')[-1]
    if tld in SUSPICIOUS_TLDS:
        score += 0.2
        reasons.append(f"Uses a high-risk top-level domain (.{tld})")

    # Domain Entropy Check (look for random strings)
    # Extract the registrable part of the domain (excluding subdomains and TLD)
    domain_parts = domain.split('.')
    if len(domain_parts) >= 2:
        domain_body = domain_parts[-2]
    else:
        domain_body = domain
        
    entropy = calculate_entropy(domain_body)
    if entropy > 4.2:
        score += 0.2
        reasons.append("High domain name character randomness (possible dynamically generated domain)")

    # Unencrypted HTTP Connection Check
    if parsed.scheme == "http":
        score += 0.15
        reasons.append("Unencrypted connection (HTTP protocol instead of HTTPS)")

    # Normalize score between 0.0 and 1.0
    score = min(score, 1.0)
    score = max(score, 0.0)

    # Determine status
    if score >= 0.70:
        status = "dangerous"
    elif score >= 0.40:
        status = "suspicious"
    else:
        status = "safe"

    if not reasons:
        reasons.append("No suspicious indicators identified")

    return round(score, 2), status, reasons
