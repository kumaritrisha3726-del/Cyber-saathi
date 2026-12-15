"""Modular scam and phishing detection engine for Cyber Saathi.

All scoring is deterministic and rule/heuristic-driven so results are
explainable in calm, plain English for students, families, and everyday users.
An optional environment-variable AI hook is included and safely falls back to
the rule engine when offline or unconfigured.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse


# Well-known legitimate domains to prevent false alarms on normal safe websites.
SAFE_DOMAINS = {
    "google.com",
    "google.co.in",
    "wikipedia.org",
    "github.com",
    "youtube.com",
    "microsoft.com",
    "apple.com",
    "amazon.com",
    "amazon.in",
    "flipkart.com",
    "sbi.co.in",
    "onlinesbi.sbi",
    "hdfcbank.com",
    "icicibank.com",
    "axisbank.com",
    "npci.org.in",
    "uidai.gov.in",
    "irctc.co.in",
    "india.gov.in",
    "python.org",
    "mozilla.org",
    "coursera.org",
    "khanacademy.org",
    "linkedin.com",
    "paypal.com",
    "netflix.com",
    "whatsapp.com",
    "instagram.com",
    "facebook.com",
}

TRUSTED_SUFFIXES = (".gov.in", ".nic.in", ".ac.in", ".edu.in", ".edu", ".gov")

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "rb.gy",
    "ow.ly",
    "goo.gl",
    "shorturl.at",
    "tiny.cc",
    "lnkd.in",
    "rebrand.ly",
    "buff.ly",
    "short.io",
}

HIGH_RISK_TLDS = {
    "xyz",
    "top",
    "click",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "buzz",
    "loan",
    "work",
    "cam",
    "rest",
    "icu",
    "vip",
    "cfd",
    "sbs",
}

BRAND_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "axis": ("axisbank.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "gpay": ("pay.google.com", "google.com"),
    "amazon": ("amazon.com", "amazon.in"),
    "flipkart": ("flipkart.com",),
    "google": ("google.com", "google.co.in"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com"),
    "apple": ("apple.com", "icloud.com"),
    "netflix": ("netflix.com",),
    "irctc": ("irctc.co.in",),
    "uidai": ("uidai.gov.in",),
    "aadhaar": ("uidai.gov.in",),
    "npci": ("npci.org.in",),
    "fedex": ("fedex.com",),
    "dhl": ("dhl.com",),
    "indiapost": ("indiapost.gov.in",),
    "whatsapp": ("whatsapp.com",),
    "instagram": ("instagram.com",),
    "facebook": ("facebook.com",),
}

SUSPICIOUS_PATH_KEYWORDS = (
    "verify",
    "kyc",
    "login",
    "signin",
    "sign-in",
    "update",
    "reward",
    "claim",
    "prize",
    "refund",
    "wallet",
    "otp",
    "secure-account",
    "suspend",
    "blocked",
)

REDIRECT_QUERY_KEYS = ("redirect=", "url=", "next=", "target=", "dest=", "return=")

URGENCY_PATTERNS = [
    r"\baccount\s+(?:is\s+)?(?:blocked|suspended|deactivated|frozen|closed)\b",
    r"\bfinal\s+(?:warning|notice|reminder)\b",
    r"\blast\s+(?:chance|warning)\b",
    r"\bwithin\s+(?:\d+\s*)?(?:hours?|hrs?|minutes?|mins?)\b",
    r"\bimmediately\b",
    r"\burgent(?:\s+action)?\b",
    r"\bkyc\s+(?:expired|pending|suspended|incomplete)\b",
    r"\blegal\s+action\b",
    r"\bwill\s+be\s+(?:blocked|disconnected|terminated|suspended)\b",
]

CREDENTIAL_TRAP_PATTERNS = [
    r"\botp\b",
    r"\b(?:upi\s*)?pin\b",
    r"\bcvv\b",
    r"\bpass(?:word|code)\b",
    r"\bmpin\b",
    r"\batm\s+pin\b",
    r"\bcard\s+(?:number|details)\b",
    r"\bnet\s*banking\b",
    r"\bshare\s+(?:the\s+)?code\b",
    r"\bprocessing\s+fee\b",
    r"\bregistration\s+fee\b",
    r"\bpay\s+(?:rs\.?|inr|₹)\s*\d+",
]

PRIZE_BAIT_PATTERNS = [
    r"\bcongratulations\b",
    r"\byou\s+(?:have\s+)?won\b",
    r"\blottery\b",
    r"\bcashback\b",
    r"\bfree\s+gift\b",
    r"\bclaim\s+(?:your\s+)?(?:prize|reward|gift|bonus)\b",
    r"\bjackpot\b",
    r"\blucky\s+draw\b",
    r"\bscratch\s+card\b",
]

IMPERSONATION_PATTERNS = [
    r"\bsbi\b",
    r"\bhdfc\b",
    r"\bicici\b",
    r"\baxis\s*bank\b",
    r"\brbi\b",
    r"\bbank\s+(?:team|support|alert|department)\b",
    r"\bcustomer\s+care\b",
    r"\bindia\s*post\b",
    r"\bfedex\b",
    r"\bdhl\b",
    r"\bbluedart\b",
    r"\b(?:parcel|package|courier)\b",
    r"\bcustoms\b",
    r"\bincome\s+tax\b",
    r"\baadhaar\b",
    r"\buidai\b",
    r"\bpan\s+card\b",
    r"\b(?:college|university)\s+portal\b",
    r"\bscholarship\b",
    r"\belectricity\s+(?:bill|board|department)\b",
]


@dataclass
class DetectionContext:
    score: int = 0
    red_flags: list[str] = field(default_factory=list)
    tactic_weights: dict[str, int] = field(default_factory=dict)

    def add_signal(self, points: int, flag: str, tactic: str) -> None:
        self.score += points
        if flag and flag not in self.red_flags:
            self.red_flags.append(flag)
        self.tactic_weights[tactic] = self.tactic_weights.get(tactic, 0) + points


def _is_official_domain(host: str, domain: str) -> bool:
    return host == domain or host.endswith(f".{domain}")


def _is_safe_host(host: str) -> bool:
    if any(_is_official_domain(host, safe) for safe in SAFE_DOMAINS):
        return True
    return any(host.endswith(suffix) for suffix in TRUSTED_SUFFIXES)


def _normalize_leet(text: str) -> str:
    replacements = str.maketrans(
        {
            "0": "o",
            "1": "l",
            "3": "e",
            "4": "a",
            "5": "s",
            "7": "t",
            "@": "a",
        }
    )
    return text.lower().translate(replacements).replace("rn", "m")


def normalize_url(raw_url: str) -> tuple[str, bool]:
    """Trim whitespace and ensure a scheme exists for safe URL parsing.

    Returns (normalized_url, has_explicit_scheme).
    """
    cleaned = (raw_url or "").strip()
    if not cleaned:
        return "", False

    lower = cleaned.lower()
    if lower.startswith("http://") or lower.startswith("https://"):
        return cleaned, True

    return f"http://{cleaned}", False


def _is_ip_host(host: str) -> bool:
    if not host:
        return False
    stripped = host.strip("[]")
    try:
        ipaddress.ip_address(stripped)
        return True
    except ValueError:
        return False


def analyze_url(raw_url: str, ctx: DetectionContext) -> dict[str, Any]:
    """Inspect a URL for phishing and scam indicators."""
    normalized, has_explicit_scheme = normalize_url(raw_url)
    if not normalized:
        return {"present": False}

    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower().rstrip(".")
    netloc = (parsed.netloc or "").lower()
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()
    is_safe = _is_safe_host(host)

    # 1. Missing HTTPS check
    if has_explicit_scheme and parsed.scheme == "http" and not is_safe:
        ctx.add_signal(
            18,
            "This link uses an unencrypted 'http://' address instead of secure 'https://'.",
            "Suspicious Link",
        )
    elif has_explicit_scheme and parsed.scheme == "http" and is_safe:
        ctx.add_signal(
            8,
            "This link starts with 'http://' instead of 'https://'; prefer typing the address directly.",
            "Suspicious Link",
        )
    elif not has_explicit_scheme and not is_safe:
        ctx.add_signal(
            8,
            "No 'https://' security prefix was included, so verify the site carefully before entering details.",
            "Suspicious Link",
        )

    # 2. Raw IP address in URL
    if _is_ip_host(host):
        ctx.add_signal(
            35,
            "The link uses a raw number address (IP) instead of a real company name, which scammers often use to hide.",
            "Suspicious Link",
        )

    # 3. Known URL shorteners
    if host in URL_SHORTENERS:
        ctx.add_signal(
            26,
            f"This uses a link shortener ({host}), which hides the real destination website until you open it.",
            "Suspicious Link",
        )

    # 4. Unusual / high-risk TLDs
    if "." in host and not _is_ip_host(host):
        tld = host.rsplit(".", 1)[-1]
        if tld in HIGH_RISK_TLDS:
            ctx.add_signal(
                22,
                f"The web address ends in '.{tld}', an unusual ending frequently used by short-lived scam sites.",
                "Suspicious Link",
            )

    # 5. Excessive subdomains or hyphens
    if host and not _is_ip_host(host) and not is_safe:
        domain_without_www = host[4:] if host.startswith("www.") else host
        if domain_without_www.count(".") >= 3:
            ctx.add_signal(
                18,
                "The web address has many extra dot-separated parts, a common trick to make a fake site look official.",
                "Suspicious Link",
            )
        if domain_without_www.count("-") >= 3:
            ctx.add_signal(
                16,
                "The web address uses many hyphens (-), which scammers use to imitate trusted brands.",
                "Suspicious Link",
            )

    # 6. Lookalike / misspelled brand names
    normalized_host = _normalize_leet(host)
    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        if any(_is_official_domain(host, official) for official in official_domains):
            continue
        if brand in host or brand in normalized_host:
            ctx.add_signal(
                36,
                f"The web address mentions or imitates '{brand.upper()}' on an unofficial domain ({host}).",
                "Impersonation",
            )
            break

    # 7. Suspicious '@' authority, redirect parameters, or sensitive path keywords
    if "@" in netloc:
        ctx.add_signal(
            30,
            "The link contains an '@' symbol, which can disguise the real website you are being sent to.",
            "Suspicious Link",
        )

    if any(key in parsed.query.lower() for key in REDIRECT_QUERY_KEYS):
        ctx.add_signal(
            16,
            "The link includes a redirect parameter that can forward you to another hidden page.",
            "Suspicious Link",
        )

    if not is_safe and any(kw in path_and_query for kw in SUSPICIOUS_PATH_KEYWORDS):
        ctx.add_signal(
            18,
            "The link path asks you to verify, log in, update KYC, or claim a reward on an unverified site.",
            "Suspicious Link",
        )

    return {
        "present": True,
        "normalized_url": normalized,
        "host": host,
        "is_safe_domain": is_safe,
    }


def _count_matches(text: str, patterns: list[str]) -> int:
    return sum(1 for pattern in patterns if re.search(pattern, text, re.IGNORECASE))


def analyze_message(raw_message: str, ctx: DetectionContext) -> dict[str, Any]:
    """Inspect message text for social-engineering and scam cues."""
    message = (raw_message or "").strip()
    if not message:
        return {"present": False}

    urgency_hits = _count_matches(message, URGENCY_PATTERNS)
    if urgency_hits >= 2:
        ctx.add_signal(
            36,
            "The message uses multiple urgent threats or strict deadlines to panic you into clicking quickly.",
            "Urgency / Fear Trick",
        )
    elif urgency_hits == 1:
        ctx.add_signal(
            26,
            "The message creates artificial urgency or fear (like an account block warning) to rush your decision.",
            "Urgency / Fear Trick",
        )

    credential_hits = _count_matches(message, CREDENTIAL_TRAP_PATTERNS)
    if credential_hits >= 2:
        ctx.add_signal(
            38,
            "It asks for sensitive secrets or money (OTP, PIN, CVV, password, or fee)—real banks never ask for these.",
            "OTP / Password / Payment Trap",
        )
    elif credential_hits == 1:
        ctx.add_signal(
            30,
            "It mentions sharing an OTP, PIN, password, or paying a fee, which is a major sign of a trap.",
            "OTP / Password / Payment Trap",
        )

    prize_hits = _count_matches(message, PRIZE_BAIT_PATTERNS)
    if prize_hits >= 1:
        ctx.add_signal(
            30,
            "It promises an unexpected prize, lottery win, gift, or cashback to tempt you into clicking.",
            "Fake Prize or Cashback",
        )

    impersonation_hits = _count_matches(message, IMPERSONATION_PATTERNS)
    if impersonation_hits >= 1:
        # Only add heavy impersonation weight when paired with other cues or link risk;
        # benign mentions alone stay gentle to avoid false alarms.
        if ctx.score > 0 or urgency_hits > 0 or credential_hits > 0 or prize_hits > 0:
            ctx.add_signal(
                20,
                "It claims to be from a bank, delivery service, or government/college portal to earn your trust.",
                "Impersonation",
            )
        else:
            ctx.add_signal(
                8,
                "It mentions a well-known bank, delivery, or official portal—always verify in the official app.",
                "Impersonation",
            )

    return {"present": True}


def _select_primary_tactic(ctx: DetectionContext, clamped_score: int) -> tuple[str, list[str]]:
    if clamped_score < 20 and not ctx.tactic_weights:
        return "No Clear Scam Signs", []

    ordered = sorted(
        ctx.tactic_weights.items(),
        key=lambda item: item[1],
        reverse=True,
    )
    tactics = [name for name, _ in ordered]
    if clamped_score < 30 and not tactics:
        return "No Clear Scam Signs", []
    return tactics[0] if tactics else "No Clear Scam Signs", tactics


def _build_next_steps(risk_level: str, primary_tactic: str) -> list[str]:
    if risk_level == "High":
        steps = [
            "Do not click any link, download files, or reply to this message.",
            "Never share an OTP, PIN, CVV, password, or UPI approval with anyone.",
            "Open the official app or type the official website address yourself to check your account.",
            "If you already clicked or shared details, call your bank immediately and tell a trusted family member.",
        ]
    elif risk_level == "Medium":
        steps = [
            "Pause before clicking—double-check who really sent this link or message.",
            "Visit the official website or app directly instead of using the link provided.",
            "Ask a family member, friend, or teacher if you are unsure whether the offer or alert is real.",
        ]
    else:
        steps = [
            "No obvious scam tricks were found, but still check the web address spelling before signing in.",
            "Only enter passwords or payments on official apps and 'https://' websites you trust.",
        ]

    if primary_tactic == "Fake Prize or Cashback" and risk_level != "Low":
        steps.append("Remember: real rewards do not require a processing fee or your bank PIN to claim.")
    return steps


def optional_ai_enrichment(
    url: str,
    message: str,
    baseline_result: dict[str, Any],
) -> dict[str, Any] | None:
    """Optional AI/LLM hook controlled by environment variables.

    Set CYBER_SAATHI_ENABLE_AI=1 and CYBER_SAATHI_AI_API_KEY (with optional
    CYBER_SAATHI_AI_ENDPOINT / CYBER_SAATHI_AI_MODEL) to enable.
    Safely returns None on missing config, network errors, or timeouts so the
    deterministic rule engine always remains available.
    """
    if os.environ.get("CYBER_SAATHI_ENABLE_AI", "").strip() != "1":
        return None

    api_key = os.environ.get("CYBER_SAATHI_AI_API_KEY", "").strip()
    if not api_key:
        return None

    endpoint = os.environ.get(
        "CYBER_SAATHI_AI_ENDPOINT",
        "https://api.openai.com/v1/chat/completions",
    ).strip()
    model = os.environ.get("CYBER_SAATHI_AI_MODEL", "gpt-4o-mini").strip()

    payload = {
        "model": model,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are Cyber Saathi. In one calm, plain-English sentence, "
                    "summarize why this link/message looks safe or risky for a non-technical user."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"URL: {url or 'None'}\n"
                    f"Message: {message or 'None'}\n"
                    f"Rule Score: {baseline_result['risk_score']}/100 ({baseline_result['risk_level']})"
                ),
            },
        ],
        "max_tokens": 90,
        "temperature": 0.2,
    }

    req = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            summary = data["choices"][0]["message"]["content"].strip()
            if summary:
                return {"ai_summary": summary}
    except (urllib.error.URLError, KeyError, IndexError, ValueError, TimeoutError):
        return None

    return None


def analyze_submission(
    input_type: str = "both",
    url: str = "",
    message: str = "",
) -> dict[str, Any]:
    """Run full Cyber Saathi analysis and return a plain-English report."""
    cleaned_type = (input_type or "both").strip().lower()
    if cleaned_type not in {"url", "message", "both"}:
        cleaned_type = "both"

    cleaned_url = (url or "").strip()
    cleaned_message = (message or "").strip()

    ctx = DetectionContext()
    url_info: dict[str, Any] = {"present": False}
    msg_info: dict[str, Any] = {"present": False}

    if cleaned_type in {"url", "both"} and cleaned_url:
        url_info = analyze_url(cleaned_url, ctx)

    if cleaned_type in {"message", "both"} and cleaned_message:
        msg_info = analyze_message(cleaned_message, ctx)

    # Also extract any URLs embedded inside a message if no separate URL was given
    if not url_info.get("present") and cleaned_message:
        embedded_urls = re.findall(r"https?://[^\s<>'\"]+", cleaned_message, re.IGNORECASE)
        if not embedded_urls:
            embedded_urls = re.findall(
                r"\b(?:[a-z0-9-]+\.)+(?:com|in|org|net|xyz|top|tk|ml|ga|cf|click|ly|co|me|info)(?:/[^\s<>'\"]*)?",
                cleaned_message,
                re.IGNORECASE,
            )
        if embedded_urls:
            url_info = analyze_url(embedded_urls[0], ctx)

    risk_score = max(0, min(100, ctx.score))

    if risk_score >= 65:
        risk_level = "High"
    elif risk_score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    primary_tactic, detected_tactics = _select_primary_tactic(ctx, risk_score)
    red_flags = list(ctx.red_flags)
    if not red_flags:
        red_flags.append(
            "No common scam tricks, fake brand links, or urgent password traps were detected."
        )

    next_steps = _build_next_steps(risk_level, primary_tactic)

    result: dict[str, Any] = {
        "input_type": cleaned_type,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "scam_tactic": primary_tactic,
        "detected_tactics": detected_tactics,
        "red_flags": red_flags,
        "next_steps": next_steps,
        "analyzed_url": url_info.get("normalized_url", ""),
        "ai_used": False,
        "ai_summary": None,
    }

    ai_extra = optional_ai_enrichment(cleaned_url, cleaned_message, result)
    if ai_extra:
        result["ai_used"] = True
        result["ai_summary"] = ai_extra["ai_summary"]

    return result
