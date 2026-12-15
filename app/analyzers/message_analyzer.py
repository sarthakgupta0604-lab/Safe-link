"""message_analyzer.py - checks a pasted email body, SMS / WhatsApp text or call script.

1. Finds every link in the text (including defanged ``hxxp://evil[.]com``, ``www.`` links, bare ``bit.ly/x``
   links, UPI payment links and e-mail sender domains) and runs the STATIC link analysis on each one
   (no network, no WHOIS, no TLS - see url_analyzer).
2. Looks for the wording scammers use: OTP / PIN requests, KYC and "account blocked" threats, digital-arrest
   and fake-authority scripts, parcel and courier scams, remote-access apps, prize / refund / job / investment
   bait, urgency, secrecy and call-back numbers. Genuine warnings such as "never share your OTP" are NOT
   treated as requests.
3. Merges both into one risk score and a plain-English triage verdict, plus character offsets so the
   web app can highlight what it found.

Input is capped at 20,000 characters, every pattern is linear-time, and nothing is stored or logged.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Iterable, Optional
from urllib.parse import urlsplit

from .. import forensics, triage
from ..common import build_risk
from ..sandbox_policy import risky_extension_in
from ..schemas import (
    ExtractedLink, Highlight, MessageScanResponse, RiskFlag, ScamTactic, Severity, Triage,
)
from . import qr_analyzer
from .url_analyzer import analyze_url

MAX_TEXT_CHARS = 20_000
MAX_LINKS = 8
MAX_PHONES = 5
MAX_HIGHLIGHTS = 60

# --------------------------------------------------------------------------
# Link extraction
# --------------------------------------------------------------------------
_TLDS = ("com|in|net|org|xyz|top|info|biz|online|site|club|live|shop|store|app|link|click|vip|icu|cc|tk|ml|ga|cf|gq|me|co|io|ly|"
         "gl|gd|to|us|uk|ru|cn|pw|ws|rest|work|support|help|bank|page|cfd|sbs|cyou|buzz|monster|fun|lol|world|today|life|pro|"
         "mobi|tv|one|ink|digital|cloud|tech|services|email|center|website|space|zip|mov|gov|edu|nic")
_TRAIL = ".,;:!?)]}'\"»”’>"
_URL_PATTERNS = [
    re.compile(r"(?i)\b(?:https?|hxxps?|ftp)(?:://|\[:\]//)[^\s<>\"'`]+"),
    re.compile(r"(?i)(?<![A-Za-z0-9@./\-])www\.[^\s<>\"'`]+"),
    re.compile(rf"(?i)(?<![A-Za-z0-9@./\-_])(?:[a-z0-9][a-z0-9\-]{{0,61}}(?:\.|\[\.\]|\(\.\)))+(?:{_TLDS})(?![A-Za-z0-9\-@])"
               r"(?::\d{1,5})?(?:/[^\s<>\"'`]*)?"),
    re.compile(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?(?:/[^\s<>\"'`]*)?(?![\d.])"),
]
_UPI_LINK = re.compile(r"(?i)\bupi://[^\s<>\"'`]+")
_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+\-])[A-Za-z0-9._%+\-]{1,64}@((?:[A-Za-z0-9\-]{1,63}\.)+[A-Za-z]{2,24})\b")
_FREE_MAIL = frozenset({"gmail.com", "yahoo.com", "yahoo.co.in", "outlook.com", "hotmail.com", "icloud.com", "rediffmail.com",
                        "proton.me", "protonmail.com", "live.com", "aol.com"})


def _refang(raw: str) -> str:
    out = re.sub(r"(?i)^hxxp", "http", raw)
    out = re.sub(r"(?i)\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", ".", out)
    return out.replace("[:]", ":")


def _trim(raw: str) -> str:
    while raw and raw[-1] in _TRAIL:
        raw = raw[:-1]
    return raw


def _valid_ip(candidate: str) -> bool:
    host = re.split(r"[:/]", candidate, maxsplit=1)[0]
    try:
        ipaddress.IPv4Address(host)
        return True
    except ValueError:
        return False


def extract_links(text: str) -> list[tuple[int, int, str, str]]:
    """Return (start, end, shown_as, absolute_url) for every link-like token, longest/earliest first, de-duplicated."""
    spans: list[tuple[int, int]] = []
    for pattern in _URL_PATTERNS:
        for m in pattern.finditer(text):
            raw = _trim(m.group(0))
            if not raw or (pattern is _URL_PATTERNS[3] and not _valid_ip(raw)):
                continue
            spans.append((m.start(), m.start() + len(raw)))
    spans.sort(key=lambda sp: (sp[0], -(sp[1] - sp[0])))
    kept: list[tuple[int, int]] = []
    last_end = -1
    for start, end in spans:
        if start >= last_end:
            kept.append((start, end))
            last_end = end

    out: list[tuple[int, int, str, str]] = []
    seen: set[str] = set()
    for start, end in kept:
        shown = text[start:end]
        url = _refang(shown)
        if not re.match(r"(?i)^[a-z][a-z0-9+.\-]*://", url):
            url = "http://" + url if _valid_ip(url) else "https://" + url
        key = url.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append((start, end, shown, url))
    return out


# --------------------------------------------------------------------------
# Scam wording
# --------------------------------------------------------------------------
_I = re.IGNORECASE
_NEGATION = re.compile(r"(?i)\b(?:do\s*n[o']?t|don'?t|never|not|kabhi\s+nahi|mat|nahi)\b")
_ASK_VERBS = r"(?:share|send|give|tell|provide|forward|read(?:\s+out)?|enter|submit|type|batao|bataiye|bhejo|bhejiye|dijiye|verify|confirm)"
_STORE = re.compile(r"(?i)\b(?:play\s*store|app\s*store|google\s+play)\b")
_OTP = r"(?:otp|one[\s-]?time[\s-]?(?:password|pin)|verification\s+code|security\s+code|6[\s-]?digit\s+code|code\s+sent)"
_SECRET = (r"(?:upi\s*pin|m-?pin|atm\s*pin|card\s*(?:number|no\.?|details)|cvv|cvc|expiry(?:\s+date)?|"
           r"net\s*banking\s*(?:password|id)|password|pan\s*(?:card\s*)?(?:number|no\.?)|aadhaa?r\s*(?:number|no\.?|card)?)")

_AUTHORITY = re.compile(r"(?i)\b(?:cbi|ed\s+officer|enforcement\s+directorate|narcotics|ncb|customs|crime\s+branch|"
                        r"cyber\s*crime\s+(?:police|branch|cell)|trai|supreme\s+court|high\s+court|rbi\s+officer|"
                        r"income\s+tax\s+(?:officer|department)|police|mumbai\s+police|delhi\s+police)\b")
_THREAT = re.compile(r"(?i)\b(?:arrest\w*|warrant|case\s+(?:has\s+been\s+|is\s+)?(?:registered|filed)|\bfir\b|money\s+laundering|"
                     r"illegal|drugs?|contraband|passport|aadhaa?r\s+(?:is\s+)?(?:misused|used)|seiz\w+|freez\w+|prosecut\w+)\b")
_PARCEL = re.compile(r"(?i)\b(?:parcel|package|consignment|shipment|delivery|courier)\b")
_PARCEL_PROBLEM = re.compile(r"(?i)\b(?:held|undelivered|failed|pending|returned|customs|duty|fee|address|reschedul\w*|"
                             r"redeliver\w*|contraband|seiz\w+|incomplete)\b")
_COURIER_NAME = re.compile(r"(?i)\b(?:fedex|dhl|blue\s*dart|dtdc|india\s*post|speed\s*post|delhivery|ecom\s*express|amazon\s+delivery)\b")
_BAIT_WORDS = re.compile(r"(?i)\b(?:you\s+(?:have\s+)?won|congratulations|lucky\s+(?:draw|winner)|lottery|jackpot|kbc|prize|cashback|"
                         r"reward\s+points?|refund|gift\s+(?:card|voucher)|free\s+(?:recharge|gift|iphone))\b")
_BAIT_ASK = re.compile(r"(?i)\b(?:claim|click|pay|scan|approve|accept|fee|charges?|processing|register|apply|redeem)\b")

_SIMPLE: list[tuple[str, str, int, Severity, re.Pattern[str]]] = [
    ("MSG_REMOTE_ACCESS", "Asks you to install a remote-control app", 45, Severity.HIGH,
     re.compile(r"(?i)\b(?:anydesk|team\s*viewer|quick\s*support|rustdesk|airdroid|ammyy|ultraviewer|supremo|aweray|"
                r"share\s+(?:your\s+)?screen|screen[\s-]?shar\w+)\b")),
    ("MSG_KYC_THREAT", "Threatens to block your account unless you 'update KYC'", 25, Severity.MEDIUM,
     re.compile(r"(?i)\bkyc\b(?:\W+\w+){0,6}?\W+(?:updat\w*|expir\w*|pending|incomplete|verif\w*|suspend\w*|block\w*|deactivat\w*|"
                r"mandatory|immediately)|"
                r"\b(?:account|a/c|card|wallet|sim|upi|number)\b(?:\W+\w+){0,5}?\W+(?:will\s+be\s+|has\s+been\s+|is\s+)?"
                r"(?:blocked|suspended|deactivated|frozen|closed|disconnected)\b|"
                r"\b(?:pan|aadhaa?r)\b(?:\W+\w+){0,4}?\W+(?:updat\w*|link\w*|verif\w*|expire\w*|block\w*)|"
                r"\bupdate\s+(?:your\s+)?(?:kyc|pan|aadhaa?r)\b")),
    ("MSG_PAYMENT_TO_RECEIVE", "Asks you to scan, approve or enter a PIN to 'receive' money", 45, Severity.HIGH,
     re.compile(r"(?i)\b(?:scan|approve|accept)\b[^.\n]{0,60}\b(?:receive|get|claim|credit)\b[^.\n]{0,30}"
                r"\b(?:money|payment|refund|amount|cashback|prize|rs\.?|inr)|"
                r"\b(?:collect|payment)\s+request\b[^.\n]{0,60}\b(?:accept|approve)\b|"
                r"\benter\s+(?:your\s+)?(?:upi\s+)?pin\b[^.\n]{0,40}\b(?:receive|get|credit|refund)\b")),
    ("MSG_UTILITY_THREAT", "Threatens to cut power, SIM or gas 'tonight'", 25, Severity.MEDIUM,
     re.compile(r"(?i)\b(?:electricity|power|gas|water|sim|mobile\s+number)\b[^.\n]{0,40}\b(?:disconnect\w*|cut|blocked|deactivat\w*|suspend\w*)\b"
                r"[^.\n]{0,40}\b(?:tonight|today|\d{1,2}[:.]\d{2}\s*(?:pm|am)?|within\s+\d+\s*(?:hours?|hrs?|minutes?))")),
    ("MSG_INVESTMENT_JOB", "Offers easy money (job or investment)", 25, Severity.MEDIUM,
     re.compile(r"(?i)\b(?:work\s+from\s+home|part[\s-]?time\s+job|earn\s+(?:up\s+to\s+)?(?:₹|rs\.?|inr)?\s*\d[\d,]*\s*(?:per|/|a)\s*"
                r"(?:day|hour|week)|daily\s+income|guaranteed\s+(?:returns?|profit)|double\s+your\s+money|stock\s+(?:tips|group)|"
                r"trading\s+group|crypto\s+(?:signals|group)|task[\s-]?based|youtube\s+like)\b")),
    ("MSG_SECRECY", "Tells you to keep it secret or stay on the line", 20, Severity.MEDIUM,
     re.compile(r"(?i)\b(?:do\s*n[o']?t|don'?t|never)\s+(?:tell|inform|disclose|discuss)\s+(?:this\s+)?(?:to\s+|with\s+)?"
                r"(?:anyone|anybody|family|friends?|your\s+\w+)|"
                r"\b(?:do\s*n[o']?t|don'?t)\s+(?:disconnect|hang\s*up|cut)\s+the\s+(?:call|line)|"
                r"\bkeep\s+(?:this\s+)?(?:confidential|secret)\b")),
    ("MSG_URGENCY", "Pressures you to act immediately", 8, Severity.LOW,
     re.compile(r"(?i)\b(?:immediately|urgent(?:ly)?|right\s+now|within\s+(?:\d+\s*)?(?:hours?|hrs?|minutes?|mins?)|"
                r"last\s+(?:warning|chance|notice)|final\s+(?:notice|warning)|expires?\s+(?:today|tonight|soon)|act\s+now|"
                r"asap|turant|jaldi)\b")),
    ("MSG_AUTHORITY_CLAIM", "Claims to be a bank, officer or official", 10, Severity.LOW,
     re.compile(r"(?i)\b(?:i\s*am|this\s+is|calling\s+from|message\s+from|officer|inspector|manager)\b(?:\W+\w+){0,5}?\W+"
                r"(?:sbi|hdfc|icici|axis|rbi|police|cbi|customs|trai|income\s+tax|bank|paytm|phonepe|amazon|flipkart|"
                r"microsoft|airtel|jio|bsnl)\b")),
]
_PHONE = re.compile(r"(?<![\d+])(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}(?!\d)|(?<![\d+])1800[\s-]?\d{3}[\s-]?\d{3,4}(?!\d)|"
                    r"(?<![\d+])\+\d{1,3}[\s-]?\d{8,12}(?!\d)")
_CALL_CUE = re.compile(r"(?i)\b(?:call|contact|dial|whatsapp|reach|helpline|customer\s+care|toll[\s-]?free|call\s*back|callback)\b")


def _snippet(text: str, start: int, end: int) -> str:
    return " ".join(text[start:end].split())[:80]


def _negated(text: str, start: int) -> bool:
    return bool(_NEGATION.search(text[max(0, start - 40):start]))


def _ask_pattern(target: str) -> re.Pattern[str]:
    return re.compile(rf"(?i)\b{_ASK_VERBS}\b(?:\W+\w+){{0,4}}?\W+(?:the\s+|your\s+|ur\s+|a\s+)?{target}\b")


_OTP_ASK = _ask_pattern(_OTP)
_SECRET_ASK = _ask_pattern(_SECRET)


def find_tactics(text: str, has_links: bool) -> list[tuple[str, str, int, Severity, int, int]]:
    """Return (code, label, points, severity, start, end) for each scam tactic found (first match per code)."""
    found: dict[str, tuple[str, str, int, Severity, int, int]] = {}

    def put(code, label, points, severity, start, end):
        if code not in found:
            found[code] = (code, label, points, severity, start, end)

    for pattern, code, label, points in ((_OTP_ASK, "MSG_OTP_REQUEST", "Asks you to share an OTP", 30),
                                         (_SECRET_ASK, "MSG_PIN_REQUEST", "Asks for your UPI PIN, card details or password", 35)):
        for m in pattern.finditer(text):
            if not _negated(text, m.start()):
                put(code, label, points, Severity.HIGH, m.start(), m.end())
                break

    auth, threat = _AUTHORITY.search(text), _THREAT.search(text)
    explicit = re.search(r"(?i)\bdigital(?:ly)?\s+arrest\b", text)
    if explicit:
        put("MSG_DIGITAL_ARREST", "'Digital arrest' threat", 55, Severity.HIGH, explicit.start(), explicit.end())
    elif auth and threat:
        s, e = min(auth.start(), threat.start()), max(auth.end(), threat.end())
        put("MSG_DIGITAL_ARREST", "Claims to be an authority and threatens arrest or a case", 55, Severity.HIGH, s, min(e, s + 160))

    parcel, problem = _PARCEL.search(text), _PARCEL_PROBLEM.search(text)
    if parcel and problem:
        name = _COURIER_NAME.search(text)
        put("MSG_COURIER", "Fake parcel or courier problem", 25 if name else 20, Severity.MEDIUM,
            parcel.start(), parcel.end())

    bait = _BAIT_WORDS.search(text)
    if bait:
        asks = _BAIT_ASK.search(text)
        put("MSG_PRIZE_REFUND", "Prize, refund or cashback bait", 25 if asks else 8,
            Severity.MEDIUM if asks else Severity.LOW, bait.start(), bait.end())

    for code, label, points, severity, pattern in _SIMPLE:
        m = pattern.search(text)
        if m:
            put(code, label, points, severity, m.start(), m.end())

    apk = re.search(r"(?i)\.apk\b|\bapk\b", text)
    if apk:
        put("MSG_APP_INSTALL", "Asks you to install an app file", 20, Severity.MEDIUM, apk.start(), apk.end())
    elif has_links and not _STORE.search(text):
        m = re.search(r"(?i)\b(?:install|download)\b(?:\W+\w+){0,3}?\W+(?:our\s+|this\s+|the\s+)?app\b", text)
        if m:
            put("MSG_APP_INSTALL", "Asks you to install an app from a link", 20, Severity.MEDIUM, m.start(), m.end())
    return list(found.values())


def find_phones(text: str) -> list[tuple[str, int, int]]:
    out: list[tuple[str, int, int]] = []
    for m in _PHONE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 8 <= len(digits) <= 14 and all(d != digits for d, _, _ in out):
            out.append((m.group(0).strip(), m.start(), m.end()))
        if len(out) >= MAX_PHONES:
            break
    return out


# --------------------------------------------------------------------------
# Orchestration
# --------------------------------------------------------------------------
_CHANNEL_ACTION = {
    "call": "If this is a live call, hang up. Call back only on the official number printed on your card or on the bank's own website.",
    "email": "Do not click links or open attachments; check the sender's full address and open the organisation's site yourself.",
    "sms": "Do not reply or tap links. Block the sender and report the message to your bank or telecom operator.",
    "whatsapp": "Do not reply or open links. Block and report the sender inside WhatsApp.",
}


def _add_channel_advice(result: Triage, channel: str) -> Triage:
    extra = _CHANNEL_ACTION.get(channel)
    if not extra or result.scam_category == triage.SAFE:
        return result
    actions = [extra] + [a for a in result.recommended_actions if a != extra]
    while len(actions) > triage.MAX_ITEMS:      # keep the reporting line (always last on high/critical)
        actions.pop(-2 if len(actions) > 2 else -1)
    return result.model_copy(update={"recommended_actions": actions})


def analyze_message(text: str, channel: str = "other") -> MessageScanResponse:
    """Analyse a pasted email / SMS / call script. Raises ValueError for empty or oversized text."""
    text = text.replace("\x00", "")
    if len(text.strip()) < 3:
        raise ValueError("Please paste some text to check.")
    if len(text) > MAX_TEXT_CHARS:
        raise ValueError(f"Text is too long (limit {MAX_TEXT_CHARS:,} characters).")

    links: list[ExtractedLink] = []
    highlights: list[Highlight] = []
    scans = []
    flags: list[RiskFlag] = []
    internal = False
    download_ext: Optional[str] = None

    found = extract_links(text)
    upi_links = [(m.start(), m.end(), m.group(0)) for m in _UPI_LINK.finditer(text)][:2]
    emails = []
    for m in _EMAIL.finditer(text):
        domain = m.group(1).lower()
        if domain not in _FREE_MAIL and domain not in {e[0] for e in emails}:
            emails.append((domain, m.start(), m.end(), m.group(0)))
        if len(emails) >= 3:
            break

    budget = MAX_LINKS
    for start, end, shown, url in found:
        if budget <= 0:
            break
        budget -= 1
        try:
            scan = analyze_url(url, expand=False, check_whois=False, check_ssl=False, with_triage=False)
        except forensics.InvalidURLError:
            continue
        scans.append(scan)
        category = triage.categorize_url(scan)
        links.append(ExtractedLink(shown_as=shown[:200], url=scan.final_url[:300], risk=scan.risk, scam_category=category))
        highlights.append(Highlight(start=start, end=end, kind="link", label=category))
        flags.extend(f for f in scan.risk.flags if f.code != "NO_RED_FLAGS")
        internal = internal or "INTERNAL_ADDRESS" in {f.code for f in scan.risk.flags} or category == triage.INTERNAL
        download_ext = download_ext or risky_extension_in(urlsplit(scan.final_url).path)

    for start, end, shown in upi_links:
        payload = qr_analyzer.analyse_payload(shown)
        links.append(ExtractedLink(shown_as=shown[:200], url=payload.raw_payload[:300], risk=payload.risk,
                                   scam_category=payload.triage.scam_category if payload.triage else None))
        highlights.append(Highlight(start=start, end=end, kind="link",
                                    label=payload.triage.scam_category if payload.triage else "UPI payment link"))
        flags.extend(f for f in payload.risk.flags if f.code != "NO_RED_FLAGS")

    for domain, start, end, shown in emails:
        try:
            scan = analyze_url(f"https://{domain}/", expand=False, check_whois=False, check_ssl=False, with_triage=False)
        except forensics.InvalidURLError:
            continue
        category = triage.categorize_url(scan)
        links.append(ExtractedLink(shown_as=shown[:200], url=f"sender domain: {domain}", risk=scan.risk, scam_category=category))
        if scan.risk.risk_score >= 20:
            highlights.append(Highlight(start=start, end=end, kind="link", label=category))
            flags.extend(f for f in scan.risk.flags if f.code != "NO_RED_FLAGS")

    tactics: list[ScamTactic] = []
    for code, label, points, severity, start, end in find_tactics(text, bool(found)):
        tactics.append(ScamTactic(code=code, label=label, evidence=_snippet(text, start, end)))
        flags.append(RiskFlag(code=code, severity=severity, message=label + ".", points=points))
        highlights.append(Highlight(start=start, end=end, kind="tactic", label=label))

    phones = find_phones(text)
    if phones and _CALL_CUE.search(text):
        flags.append(RiskFlag(code="MSG_CALLBACK_NUMBER", severity=Severity.LOW, points=12,
                              message="The message asks you to call or message a phone number it provides."))
        tactics.append(ScamTactic(code="MSG_CALLBACK_NUMBER", label="Pushes you to call a number it gives",
                                  evidence=phones[0][0][:40]))
        highlights.extend(Highlight(start=s, end=e, kind="tactic", label="Call-back number") for _, s, e in phones[:3])

    risk = build_risk(flags)
    worst_scan = max(scans, key=lambda sc: sc.risk.risk_score, default=None)
    hosts = [h for h in ((sc.domain.host if sc.domain else None) for sc in scans) if h]
    verdict = triage.triage_message(risk, link_hosts=hosts, worst_scan=worst_scan, download_ext=download_ext,
                                    internal=internal, has_callback=bool(phones))
    verdict = _add_channel_advice(verdict, channel)

    highlights.sort(key=lambda h: (h.start, -h.end))
    return MessageScanResponse(
        channel=channel,
        char_count=len(text),
        links=links,
        tactics=tactics,
        phone_numbers=[p[0] for p in phones],
        highlights=highlights[:MAX_HIGHLIGHTS],
        risk=risk,
        triage=verdict,
        scanned_at=datetime.now(timezone.utc),
    )
