"""triage.py - Phase 3: plain-English scam triage.

Takes what the scanners already found and explains it: a category, a short summary, what could go wrong
and what to do next.

* PRIMARY PATH (always on): a deterministic rule engine. No network, no API keys, no randomness -
  the same scan always gives the same triage, so tests and offline runs stay instant.
* OPTIONAL AI REFINEMENT (off by default): set SAFELINK_AI_TRIAGE=true to let a language-model service
  re-word the summary/risks/actions. It is bounded and can only ever make things *fall back*:
    - hard timeout (SAFELINK_AI_TRIAGE_TIMEOUT seconds, default 4, max 10)
    - any error / timeout / malformed answer  -> the deterministic triage is returned unchanged
    - it never touches the category, the risk level or the risk score
    - it is skipped for internal/SSRF targets and for clean low-risk results (no added latency)
    - only the host name, flag codes/messages and the draft text leave the machine - never the full
      URL, UPI ID, payee name or amounts
  Endpoint and key come from the environment (SAFELINK_AI_ENDPOINT, SAFELINK_AI_API_KEY); nothing is
  hard-coded.
"""
from __future__ import annotations

import codecs
import json
import logging
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeout
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlsplit

from .common import format_inr
from .netguard import is_ip, is_public_ip
from .sandbox_policy import risky_extension_in
from .schemas import (
    MediaScanResponse, RiskAssessment, RiskLevel, Triage, UpiDetails, UrlScanResponse, VpaAnalysis,
)

logger = logging.getLogger("safelink.triage")

# --------------------------------------------------------------------------
# Categories
# --------------------------------------------------------------------------
SAFE = "Safe / Low Risk"
UPI_TRAP = "Fake Payment / UPI Collect Trap"
BRAND_SPOOF = "Brand Impersonation / Subdomain Spoofing"
CREDENTIAL = "Credential or UPI PIN Harvesting"
LOOKALIKE = "Obfuscated / Lookalike Domain"
REDIRECT = "Suspicious Redirect / Shortened Link"
INSECURE = "Unencrypted / Insecure Connection"
INTERNAL = "Internal / Restricted Network Target"
MALWARE = "Malware / Untrusted Download Risk"
SUSPICIOUS = "Suspicious / Unverified Link"
# Phase 4: files, photos and pasted messages / call scripts
SUSPICIOUS_FILE = "Suspicious / Unverified File"
DIGITAL_ARREST = "Digital Arrest / Authority Impersonation Scam"
OTP_PHISH = "Bank KYC / OTP Phishing Message"
COURIER = "Fake Courier / Parcel Scam"
REMOTE_ACCESS = "Remote Access / Fake Support Scam"
BAIT = "Prize, Refund or Investment Bait"

CATEGORIES = (SAFE, UPI_TRAP, BRAND_SPOOF, CREDENTIAL, LOOKALIKE, REDIRECT, INSECURE, INTERNAL, MALWARE, SUSPICIOUS,
              SUSPICIOUS_FILE, DIGITAL_ARREST, OTP_PHISH, COURIER, REMOTE_ACCESS, BAIT)

MAX_ITEMS = 6
_LEVEL_ORDER = {RiskLevel.LOW: 0, RiskLevel.MEDIUM: 1, RiskLevel.HIGH: 2, RiskLevel.CRITICAL: 3}

# --------------------------------------------------------------------------
# Signal groups (flag codes produced by Phase 1 / Phase 2)
# --------------------------------------------------------------------------
UPI_STRONG = {"LOOKALIKE_HANDLE", "BAIT_WITH_AMOUNT", "BAIT_KEYWORD", "MISSING_PAYEE", "DUPLICATE_PARAMS",
              "UNUSUAL_UPI_ACTION", "INVALID_VPA", "AUTHORITY_NAME_CLAIM"}
BRAND_SIGNALS = {"SUBDOMAIN_BRAND_SPOOF", "BRAND_IMPERSONATION", "TYPOSQUAT"}
OBFUSCATION_SIGNALS = {"URL_USERINFO", "URL_ENCODING_OBFUSCATION"}
CRED_ALWAYS = {"SENSITIVE_DATA_REQUEST", "CROSS_DOMAIN_FORM"}
CRED_SIGNALS = CRED_ALWAYS | {"SENSITIVE_ACTION_TOKEN", "PASSWORD_FIELD", "PHISHING_WORDS_IN_HOST", "IP_ADDRESS_HOST",
                              "BAIT_KEYWORD", "DOMAIN_VERY_NEW", "DOMAIN_NEW"}
REDIRECT_ALWAYS = {"SHORTLINK_UNRESOLVED", "REDIRECT_LOOP", "BAD_REDIRECT"}
REDIRECT_SIGNALS = REDIRECT_ALWAYS | {"SHORTENED_URL", "CROSS_DOMAIN_REDIRECT", "LONG_REDIRECT_CHAIN", "META_REFRESH",
                                       "SANDBOX_REDIRECTED", "NESTED_REDIRECT_URL"}
SSL_PROBLEMS = {"SSL_EXPIRED", "SSL_HOSTNAME_MISMATCH", "SSL_SELF_SIGNED", "SSL_UNTRUSTED"}
# photo / file findings (app/analyzers/media_analyzer.py): at 40+ points these mean "treat as malware"
MEDIA_MALWARE = {"MEDIA_TYPE_MISMATCH", "EXECUTABLE_FILE", "POLYGLOT_APPENDED_PAYLOAD", "EMBEDDED_PAYLOAD_IN_METADATA",
                 "HIDDEN_ENCRYPTED_BLOB", "ANDROID_APP_FILE", "ARCHIVE_CONTAINS_EXECUTABLE", "OFFICE_MACRO", "METADATA_SCRIPT",
                 "METADATA_ENCODED_PAYLOAD", "PDF_ACTIVE_CONTENT", "ACTIVE_SCRIPT_IN_FILE", "DOUBLE_EXTENSION",
                 "FILENAME_SPOOFING", "RISKY_FILE_TYPE"}
MEDIA_MALWARE_MIN_POINTS = 40
# pasted message / call-script tactics (app/analyzers/message_analyzer.py)
MSG_OTP_PHISH = {"MSG_OTP_REQUEST", "MSG_PIN_REQUEST", "MSG_KYC_THREAT"}
MSG_BAIT = {"MSG_PRIZE_REFUND", "MSG_INVESTMENT_JOB"}
INCOMPLETE = {"SITE_UNREACHABLE", "DOMAIN_AGE_UNKNOWN", "DOMAIN_NOT_RESOLVING", "SSL_UNREACHABLE", "SANDBOX_UNAVAILABLE"}


@dataclass
class Context:
    kind: str                                   # "url" | "upi" | "text"
    risk: RiskAssessment
    codes: set[str] = field(default_factory=set)
    scan: Optional[UrlScanResponse] = None
    upi: Optional[UpiDetails] = None
    vpa: Optional[VpaAnalysis] = None
    host: Optional[str] = None
    download_ext: Optional[str] = None
    internal: bool = False
    hidden_internal: bool = False               # a PRIVATE address hidden inside a public-looking link
    # Phase 4 (media / message)
    media: Optional[MediaScanResponse] = None
    media_score: int = 0
    qr_triage: Optional[Triage] = None          # triage of the worst QR code found inside an uploaded image
    qr_score: int = 0
    link_hosts: list[str] = field(default_factory=list)
    has_callback: bool = False

    @property
    def level(self) -> RiskLevel:
        return self.risk.risk_level


# --------------------------------------------------------------------------
# Context builders
# --------------------------------------------------------------------------
def _url_context(scan: UrlScanResponse) -> Context:
    codes = {f.code for f in scan.risk.flags}
    host = scan.domain.host if scan.domain else (urlsplit(scan.final_url).hostname or None)
    internal = "INTERNAL_ADDRESS" in codes
    for candidate in {host, urlsplit(scan.normalized_url).hostname}:
        if candidate and is_ip(candidate) and not is_public_ip(candidate):
            internal = True        # raw private IP, even when the scan was told not to contact it
    host_is_private = bool(host and is_ip(host) and not is_public_ip(host))
    hidden = internal and "NESTED_REDIRECT_URL" in codes and not host_is_private
    parts = urlsplit(scan.final_url)
    ext = risky_extension_in(parts.path + ("?" + parts.query if parts.query else ""))
    return Context("url", scan.risk, codes, scan=scan, host=host, download_ext=ext, internal=internal, hidden_internal=hidden)


def _upi_context(upi: UpiDetails, vpa: Optional[VpaAnalysis], risk: RiskAssessment) -> Context:
    return Context("upi", risk, {f.code for f in risk.flags}, upi=upi, vpa=vpa)


# --------------------------------------------------------------------------
# Classification
# --------------------------------------------------------------------------
def _as_link_context(ctx: Context) -> Context:
    """A message with no scam wording is judged like a link (its worst link), or as plain text when it has none."""
    return Context("url" if ctx.scan else "text", ctx.risk, ctx.codes, scan=ctx.scan, host=ctx.host,
                   download_ext=ctx.download_ext, internal=ctx.internal)


def _points(ctx: Context, code: str) -> int:
    return max((f.points for f in ctx.risk.flags if f.code == code), default=0)


def _display_host(host: Optional[str]) -> str:
    """Show punycode hosts the way a human would read them, with the raw form alongside."""
    if not host or "xn--" not in host:
        return host or "this link"
    try:
        shown = ".".join(codecs.decode(l.encode("ascii"), "idna") if l.startswith("xn--") else l for l in host.split("."))
    except Exception:
        return host
    return f"{shown} ({host})" if shown != host else host


def _media_malware_flags(ctx: Context) -> list:
    return [f for f in ctx.risk.flags if f.code in MEDIA_MALWARE and f.points >= MEDIA_MALWARE_MIN_POINTS]


def _classify_media(ctx: Context) -> str:
    malware = bool(_media_malware_flags(ctx))
    qr = ctx.qr_triage.scam_category if ctx.qr_triage and ctx.qr_triage.scam_category != SAFE else None
    if malware and (qr is None or ctx.media_score >= ctx.qr_score):
        return MALWARE
    if qr:
        return qr
    if malware:
        return MALWARE
    if "HTML_LOGIN_FORM" in ctx.codes:
        return CREDENTIAL
    return SUSPICIOUS_FILE if ctx.risk.risk_score >= 20 else SAFE


def _classify_message(ctx: Context) -> Optional[str]:
    """Tactic-driven category for a pasted message / call script, or None to classify by its links instead."""
    codes = ctx.codes
    if ctx.internal:
        return INTERNAL
    if ctx.download_ext:
        return MALWARE
    if "MSG_DIGITAL_ARREST" in codes:
        return DIGITAL_ARREST
    if "MSG_REMOTE_ACCESS" in codes:
        return REMOTE_ACCESS
    if "MSG_PAYMENT_TO_RECEIVE" in codes or codes & (UPI_STRONG - {"BAIT_KEYWORD"}):
        return UPI_TRAP
    if "MSG_COURIER" in codes:
        return COURIER
    if codes & MSG_OTP_PHISH:
        return OTP_PHISH
    if codes & MSG_BAIT:
        return BAIT
    return None


def classify(ctx: Context) -> str:
    score = ctx.risk.risk_score
    codes = ctx.codes

    if ctx.kind == "media":
        return _classify_media(ctx)
    if ctx.kind == "message":
        picked = _classify_message(ctx)
        if picked:
            return picked
        ctx = _as_link_context(ctx)          # no scam script: judge the message by its links alone

    if ctx.internal:
        return INTERNAL
    if ctx.download_ext or "RISKY_DOWNLOAD" in codes:
        return MALWARE
    if ctx.kind == "upi":
        return UPI_TRAP if (codes & UPI_STRONG or score >= 20) else SAFE
    if ctx.kind == "text":
        return SAFE if score < 20 else SUSPICIOUS

    if _points(ctx, "HOMOGLYPH_OR_IDN_RISK") >= 30:
        return LOOKALIKE
    if codes & BRAND_SIGNALS and score >= 20:
        return BRAND_SPOOF
    if codes & {"URL_USERINFO"} or ("URL_ENCODING_OBFUSCATION" in codes and score >= 20):
        return LOOKALIKE
    if codes & CRED_ALWAYS or _points(ctx, "SENSITIVE_ACTION_TOKEN") >= 30 or (codes & CRED_SIGNALS and score >= 20):
        return CREDENTIAL
    if codes & REDIRECT_ALWAYS or (codes & REDIRECT_SIGNALS and score >= 20):
        return REDIRECT
    if codes & {"NO_HTTPS"} or codes & SSL_PROBLEMS:
        return INSECURE
    if score >= 20:
        return SUSPICIOUS
    return SAFE


def effective_level(ctx: Context, category: str) -> RiskLevel:
    """Never lower than the scan's own level; some categories are at least HIGH by nature."""
    level = ctx.level
    if category in (INTERNAL, MALWARE) and _LEVEL_ORDER[level] < _LEVEL_ORDER[RiskLevel.HIGH]:
        return RiskLevel.HIGH
    return level


# --------------------------------------------------------------------------
# Plain-English summary (max two short sentences)
# --------------------------------------------------------------------------
def _payee_text(ctx: Context) -> str:
    upi = ctx.upi
    if upi is None:
        return "an unknown payee"
    vpa = upi.payee_vpa or "an unknown UPI ID"
    return f"{upi.payee_name} ({vpa})" if upi.payee_name else vpa


def _amount_text(ctx: Context) -> str:
    amt = ctx.upi.amount if ctx.upi else None
    return f" {format_inr(amt)}" if amt and amt > 0 else ""


def _media_summary(category: str, ctx: Context) -> str:
    f = ctx.media.forensics if ctx.media else None
    codes = ctx.codes
    if category == MALWARE:
        top = max(_media_malware_flags(ctx), key=lambda x: x.points, default=None)
        code = top.code if top else ""
        claimed = f.claimed_extension if f and f.claimed_extension else "a normal file"
        real = f.detected_label if f else "a program"
        if code in ("MEDIA_TYPE_MISMATCH", "EXECUTABLE_FILE", "DOUBLE_EXTENSION", "FILENAME_SPOOFING"):
            first = f"This file pretends to be {claimed} but is really {real}." if code == "MEDIA_TYPE_MISMATCH" else \
                "This file is built to look like a picture or document but is really a program."
        elif code in ("POLYGLOT_APPENDED_PAYLOAD", "EMBEDDED_PAYLOAD_IN_METADATA", "HIDDEN_ENCRYPTED_BLOB"):
            first = "This looks like an ordinary picture or document, but hidden extra data (such as a program or archive) is attached inside it."
        elif code in ("ANDROID_APP_FILE", "RISKY_FILE_TYPE"):
            first = "This file is an app or program installer, not a picture or document."
        elif code in ("METADATA_SCRIPT", "METADATA_ENCODED_PAYLOAD"):
            first = "This picture carries hidden commands in its information fields, which a normal photo never needs."
        elif code in ("PDF_ACTIVE_CONTENT", "ACTIVE_SCRIPT_IN_FILE"):
            first = "This file contains active code that can run when it is opened."
        else:
            first = "This file contains programs or macros that can run when it is opened."
        return f"{first} Opening or installing it could give scammers control of your device or your bank apps."
    if category == SUSPICIOUS_FILE:
        return ("We found warning signs in this file and could not confirm it is safe. "
                "Do not open it until you have checked with the sender through a number you already trust.")
    if category == SAFE:
        qr = " The QR code inside it also looks normal." if ctx.media and ctx.media.qr_count else ""
        return ("We found no hidden programs, fake file types or suspicious code in this file." + qr +
                " This is an automated check, not a guarantee.")
    if ctx.qr_triage:                                   # the QR code inside the picture is the danger
        return ctx.qr_triage.plain_summary
    return "We found warning signs in this file."


def _message_summary(category: str, ctx: Context) -> Optional[str]:
    link = f" The link in it ({ctx.host}) also looks fake." if ctx.host and ctx.risk.risk_score >= 45 and ctx.link_hosts else ""
    if category == DIGITAL_ARREST:
        return ("This follows a 'digital arrest' script: someone claims to be police, CBI, customs or another authority and pressures you "
                "to pay or stay on a call. No real agency arrests or investigates people over a phone or video call, and none asks for money to 'clear' a case.")
    if category == OTP_PHISH:
        return ("This pretends to come from your bank or a service and pressures you to share an OTP, PIN or card details, or to 'update KYC' "
                f"or your account will be blocked. Genuine banks never ask for these in a message or call.{link}")
    if category == COURIER:
        return ("This looks like a fake courier or parcel message that asks you to pay a fee, update an address or call a number. "
                f"Real couriers do not ask for card details or OTPs through links in messages.{link}")
    if category == REMOTE_ACCESS:
        return ("This asks you to install a remote-control or support app (like AnyDesk or TeamViewer). "
                "Anyone with that access can see your screen, read your OTPs and move money out of your accounts.")
    if category == BAIT:
        return ("This offers a prize, refund, cashback, job or investment to lure you into paying or sharing details. "
                "Real refunds and prizes never need you to pay first, share an OTP or approve a payment request.")
    if category == UPI_TRAP and (ctx.codes & {"MSG_PAYMENT_TO_RECEIVE"}):
        return ("This asks you to approve a payment request or scan a QR in order to receive money. "
                "Receiving money never needs your UPI PIN or an approval, so this takes money out of your account.")
    if category == INTERNAL:
        return ("A link in this message points to a private or non-public network address, not a public website, so we did not open it. "
                "Links like this are used to trick servers or devices into exposing private data or services.")
    if category == MALWARE:
        ext = ctx.download_ext or "installable file"
        return (f"A link in this message leads to a program or app file ('{ext}'), not a normal web page. "
                "Installing files like this from a message is a common way scammers take over phones and bank access.")
    if category == SAFE:
        return ("We found no scam wording and no risky links in this message. "
                "This is an automated check, not a guarantee, so stay careful with anything that asks for money or codes.")
    if category == SUSPICIOUS:
        return ("This message has several warning signs and we could not confirm it is genuine. "
                "Treat it as unsafe until you check it through an official source.")
    return None


def _summary(category: str, ctx: Context) -> str:
    codes = ctx.codes
    host = ctx.host or "this link"

    if ctx.kind == "media":
        return _media_summary(category, ctx)
    if ctx.kind == "message":
        text = _message_summary(category, ctx)
        if text:
            return text

    if category == INTERNAL and ctx.hidden_internal:
        return ("A web address hidden inside this link points to a private or non-public network address, not a public website, "
                "so we did not open it. Links like this are used to trick servers or devices into exposing private data or services.")

    if category == INTERNAL:
        return (f"This link points to a private or non-public network address ({host}), not a public website, so we did not open it. "
                "Links like this are used to trick servers or devices into exposing private data or services.")

    if category == MALWARE:
        ext = ctx.download_ext or "installable file"
        return (f"This link leads to a program or app file ('{ext}'), not a normal web page. "
                "Installing files like this from a link is a common way scammers take over phones and bank access.")

    if ctx.kind == "upi":
        if category == SAFE:
            return (f"This UPI QR would pay {_payee_text(ctx)}{' for' + _amount_text(ctx) if _amount_text(ctx) else ''} "
                    "and we found no major warning signs. Always check the name your UPI app shows before you pay.")
        look = ""
        if ctx.vpa and ctx.vpa.lookalike_of:
            look = f", an ID made to look like a real '@{ctx.vpa.lookalike_of}' bank handle"
        first = f"This QR asks you to pay{_amount_text(ctx)} to {_payee_text(ctx)}{look}."
        if codes & {"BAIT_KEYWORD", "BAIT_WITH_AMOUNT"}:
            second = ("Scanning a QR code only sends money and never receives it, so any 'refund', 'KYC', 'prize' or "
                      "'cashback' story attached to it is a scam.")
        elif "UNUSUAL_UPI_ACTION" in codes and ctx.upi and ctx.upi.action == "mandate":
            second = "It sets up a repeat-debit permission rather than a one-time payment, letting someone take money again and again."
        else:
            second = "Several details look wrong, and money sent to the wrong account is very hard to get back."
        return f"{first} {second}"

    if ctx.kind == "text":
        if category == SAFE:
            return "This QR holds plain text, not a payment request or website link, and we found nothing suspicious in it."
        return ("This QR holds plain text with wording often used in scams. "
                "Do not follow any instructions in it to pay, scan or log in.")

    # web links
    if category == BRAND_SPOOF:
        reg = ctx.scan.domain.registered_domain if ctx.scan and ctx.scan.domain else None
        if "SUBDOMAIN_BRAND_SPOOF" in codes:
            first = f"{host} is built to look like a trusted brand's website, but the site really belongs to {reg or 'someone else'}."
        else:
            first = f"{host} looks like a fake site made to copy a trusted brand."
        return f"{first} Anything you type there, like passwords, card numbers, OTPs or your UPI PIN, would go straight to scammers."

    if category == LOOKALIKE:
        if "HOMOGLYPH_OR_IDN_RISK" in codes:
            first = f"The website name {_display_host(ctx.host)} is written with look-alike characters made to pass for a trusted name."
        elif "URL_USERINFO" in codes:
            first = "This link hides its real destination behind an '@' trick."
        else:
            first = "This link is written in hidden codes so you cannot read where it really goes."
        return f"{first} Scammers disguise addresses like this so fake sites look genuine."

    if category == CREDENTIAL:
        if "SENSITIVE_ACTION_TOKEN" in codes or "SENSITIVE_DATA_REQUEST" in codes:
            first = f"This link leads to a page ({host}) that asks for sensitive details such as your UPI PIN or OTP."
        else:
            first = f"{host} shows several signs of a fake login or payment page."
        return f"{first} A genuine bank or app never asks for these on a web page, and scammers use them to empty accounts."

    if category == REDIRECT:
        final = urlsplit(ctx.scan.final_url).hostname if ctx.scan else None
        if "SHORTLINK_UNRESOLVED" in codes:
            why = "is a shortened link we could not follow"
        elif codes & {"REDIRECT_LOOP", "LONG_REDIRECT_CHAIN"}:
            why = "bounces through many pages before landing"
        elif "BAD_REDIRECT" in codes:
            why = "redirects to an address that cannot be used"
        elif final and final != ctx.host:
            why = f"silently sends you to a different site ({final})"
        else:
            why = "hides where it really goes"
        return (f"This link does not take you straight to where it appears to: it {why}. "
                "Scammers use hidden or chained links to send people to fake pages.")

    if category == INSECURE:
        if codes & SSL_PROBLEMS:
            first = f"The security certificate of {host} is not valid (expired, for another site, or self-made)."
        else:
            first = f"{host} does not use a secure (HTTPS) connection."
        return f"{first} Anything you type there, including passwords and OTPs, could be read or changed by others."

    if category == SUSPICIOUS:
        return (f"We found several warning signs on {host} and could not confirm it is genuine. "
                "Treat it as unsafe until you check it through an official source.")

    tail = " Some checks could not be completed, so take normal care." if codes & INCOMPLETE else \
        " This is an automated check, not a guarantee."
    return f"We found no major warning signs for {host}.{tail}"


# --------------------------------------------------------------------------
# Potential risks (specific, concrete)
# --------------------------------------------------------------------------
_STATIC_RISKS: list[tuple[str, str]] = [
    ("LOOKALIKE_HANDLE", "The payee ID imitates a real bank handle, so your money would go to a stranger's account and is very hard to recover."),
    ("MISSING_PAYEE", "You cannot tell who would receive your money."),
    ("INVALID_VPA", "The payee ID is malformed, so you cannot tell who would receive your money."),
    ("UNUSUAL_UPI_ACTION", "Approving it could let someone debit your account repeatedly, not just once."),
    ("DUPLICATE_PARAMS", "Different UPI apps may show one payee or amount but pay another."),
    ("AUTHORITY_NAME_CLAIM", "A fake 'bank', 'RBI' or 'support' name is being used to make the request look official."),
    ("SENSITIVE_DATA_REQUEST", "Sharing your UPI PIN, card number or CVV lets scammers empty your bank account within minutes."),
    ("BRAND_IMPERSONATION", "Passwords, card numbers, OTPs or your UPI PIN typed here would be stolen and used to drain your accounts."),
    ("TYPOSQUAT", "Passwords, card numbers, OTPs or your UPI PIN typed on this look-alike site would be stolen."),
    ("HOMOGLYPH_OR_IDN_RISK", "The address can look identical to a real brand while sending you to a scammer's site, leading to account takeover."),
    ("SUBDOMAIN_BRAND_SPOOF", "You could type your password or UPI PIN into a fake copy of a trusted site and hand scammers access to your account."),
    ("SENSITIVE_ACTION_TOKEN", "Entering your UPI PIN, OTP or recovery phrase on this page lets scammers debit your account or take over your wallet."),
    ("URL_ENCODING_OBFUSCATION", "Hidden or repeatedly encoded text is used to slip past filters and disguise a fake destination."),
    ("URL_USERINFO", "The real destination is hidden behind an '@' trick, so you may land on a different site than you expect."),
    ("CROSS_DOMAIN_FORM", "What you type into the page's form is sent to a different website than the one you see."),
    ("PASSWORD_FIELD", "A password you type here could be captured and used on your real accounts."),
    ("IP_ADDRESS_HOST", "Genuine banks and apps do not use bare IP addresses; this is typical of throw-away scam servers."),
    ("DOMAIN_VERY_NEW", "Brand-new websites are typical of short-lived scam pages that disappear after collecting money."),
    ("DOMAIN_NEW", "Very young websites are often short-lived scam pages that disappear after collecting money."),
    ("NO_HTTPS", "Passwords, OTPs and card details typed over unencrypted HTTP can be read by anyone on the network."),
    ("SSL_EXPIRED", "Your connection may not be private, and the site may not be who it claims to be."),
    ("SSL_HOSTNAME_MISMATCH", "The certificate belongs to a different site, so the page may be an impostor or your traffic may be intercepted."),
    ("SSL_SELF_SIGNED", "A self-made certificate gives no proof of who runs the site, so your data could be intercepted."),
    ("SSL_UNTRUSTED", "Your connection may be intercepted because the certificate is not trusted."),
    ("SHORTLINK_UNRESOLVED", "A hidden destination could take you to a fake page or start a harmful download."),
    ("SHORTENED_URL", "Shortened links hide the real destination, which scammers use to disguise fake pages."),
    ("REDIRECT_LOOP", "Endless redirects are used to hide where a link really ends up."),
    ("LONG_REDIRECT_CHAIN", "Chains of redirects are used to hide a fake page behind several hops."),
    ("CROSS_DOMAIN_REDIRECT", "You may end up on a different website than the one in the link you were sent."),
    ("RISKY_DOWNLOAD", "A fake app can read your SMS and OTPs, take over your UPI apps and empty your bank account."),
]


_MEDIA_RISKS: list[tuple[str, str]] = [
    ("MEDIA_TYPE_MISMATCH", "A file disguised as a photo or document can install malware the moment you open it."),
    ("EXECUTABLE_FILE", "Opening a program you received in a message can give scammers control of your device."),
    ("DOUBLE_EXTENSION", "The file name is built to make a program look like a picture or document."),
    ("FILENAME_SPOOFING", "Hidden characters in the file name make a program look like a picture or document."),
    ("POLYGLOT_APPENDED_PAYLOAD", "A program or archive hidden behind a normal-looking picture can run or unpack itself once someone opens it."),
    ("EMBEDDED_PAYLOAD_IN_METADATA", "Programs hidden in a picture's information fields are used to sneak malware past security checks."),
    ("HIDDEN_ENCRYPTED_BLOB", "Scrambled data tucked inside a picture usually hides a payload that another file or app can unpack."),
    ("ANDROID_APP_FILE", "A fake banking, KYC or 'refund' app can read your SMS and OTPs, take over UPI apps and empty your bank account."),
    ("RISKY_FILE_TYPE", "A fake app or installer can read your SMS and OTPs, take over UPI apps and empty your bank account."),
    ("ARCHIVE_CONTAINS_EXECUTABLE", "Opening a program found inside a downloaded archive can infect your device."),
    ("ARCHIVE_PASSWORD_PROTECTED", "Password-protected archives are used to slip malware past virus scanners."),
    ("OFFICE_MACRO", "Macros can silently install malware as soon as you click 'Enable content'."),
    ("METADATA_SCRIPT", "Commands hidden in a picture's information can be picked up by another program and run on your device."),
    ("METADATA_ENCODED_PAYLOAD", "Encoded commands hidden in a picture are used to download or run malware without you noticing."),
    ("METADATA_LINK", "A web address hidden in a photo can point to a fake page."),
    ("PDF_ACTIVE_CONTENT", "A PDF that runs code or opens programs can infect your device or send you to fake pages."),
    ("ACTIVE_SCRIPT_IN_FILE", "Script code in a picture or web-page file can steal what you type or send you to a fake site."),
    ("HTML_LOGIN_FORM", "A web page sent as a file shows a fake login box and sends your password to scammers."),
    ("HTML_ATTACHMENT", "A web page sent as a file is a common way to deliver fake login pages."),
    ("TRAILING_DATA", "Unexpected extra data in a file can hide something unwanted."),
]

_MESSAGE_RISKS: list[tuple[str, str]] = [
    ("MSG_DIGITAL_ARREST", "Scammers keep victims scared and on the line until they transfer money 'for verification'; money paid this way is rarely recovered."),
    ("MSG_OTP_REQUEST", "Sharing an OTP lets scammers approve payments or log into your accounts."),
    ("MSG_PIN_REQUEST", "Your UPI PIN or card details give direct access to your bank account."),
    ("MSG_KYC_THREAT", "Fake 'KYC update' or 'account blocked' alerts are used to steal logins, OTPs and card details."),
    ("MSG_COURIER", "A small 'delivery fee' on a fake page is used to steal card details and OTPs."),
    ("MSG_REMOTE_ACCESS", "Remote-control apps let scammers see your screen, read your OTPs and move money while you watch."),
    ("MSG_PRIZE_REFUND", "'Refunds' and 'prizes' that ask you to pay, scan or approve a request end with money leaving your account."),
    ("MSG_INVESTMENT_JOB", "Fake jobs and investment groups start with small 'returns' and then ask for bigger deposits that can never be withdrawn."),
    ("MSG_PAYMENT_TO_RECEIVE", "Approving a 'collect' request or entering your UPI PIN SENDS money; you never need a PIN to receive."),
    ("MSG_APP_INSTALL", "Apps installed from a message can read your SMS and OTPs."),
    ("MSG_UTILITY_THREAT", "Fake 'your power, SIM or gas will be cut tonight' alerts push you to call or install something."),
    ("MSG_AUTHORITY_CLAIM", "Official-sounding names and ranks are used to scare you into obeying."),
    ("MSG_URGENCY", "Deadlines and threats are used so you act before you think."),
    ("MSG_SECRECY", "Being told to keep it secret stops family and friends from spotting the scam."),
    ("MSG_CALLBACK_NUMBER", "Phone numbers in scam messages connect you to the scammer's call centre."),
]


def _risks(category: str, ctx: Context) -> list[str]:
    codes = ctx.codes
    out: list[str] = []

    def add(text: str) -> None:
        if text not in out:
            out.append(text)

    if ctx.kind == "media":
        if ctx.qr_triage and category == ctx.qr_triage.scam_category and category != MALWARE:
            for item in ctx.qr_triage.potential_risks:
                add(item)
        if category != SAFE:
            for code, text in _MEDIA_RISKS:
                if code in codes:
                    add(text)
        if category == MALWARE:
            add("Installing or opening it could give scammers control of your phone or computer.")
        if not out:
            add("No specific threat was found, but no automated check can catch every hidden trick in a file.")
        return out[:MAX_ITEMS]

    if ctx.kind == "message" and category != SAFE:
        for code, text in _MESSAGE_RISKS:
            if code in codes:
                add(text)

    if category == INTERNAL:
        add("The link could be used to reach private services or cloud credentials (for example 169.254.169.254) "
            "that are never meant to be public.")
        add("Opening it on your own device or network could expose internal pages or settings.")
    if category == MALWARE:
        add("Installing the file could give scammers control of your phone or computer.")
        add("A fake banking or KYC app can read your SMS and OTPs, take over UPI apps and empty your bank account.")

    if ctx.kind == "upi":
        amt = _amount_text(ctx).strip()
        if "BAIT_WITH_AMOUNT" in codes:
            add(f"If you enter your UPI PIN, {amt or 'the amount'} will be taken OUT of your account - "
                "you will not receive any refund, cashback or prize.")
        elif "PREFILLED_AMOUNT" in codes and amt:
            add(f"If you enter your UPI PIN, {amt} will be sent from your account to this payee.")
        if "BAIT_KEYWORD" in codes and "BAIT_WITH_AMOUNT" not in codes:
            add("Fake refund, KYC, prize or cashback offers are used to trick you into paying money you cannot get back.")
        if "LARGE_AMOUNT" in codes and amt:
            add(f"A large amount ({amt}) could be lost in a single payment.")

    for code, text in ([] if category == SAFE else _STATIC_RISKS):   # a "safe" result must not list scary specifics
        if code in codes:
            add(text)

    if "BAIT_KEYWORD" in codes and ctx.kind != "upi":
        add("Fake refund, KYC, prize or cashback lures lead to financial loss, often through a stolen UPI PIN or OTP.")

    if category == SAFE or not out:
        add("No specific threat was found, but no automated check can catch every scam - for example a brand-new "
            "page that looks genuine.")
    return out[:MAX_ITEMS]


# --------------------------------------------------------------------------
# Recommended actions
# --------------------------------------------------------------------------
REPORT_LINE = ("If you already paid or shared a PIN, OTP, card or password: call your bank right away to block it, "
               "then report it on 1930 (National Cyber Crime Helpline) or at cybercrime.gov.in - the sooner the better.")

REPORT_LINE_SHORT = "If you already entered details or paid, call your bank at once and report it on 1930 or at cybercrime.gov.in."

_EXTRA_BY_CATEGORY: dict[str, list[str]] = {
    UPI_TRAP: ["Never scan a QR code or approve a 'collect' request to RECEIVE money - receiving never needs your PIN.",
               "Pay only people and shops you know, and check the payee name your UPI app shows."],
    BRAND_SPOOF: ["Open the real app, or type the official website address yourself, instead of tapping this link.",
                  "If you typed a password anywhere, change it now and turn on two-step verification."],
    CREDENTIAL: ["Never type your UPI PIN, OTP, CVV or recovery phrase on a web page - a UPI PIN is only for your own UPI app when SENDING money.",
                 "Open your bank or app manually and check for any real request there."],
    LOOKALIKE: ["Do not trust how the address looks; type the official address yourself or use the official app."],
    REDIRECT: ["Type the official website address yourself instead of following the link."],
    INSECURE: ["Do not enter passwords, OTPs or card details on a page that is not HTTPS with a valid certificate."],
    INTERNAL: ["Do not try to open this address yourself.",
               "If it arrived in a message or QR code from someone else, treat that sender as untrusted."],
    MALWARE: ["Install apps only from the Google Play Store or Apple App Store - never from a link or file.",
              "If you already installed it: uninstall it, switch on airplane mode, then call your bank."],
    SUSPICIOUS: ["Check the sender through a phone number or website you already trust."],
}


_EXTRA_NEW: dict[str, list[str]] = {
    DIGITAL_ARREST: ["Hang up. No police, CBI, ED, customs or court arrests or investigates anyone over a phone or video call, and none asks for money.",
                     "Do not stay on the call or transfer any money, and tell a family member right now. Call 112 if you feel unsafe."],
    OTP_PHISH: ["Never share an OTP, PIN or card details with anyone, even if they say they are from the bank.",
                "Open your bank's official app, or call the number printed on your card; do not use the link or number in the message."],
    COURIER: ["Check the parcel in the courier's official app or website with your own tracking number.",
              "Never pay 'redelivery' or 'customs' fees through a link in a message."],
    REMOTE_ACCESS: ["Do not install AnyDesk, TeamViewer, QuickSupport or any app a caller or message asks for.",
                    "If you already installed it: uninstall it, switch on airplane mode and call your bank."],
    BAIT: ["Real refunds and prizes never need you to pay, scan a QR or approve a request first.",
           "Do not join 'earn from home' or trading groups sent by strangers."],
    SUSPICIOUS_FILE: ["Do not open the file; ask the sender through a phone number you already trust."],
}
_MEDIA_MALWARE_EXTRAS = ["Do not open, run, install or forward this file.",
                         "Delete it, and install apps only from the Google Play Store or Apple App Store.",
                         "If you already opened it: switch off the internet, run a security scan, change your passwords from a clean device and call your bank."]


def _actions(category: str, level: RiskLevel, ctx: Context) -> list[str]:
    if ctx.kind == "media" and category == MALWARE:
        extras = _MEDIA_MALWARE_EXTRAS
    elif ctx.kind == "media" and ctx.qr_triage and category == ctx.qr_triage.scam_category:
        extras = [a for a in ctx.qr_triage.recommended_actions if "1930" not in a and "cybercrime.gov.in" not in a][:3]
    else:
        extras = _EXTRA_NEW.get(category) or _EXTRA_BY_CATEGORY.get(category, [])
    if level == RiskLevel.LOW:
        out = ["Check the website name or payee name carefully before you continue.",
               "Never share your UPI PIN or OTP - a PIN is only for SENDING money, inside your own UPI app.",
               "If anything feels off, close it and open the official app or type the website address yourself."]
        out += extras[:1] if category != SAFE else []
        return out[:MAX_ITEMS]

    if level == RiskLevel.MEDIUM:
        out = ["Do not enter passwords, card details, OTPs or your UPI PIN yet.",
               "Confirm through the official app or website, or the phone number printed on your card or bank statement "
               "(not one from this message)."]
        out += extras
        out = out[:MAX_ITEMS - 2]
        out.append("If you cannot verify it, ignore and delete the message.")
        out.append(REPORT_LINE_SHORT)
        return out

    out = ["Do not pay, log in, or enter your UPI PIN, OTP or card details."]
    out += extras
    out.append("Close the page or QR, delete the message and do not forward it.")
    out = out[:MAX_ITEMS - 1]
    out.append(REPORT_LINE)
    return out


# --------------------------------------------------------------------------
# Core
# --------------------------------------------------------------------------
def _rules_triage(ctx: Context) -> tuple[Triage, str]:
    category = classify(ctx)
    level = effective_level(ctx, category)
    triage = Triage(
        scam_category=category,
        risk_level=level,
        plain_summary=_summary(category, ctx),
        potential_risks=_risks(category, ctx),
        recommended_actions=_actions(category, level, ctx),
        source="rules",
    )
    return triage, category


# --------------------------------------------------------------------------
# Optional, bounded AI refinement
# --------------------------------------------------------------------------
class AIUnavailable(Exception):
    """AI triage is switched on but not configured / not reachable."""


_AI_POOL: Optional[ThreadPoolExecutor] = None
_AI_MAX_RESPONSE_BYTES = 32 * 1024
_CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def ai_enabled() -> bool:
    return os.getenv("SAFELINK_AI_TRIAGE", "false").strip().lower() in {"1", "true", "yes", "on"}


def ai_timeout() -> float:
    try:
        value = float(os.getenv("SAFELINK_AI_TRIAGE_TIMEOUT", "4"))
    except ValueError:
        value = 4.0
    return min(10.0, max(0.2, value))


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # never follow redirects with a bearer token
        return None


def _call_ai(payload: dict[str, Any], timeout: float) -> dict[str, Any]:
    """Default AI call: POST JSON to SAFELINK_AI_ENDPOINT (https only). Tests replace this function."""
    endpoint = os.getenv("SAFELINK_AI_ENDPOINT", "").strip()
    if not endpoint.lower().startswith("https://"):
        raise AIUnavailable("SAFELINK_AI_ENDPOINT is not set to an https URL")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    key = os.getenv("SAFELINK_AI_API_KEY", "").strip()
    if key:
        headers["Authorization"] = f"Bearer {key}"
    req = urllib.request.Request(endpoint, data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirect)
    with opener.open(req, timeout=timeout) as resp:
        raw = resp.read(_AI_MAX_RESPONSE_BYTES + 1)
    if len(raw) > _AI_MAX_RESPONSE_BYTES:
        raise ValueError("AI response too large")
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("AI response is not an object")
    return data


def _clean_text(value: Any, limit: int) -> str:
    if not isinstance(value, str):
        raise ValueError("expected text")
    text = " ".join(_CTRL_RE.sub(" ", value).split())[:limit]
    if not text or re.search(r"https?:|www\.|<|>", text, re.IGNORECASE):
        raise ValueError("empty text or contains a link/markup")
    return text


def _clean_list(value: Any, limit: int, item_limit: int = 240) -> list[str]:
    if not isinstance(value, list) or not value:
        raise ValueError("expected a non-empty list")
    return [_clean_text(item, item_limit) for item in value[:limit]]


def _validate_ai(raw: dict[str, Any], level: RiskLevel) -> tuple[str, list[str], list[str]]:
    summary = _clean_text(raw.get("plain_summary"), 400)
    risks = _clean_list(raw.get("potential_risks"), MAX_ITEMS)
    actions = _clean_list(raw.get("recommended_actions"), MAX_ITEMS)
    if level in (RiskLevel.HIGH, RiskLevel.CRITICAL) and not any("1930" in a or "cybercrime.gov.in" in a for a in actions):
        actions = actions[:MAX_ITEMS - 1] + [REPORT_LINE]      # reporting guidance can never be dropped
    return summary, risks, actions


def _should_try_ai(base: Triage, category: str) -> bool:
    if not ai_enabled() or category == INTERNAL:               # blocked/SSRF results never wait on AI
        return False
    return not (category == SAFE and base.risk_level == RiskLevel.LOW)


def _refine_with_ai(base: Triage, ctx: Context) -> Triage:
    global _AI_POOL
    timeout = ai_timeout()
    payload = {
        "category": base.scam_category,
        "risk_level": base.risk_level.value,
        "risk_score": ctx.risk.risk_score,
        "host": ctx.host,
        "flags": [{"code": f.code, "message": f.message} for f in ctx.risk.flags[:12]],
        "draft": {"plain_summary": base.plain_summary, "potential_risks": base.potential_risks,
                  "recommended_actions": base.recommended_actions},
    }
    if _AI_POOL is None:
        _AI_POOL = ThreadPoolExecutor(max_workers=2, thread_name_prefix="safelink-ai")
    future = _AI_POOL.submit(_call_ai, payload, timeout)
    try:
        raw = future.result(timeout=timeout)
    except FutureTimeout:
        future.cancel()
        logger.warning("AI triage timed out after %.1fs; using rule-based triage", timeout)
        return base
    summary, risks, actions = _validate_ai(raw, base.risk_level)
    return base.model_copy(update={"plain_summary": summary, "potential_risks": risks,
                                   "recommended_actions": actions, "source": "ai"})


def _finalize(ctx: Context) -> Triage:
    base, category = _rules_triage(ctx)
    if _should_try_ai(base, category):
        try:
            return _refine_with_ai(base, ctx)
        except Exception as exc:  # ANY failure falls back to the deterministic answer
            logger.warning("AI triage failed (%s); using rule-based triage", type(exc).__name__)
    return base


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------
def triage_url(scan: UrlScanResponse) -> Triage:
    """Triage a URL scan result (Phase 1 or Phase 2 static scan)."""
    return _finalize(_url_context(scan))


def triage_upi(upi: UpiDetails, vpa: Optional[VpaAnalysis], risk: RiskAssessment) -> Triage:
    """Triage a decoded UPI payment QR."""
    return _finalize(_upi_context(upi, vpa, risk))


def triage_text(risk: RiskAssessment) -> Triage:
    """Triage a QR/text payload that is neither a UPI link nor a URL."""
    return _finalize(Context("text", risk, {f.code for f in risk.flags}))


def categorize_url(scan: UrlScanResponse) -> str:
    """Rules-only category for a link (no AI, no text building) - used to label many links cheaply."""
    ctx = _url_context(scan)
    return classify(ctx)


def triage_media(media: MediaScanResponse, media_flags: list) -> Triage:
    """Triage an uploaded photo / file. ``media_flags`` are the file's own findings (without the QR flags)."""
    from .common import build_risk                       # local import: common has no triage dependency, keep it that way
    worst_qr = max(media.qr_results, key=lambda r: r.risk.risk_score, default=None)
    ctx = Context("media", media.risk, {f.code for f in media.risk.flags}, media=media,
                  media_score=build_risk(list(media_flags)).risk_score,
                  qr_triage=worst_qr.triage if worst_qr and worst_qr.triage else None,
                  qr_score=worst_qr.risk.risk_score if worst_qr else 0)
    result = _finalize(ctx)
    if media.qr_count > 1:
        result = add_multi_qr_notes(result, media.qr_count)
    return result


def triage_message(risk: RiskAssessment, *, link_hosts: list[str], worst_scan: Optional[UrlScanResponse] = None,
                   download_ext: Optional[str] = None, internal: bool = False, has_callback: bool = False) -> Triage:
    """Triage a pasted email / SMS / call script from its combined risk (tactics + links)."""
    host = worst_scan.domain.host if worst_scan and worst_scan.domain else (link_hosts[0] if link_hosts else None)
    ctx = Context("message", risk, {f.code for f in risk.flags}, scan=worst_scan, host=host, download_ext=download_ext,
                  internal=internal, link_hosts=list(link_hosts), has_callback=has_callback)
    return _finalize(ctx)


def add_multi_qr_notes(triage: Triage, count: int) -> Triage:
    """When one image holds several QR codes, warn about stickers pasted over a genuine code."""
    if count < 2:
        return triage
    risks = list(triage.potential_risks)
    risks.insert(0, "A fake QR sticker pasted over a genuine one would send your payment to a scammer instead of the shop.")
    actions = list(triage.recommended_actions)
    actions.insert(0, "Check that the QR you meant to scan is the one being read; peel-test or ask the shop to confirm.")
    return triage.model_copy(update={"potential_risks": risks[:MAX_ITEMS], "recommended_actions": actions[:MAX_ITEMS]})
