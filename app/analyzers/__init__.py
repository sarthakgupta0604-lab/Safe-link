"""Analyzers: one module per kind of thing SafeLink can check.

    url_analyzer      links (wraps app/forensics.py, adds nested proxy / open-redirect extraction)
    qr_analyzer       decoded QR payloads (UPI, links, text)
    media_analyzer    photos and attachments (fake extensions, appended payloads, metadata scripts, QR codes)
    message_analyzer  pasted emails, SMS texts and call scripts

Each analyzer is plain Python that returns pydantic models. None of them touch the web framework, write to disk or
keep state, so they are easy to test and to reuse (for example from the extension's local server).
"""
