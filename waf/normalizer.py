"""
Normalizer / Decoder
--------------------
Attackers hide attacks using encodings, e.g.  %3Cscript%3E  or  \\x27 OR 1=1.
Before checking anything, we peel off every layer of disguise so the rules and
the AI see the *real* payload. We also record which evasion tricks were used,
which is itself a strong sign of an attack.
"""
import base64
import binascii
import html
import re
from urllib.parse import unquote_plus

_HEX_ESC = re.compile(r"\\x([0-9a-fA-F]{2})")
_UNI_ESC = re.compile(r"\\u([0-9a-fA-F]{4})")
_PCT_U = re.compile(r"%u([0-9a-fA-F]{4})")
_SQL_COMMENT = re.compile(r"/\*.*?\*/", re.S)
_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
_WS = re.compile(r"[ \t\f\v]+")
_NL = re.compile(r"\s*\n\s*")
_PCT = re.compile(r"%[0-9a-fA-F]{2}")
_ENTITY = re.compile(r"&(#x?[0-9a-fA-F]+|[a-zA-Z]+);?")
_CHARCODE = re.compile(r"(?:string\.)?fromcharcode\s*\(([\d\s,]+)\)", re.I)
_SQL_CHAR = re.compile(r"\bchar\s*\(([\d\s,]+)\)", re.I)


def _printable_ratio(s):
    if not s:
        return 0
    return sum(32 <= ord(c) < 127 for c in s) / len(s)


def _decode_charcodes(text):
    def repl(m):
        try:
            nums = [int(x) for x in m.group(1).split(",") if x.strip()]
            if nums and all(0 < n < 0x110000 for n in nums):
                return "".join(chr(n) for n in nums)
        except ValueError:
            pass
        return m.group(0)
    return _CHARCODE.sub(repl, _SQL_CHAR.sub(repl, text))


def normalize(raw):
    """
    Returns (decoded_text, evasion_list).
    decoded_text: fully decoded, lower-cased, whitespace-collapsed payload,
                  plus extra decoded views appended (base64, charcodes, no-comments).
    evasion_list: names of disguise techniques that were detected.
    """
    if not raw:
        return "", []
    evasions = []
    text = str(raw)

    # 1) Peel encodings repeatedly (handles double / triple encoding)
    url_layers = 0
    for _ in range(4):
        before = text
        if _PCT.search(text) or "+" in text:
            decoded = unquote_plus(text)
            if decoded != text and _PCT.search(text):
                url_layers += 1
            text = decoded
        if _PCT_U.search(text):
            text = _PCT_U.sub(lambda m: chr(int(m.group(1), 16)), text)
            if "unicode-encoding" not in evasions:
                evasions.append("unicode-encoding")
        if _HEX_ESC.search(text):
            text = _HEX_ESC.sub(lambda m: chr(int(m.group(1), 16)), text)
            if "hex-encoding" not in evasions:
                evasions.append("hex-encoding")
        if _UNI_ESC.search(text):
            text = _UNI_ESC.sub(lambda m: chr(int(m.group(1), 16)), text)
            if "unicode-encoding" not in evasions:
                evasions.append("unicode-encoding")
        if _ENTITY.search(text):
            unesc = html.unescape(text)
            if unesc != text:
                text = unesc
                if "html-entity-encoding" not in evasions:
                    evasions.append("html-entity-encoding")
        if text == before:
            break
    if url_layers >= 2:
        evasions.append("double-url-encoding")

    # 2) Remove null bytes and control chars commonly used to split keywords
    if "\x00" in text:
        evasions.append("null-byte")
        text = text.replace("\x00", "")

    views = [text]

    # 3) JavaScript / SQL char-code tricks: String.fromCharCode(97,108,...)
    cc = _decode_charcodes(text)
    if cc != text:
        evasions.append("charcode-obfuscation")
        views.append(cc)

    # 4) SQL inline comments used to split keywords: UN/**/ION SEL/**/ECT
    if _SQL_COMMENT.search(text):
        no_comments = _SQL_COMMENT.sub("", text)
        spaced = _SQL_COMMENT.sub(" ", text)
        if re.search(r"[a-z]/\*.*?\*/[a-z]", text, re.I | re.S):
            evasions.append("comment-obfuscation")
        views.extend([no_comments, spaced])

    # 5) Hidden base64 payloads
    for tok in _B64_TOKEN.findall(text)[:5]:
        try:
            dec = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=False).decode("utf-8", "ignore")
        except (binascii.Error, ValueError):
            continue
        if len(dec) >= 6 and _printable_ratio(dec) > 0.9 and re.search(r"[<>'\";()=]|select|script|/etc/", dec, re.I):
            evasions.append("base64-encoding")
            views.append(dec)

    # 6) Mixed case tricks like SeLeCt / ScRiPt
    if re.search(r"\b(?=\w*[a-z])(?=\w*[A-Z])(select|union|script|alert|onerror|insert|drop)\b", text, re.I):
        word = re.search(r"\b(select|union|script|alert|onerror|insert|drop)\b", text, re.I).group(0)
        if word != word.lower() and word != word.upper():
            evasions.append("mixed-case")

    combined = " \x1f ".join(views)
    combined = combined.replace("\r\n", "\n").replace("\r", "\n")
    combined = _NL.sub("\n", _WS.sub(" ", combined)).lower().strip(" \t")
    return combined, evasions


def views_of(normalized):
    """Split the combined normalized string back into its separate views."""
    return normalized.split(" \x1f ")
