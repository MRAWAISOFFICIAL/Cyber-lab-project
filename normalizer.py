"""Input normalization: decodes obfuscated (hidden) attacker input.

Input is brought to a clean form before detection so that %27, &#39;,
/**/ and unicode tricks cannot bypass the regex.
"""
import html
import re
import unicodedata
from urllib.parse import unquote

_ZERO_WIDTH = re.compile("[\u200b\u200c\u200d\u2060\ufeff]")
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
MAX_PASSES = 3


def normalize(text: str) -> str:
    """URL-decode (repeated), HTML entities, unicode NFKC, remove zero-width
    characters, replace /**/ comments with a space."""
    if not text:
        return ""
    for _ in range(MAX_PASSES):
        before = text
        if "%" in text:
            text = unquote(text)
        if "&" in text:
            text = html.unescape(text)
        text = unicodedata.normalize("NFKC", text)
        text = _ZERO_WIDTH.sub("", text)
        text = _BLOCK_COMMENT.sub(" ", text)
        if text == before:
            break
    return text
