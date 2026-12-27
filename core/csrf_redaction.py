"""Remove anti-forgery values without decoding or rewriting unrelated URL data."""

import json
import re
from urllib.parse import unquote


MASK = "[REDACTED]"
_FIELD = (r"_*(?:x[-_]?)?(?:[cx]srf(?:[-_]?middleware)?(?:[-_]?token)?"
          r"|authenticity[-_]?token|request[-_]?verification[-_]?token"
          r"|anti[-_]?(?:forgery|csrf)(?:[-_]?token)?)")
_NAME = re.compile(_FIELD, re.I)
_HINT = re.compile(r"[cx]srf|authenticity|verification|forgery|%[0-9a-f]{2}", re.I)
_PAIR = re.compile(
    rf"""(?ix)(?<![\w-])(?P<key>{_FIELD}|(?=[\w%-]{{0,80}}%)[\w%-]{{1,80}}?)
    (?P<sep>["']?\s*(?:=|:|%(?:25)*(?:3d|3a))\s*)
    (?P<val>"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s&;,\#<>"'{{}}]+)""")
_QUOTED = re.compile(
    rf"""(?ix)(?P<quote>%(?:25)*(?:22|27)|\\["'])(?P<key>{_FIELD})(?P=quote)
    (?:\s|%(?:25)*20|\+)*(?::|%(?:25)*3a)(?:\s|%(?:25)*20|\+)*
    (?P=quote)(?P<value>.*?)(?P=quote)""")
_TAG = re.compile(r"<(?:input|meta)\b[^>]*>", re.I)
_ATTR = re.compile(r"""(?i)\b(name|value|content)\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)""")
_MULTIPART = re.compile(
    rf'''(?i)(\bname=["']?{_FIELD}["']?[ \t]*\r?\n\r?\n)[^\r\n]*''')


def csrf_field(name):
    return isinstance(name, str) and bool(_NAME.fullmatch(unquote(name) if "%" in name else name))


def csrf_pair_field(row):
    return any(csrf_field(row.get(k)) for k in ("name", "key", "param"))


def csrf_value(key, item, pair):
    if csrf_field(key):
        return True
    if not pair or not item:
        return False
    if key in ("value", "attack"):
        return True
    return (key == "evidence" and isinstance(item, str)
            and bool(re.fullmatch(r"[\w.%+/~-]+={0,2}", item)) and not csrf_field(item))


def _masked(value):
    quote = value[:1] if value.startswith(("'", '"')) else ""
    return quote + MASK + quote


def _form_tag(match):
    tag = match[0]
    if not any(m[1].lower() == "name" and csrf_field(m[2].strip("'\"")) for m in _ATTR.finditer(tag)):
        return tag
    return _ATTR.sub(lambda m: m[0] if m[1].lower() == "name" else
                     m[0][:m.start(2) - m.start()] + _masked(m[2]), tag)


def _pair(match):
    if not csrf_field(match["key"]):
        return match[0]
    return match["key"] + match["sep"] + _masked(match["val"])


def redact_csrf_text(text):
    if not text or not _HINT.search(text):
        return text
    if text.lstrip().startswith(("{", "[", '"')):
        try:
            value = json.loads(text)
            clean = redact_csrf_data(value)
            if clean != value:
                return json.dumps(clean, ensure_ascii=False)
            return text
        except (ValueError, RecursionError):
            pass
    if "%" in text or "\\" in text:
        text = _QUOTED.sub(lambda m: m[0][:m.start("value") - m.start()] + MASK + m["quote"], text)
    if "<" in text:
        text = _TAG.sub(_form_tag, text)
    if "\n" in text:
        text = _MULTIPART.sub(r"\1[REDACTED]", text)
    # An encoded query may itself be a value in an ordinary form.
    if re.search(r"(?i)%(?:25)*3[da]", text):
        parts = re.split(r"(?i)(%(?:25)*(?:26|3f))", text)
        return "".join(_PAIR.sub(_pair, part) for part in parts)
    return _PAIR.sub(_pair, text)


def redact_csrf_data(value):
    if isinstance(value, dict):
        pair = csrf_pair_field(value)
        return {key: MASK if csrf_value(key, item, pair)
                else redact_csrf_data(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact_csrf_data(item) for item in value]
    return redact_csrf_text(value) if isinstance(value, str) else value
