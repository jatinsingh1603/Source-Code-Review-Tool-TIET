"""Remove what a renderer could act on from text a model wrote (E24).

Every renderer of this project escapes model text, so this is a second layer: images, HTML tags
and script or data links are taken out before the text is stored. Prose may hold no HTML element.
What only looks like markup stays, because losing it misleads the reader: a language name before a
colon (``In JavaScript: use textContent``), type arguments (``List<String>``), a comparison
(``i <b``), a named blank (``<api-key>``) and the placeholders of a payload.

Code is made of tags when it is a template or JSX, so from code only the elements and attributes
that can run or load something are removed.
"""

import re
from typing import Final

from codekavach.core.models.payload import PLACEHOLDER_PATTERN

_PLACEHOLDER: Final = re.compile(PLACEHOLDER_PATTERN)
_IMAGE: Final = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_COMMENT: Final = re.compile(r"<!--(?:(?!-->).)*+-->", re.DOTALL)
# An image the pattern above does not span, because of brackets in its text or an address given
# elsewhere: without its mark it is a link, which loads nothing by itself.
_IMAGE_MARK: Final = re.compile(r"!(?=\[[^\n]{0,300}\][\[(])")
_ANY_IMAGE_MARK: Final = re.compile(r"!(?=\[)")
_DEFINITION: Final = re.compile(r"^ {0,3}\[[^\]\n]{1,300}\]:\s*\S", re.MULTILINE)


def _letter(char: str) -> str:
    """``char`` in either case, or the entity a renderer decodes to it."""
    codes = (ord(char.lower()), ord(char.upper()))
    decimal = "|".join(str(code) for code in codes)
    hexadecimal = "|".join(f"{code:x}" for code in codes)
    return rf"(?:{char}|&\#0*(?:{decimal})(?![0-9]);?|&\#x0*(?:{hexadecimal})(?![0-9a-f]);?)"


# A browser ignores tabs and line breaks inside a scheme, and decodes an entity for any of it.
_BREAKS: Final = (
    r"(?:[\t\r\n]|&tab;|&newline;|&\#0*(?:9|10|13)(?![0-9]);?|&\#x0*[9ad](?![0-9a-f]);?)*+"
)
_JAVASCRIPT: Final = _BREAKS.join(map(_letter, "javascript"))
_VBSCRIPT: Final = _BREAKS.join(map(_letter, "vbscript"))
_COLON: Final = r"(?::|&colon;|&\#0*58(?![0-9]);?|&\#x0*3a(?![0-9a-f]);?)"
_SCHEME: Final = rf"(?:{_JAVASCRIPT}|{_VBSCRIPT}){_BREAKS}{_COLON}"
# The scheme with a body attached to it is a link. A scheme alone in quotes is a word somebody
# writes about (``startswith("javascript:")``).
_SCRIPT_LINK: Final = re.compile(
    rf"{_SCHEME}(?=[^\s)\"'`]|[\"'][^\s),;:\]}}])[^\s)\"'`]*", re.IGNORECASE
)
# White space before the body: a link only where a link target or an attribute value stands.
_SPACED_SCRIPT_LINK: Final = re.compile(
    rf"(?P<lead>(?:[\w\]]\(|\]:|=)\s*[\"'<]?|[\"'`<])\s*{_SCHEME}\s+[^\s)\"'`]+", re.IGNORECASE
)
# ``data:`` counts only when a media type, ``;`` or ``,`` follows, as in a data URI: the word
# before a colon in prose or code (``def load(data: bytes)``) is not a link and is kept.
_DATA_LINK: Final = re.compile(r"data:(?=[a-z0-9.+-]+/|[;,])[^\s)\"']*", re.IGNORECASE)

# Names with a meaning in HTML, SVG and MathML. Any other name does nothing without an attribute.
_KNOWN: Final = frozenset(
    """
    a abbr acronym address applet area article aside audio b base basefont bdi bdo bgsound big
    blink blockquote body br button canvas caption center cite code col colgroup data datalist dd
    del details dfn dialog dir div dl dt em embed fieldset figcaption figure font footer form
    frame frameset h1 h2 h3 h4 h5 h6 head header hgroup hr html i iframe image img input ins
    isindex kbd keygen label legend li link listing main map mark marquee math menu menuitem meta
    meter nav nobr noembed noframes noscript object ol optgroup option output p param picture
    plaintext portal pre progress q rb rp rt rtc ruby s samp script search section select slot
    small source span strike strong style sub summary sup svg table tbody td template textarea
    tfoot th thead time title tr track tt u ul var video wbr xmp
    animate animatemotion animatetransform annotation-xml circle defs desc ellipse filter
    foreignobject g line lineargradient maction marker mask metadata mglyph mi mn mo mpath ms
    mtext path pattern polygon polyline radialgradient rect set stop switch symbol text textpath
    tspan use view
    """.split()  # noqa: SIM905 - a list of a hundred quoted words is harder to check
)
# Elements that load, run, submit or swallow the text after them, whatever their attributes.
_ACTIVE: Final = frozenset(
    """
    a animate animatemotion animatetransform applet audio base bgsound embed foreignobject form
    frame frameset iframe image img link listing math meta noembed noframes noscript object
    plaintext portal script set source style svg template textarea title track use video xmp
    """.split()  # noqa: SIM905
)
_OPEN_COMMENT: Final = re.compile(r"<!--")
_QUOTED_TAG: Final = re.compile(r"`</?(?P<name>[A-Za-z][A-Za-z0-9-]*)\s*/?>`")
_TAG: Final = re.compile(r"<(?P<close>/?)(?P<name>[A-Za-z][^\s/<>]*)")
_ATTRIBUTE: Final = re.compile(r"(?:^|[\s/\"'])[A-Za-z_:@][\w:.-]*\s*=(?![=>])")
_HANDLER: Final = re.compile(r"(?:^|[\s/\"'])on[a-z]+\s*=(?!=)", re.IGNORECASE)
_ATTRIBUTES: Final = re.compile(
    r"(?<![\s/])(?:[\s/]++[A-Za-z_:@][\w:.-]*(?:\s*=\s*(?:\"[^\"<>]*\"?|'[^'<>]*'?|[^\s\"'<>]+))?)*+"
)


def _without_tags(text: str, *, code: bool) -> tuple[str, int]:
    out: list[str] = []
    position = count = 0
    while (match := _TAG.search(text, position)) is not None:
        start = match.start()
        out.append(text[position:start])
        placeholder = _PLACEHOLDER.match(text, start)
        if placeholder is not None:
            out.append(placeholder.group(0))
            position = placeholder.end()
            continue
        position, kept = _tag(text, match, code=code)
        out.append(kept)
        count += kept != text[start:position]
    out.append(text[position:])
    return "".join(out), count


def _tag(text: str, match: "re.Match[str]", *, code: bool) -> tuple[int, str]:
    """Where the tag that ``match`` starts ends, and what stays of it."""
    start, after = match.span()
    name = match.group("name").lower()
    closing = text.find(">", after)
    inside = text[after:closing] if closing >= 0 else ""
    if closing >= 0 and "<" in inside and not _ATTRIBUTE.search(inside.split("<", 1)[0]):
        closing = -1  # the ">" belongs to a later tag
    if closing >= 0:
        dangerous = name in _ACTIVE or (
            not code and (name in _KNOWN or _ATTRIBUTE.search(inside) is not None)
        )
        if _HANDLER.search(inside) or (dangerous and not _type_argument(text, match, inside)):
            return closing + 1, ""
        return after, text[start:after]
    # Never closed: a browser would take what follows as attributes. Without any it is as likely
    # a comparison, and a space after "<" is enough to make it text.
    taken = _ATTRIBUTES.match(text, after)
    end = taken.end() if taken is not None else after
    if _ATTRIBUTE.search(text[after:end]) and (not code or _HANDLER.search(text[after:end])):
        return end, ""
    if name in (_ACTIVE if code else _KNOWN):
        return after, f"< {text[start + 1 : after]}"
    return after, text[start:after]


def _type_argument(text: str, match: "re.Match[str]", inside: str) -> bool:
    """True for ``List<Object>`` and ``Promise<object>``: a name stands right before it.

    ``java<a>script`` and ``x<b>y</b>`` are not: a word goes on after the bracket, or it closes.
    """
    start, after = match.span()
    before = text[start - 1 : start]
    if match.group("close") or not (before.isalnum() or before == "_"):
        return False
    if inside.strip() or match.group("name").lower() in {"script", "style", "iframe", "plaintext"}:
        return False
    following = text[after + len(inside) + 1 : after + len(inside) + 2]
    return not (following.isalnum() or following == "_")


def scrub(text: str, *, code: bool = False) -> tuple[str, int]:
    """``text`` without images, HTML tags and script or data links, and how many were removed."""
    count = 0
    while True:  # removing one fragment can join the two halves of another: repeat until stable
        before = count
        for pattern, kept in (
            (_IMAGE, ""),
            (_COMMENT, ""),
            (_QUOTED_TAG, r"`\g<name>`"),
            (_SCRIPT_LINK, ""),
            (_SPACED_SCRIPT_LINK, r"\g<lead>"),
            (_DATA_LINK, ""),
            (_OPEN_COMMENT, "< !--"),
        ):
            if code and pattern in {_COMMENT, _OPEN_COMMENT, _QUOTED_TAG}:
                continue
            text, n = pattern.subn(kept, text)
            count += n
        if not code:
            mark = _ANY_IMAGE_MARK if _DEFINITION.search(text) else _IMAGE_MARK
            text, n = mark.subn("", text)
            count += n
        text, n = _without_tags(text, code=code)
        count += n
        if count == before:
            return text, count
