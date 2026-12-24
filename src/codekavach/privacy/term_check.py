"""Which listed domain terms are also public names.

Owning epic: E08.

At L2 and L3 a public name (Flask's ``request``, the keyword ``return``) stays in clear, because the
model needs it and it identifies nobody. A domain term with the same spelling costs something
there. A library name is renamed like a name of the client, so the model no longer sees what is
called. A keyword cannot be renamed and a placeholder in its place is not code, so every slice that
uses it fails closed and is not reviewed. That is safe and easy to miss, so ``codekavach doctor``
counts such terms and ``codekavach privacy terms check`` names them.

A term is compared the way the detector matches it (``fold``): ``Http-Client`` is ``httpclient``.
Only a term equal to a public name is reported. One that is a part of a public name (``quest`` in
``request``) hides that name as well, but it is far more often a word of the business; one that is a
part of a keyword (``port`` in ``import``) costs nothing, because the keyword stays.
"""

from typing import Final

from codekavach.config import Settings
from codekavach.core.models import Language
from codekavach.parsing import REGISTRY
from codekavach.parsing.spec import UnknownLanguageError
from codekavach.privacy.detect.terms import MIN_TERM_LENGTH, fold
from codekavach.privacy.pseudonymise.allowlist import NoAllowlistError, PublicAllowlist

_SEPARATORS: Final = " -_."


def _spellings(term: str) -> tuple[str, ...]:
    """The ways ``term`` may be written as one name: as it is, joined, and in snake case."""
    words = term.translate({ord(char): " " for char in _SEPARATORS}).split()
    joined = ("".join(words), "_".join(words))
    return tuple(dict.fromkeys(form for each in (term, *joined) for form in (each, each.lower())))


def public_terms(settings: Settings) -> tuple[str, ...]:
    """The entries of ``privacy.domain_terms`` that equal a public name, in their listed order."""
    allowlists: list[PublicAllowlist] = []
    names: set[str] = set()
    for language in Language:
        try:
            allowlist = PublicAllowlist.from_settings(language, settings)
        except NoAllowlistError:
            continue
        allowlists.append(allowlist)
        for package in allowlist.package_names():
            names.add(fold(package))
            names.update(fold(member) for member in allowlist.members_of(package))
        try:
            spec = REGISTRY.get(language)
        except UnknownLanguageError:
            continue
        names.update(fold(word) for word in (*spec.keywords, *spec.builtins))
    return tuple(
        term
        for term in dict.fromkeys(settings.privacy.domain_terms)
        if len(fold(term)) >= MIN_TERM_LENGTH
        and (
            fold(term) in names
            or any(item.is_public(form) for item in allowlists for form in _spellings(term))
        )
    )


__all__ = ["public_terms"]
