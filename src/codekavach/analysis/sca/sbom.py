"""CycloneDX 1.5 (primary) and SPDX 2.3 (export) bills of materials (E19-01).

Both are generated from a ``DependencyGraph`` with no network access. Component ``bom-ref`` is
the package URL, so the dependency graph survives the conversion.
"""

import base64
import binascii
import hashlib
import re
import uuid
from datetime import UTC, datetime
from typing import Any, Final

from codekavach import __version__
from codekavach.analysis.sca.model import DependencyGraph


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


_ALGORITHMS: Final = {"sha1": "SHA-1", "sha256": "SHA-256", "sha512": "SHA-512"}
_DIGEST_BYTES: Final = {"sha1": 20, "sha256": 32, "sha512": 64}
# Identifiers on the SPDX licence list that dependency manifests commonly declare. Anything else
# is carried as free text, because both formats reject an identifier that is not on the list.
_SPDX_IDS: Final = frozenset(
    [
        "0BSD",
        "AGPL-3.0",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "Apache-2.0",
        "Artistic-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSL-1.0",
        "BUSL-1.1",
        "CC-BY-4.0",
        "CC-BY-SA-4.0",
        "CC0-1.0",
        "CDDL-1.0",
        "EPL-1.0",
        "EPL-2.0",
        "EUPL-1.2",
        "Elastic-2.0",
        "GPL-2.0",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "ISC",
        "LGPL-2.1",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "MIT",
        "MPL-2.0",
        "OSL-3.0",
        "PSF-2.0",
        "Python-2.0",
        "SSPL-1.0",
        "Unlicense",
        "Zlib",
    ]
)
_COPYLEFT: Final = re.compile(r"^(A?GPL|LGPL|MPL|EPL|EUPL|CDDL|OSL|CC-BY-SA)\b", re.IGNORECASE)
_SOURCE_AVAILABLE: Final = re.compile(
    r"^(BUSL|SSPL|Elastic|Commons-Clause|PolyForm|CC-BY-NC)", re.IGNORECASE
)
LICENCE_DISCLAIMER: Final = (
    "An inventory of the licence identifiers that the dependencies declare. It is not legal "
    "advice, and a missing declaration does not mean that a component is free to use."
)


def _hash_of(integrity: str | None) -> list[dict[str, str]]:
    """The integrity value as a hexadecimal hash; empty when it is not a well-formed digest."""
    if not integrity:
        return []
    algo, _, value = integrity.partition("-" if "-" in integrity else ":")
    size = _DIGEST_BYTES.get(algo)
    if size is None:
        return []
    if len(value) != size * 2 or not all(c in "0123456789abcdefABCDEF" for c in value):
        try:  # npm, Yarn and pnpm write the digest in base64
            value = base64.b64decode(value, validate=True).hex()
        except (binascii.Error, ValueError):
            return []
    return [{"alg": _ALGORITHMS[algo], "content": value}] if len(value) == size * 2 else []


def licence_inventory(graph: DependencyGraph) -> list[dict[str, Any]]:
    """Declared licences and the components under each, flagged for the report appendix.

    The category is ``copyleft``, ``source-available``, ``undeclared`` or ``other``. Read it with
    ``LICENCE_DISCLAIMER``.
    """
    groups: dict[str, set[str]] = {}
    for dep in graph.dependencies:
        for licence in dep.licence_ids or ("",):
            groups.setdefault(licence, set()).add(dep.purl)
    rows = []
    for licence, purls in sorted(groups.items()):
        if not licence:
            category = "undeclared"
        elif _COPYLEFT.match(licence):
            category = "copyleft"
        elif _SOURCE_AVAILABLE.match(licence):
            category = "source-available"
        else:
            category = "other"
        rows.append({"licence": licence, "category": category, "components": sorted(purls)})
    return rows


def to_cyclonedx(graph: DependencyGraph, name: str = "application") -> dict[str, Any]:
    """A CycloneDX 1.5 JSON document."""
    seen: dict[str, dict[str, Any]] = {}
    for dep in graph.dependencies:
        if dep.purl in seen:
            continue
        component: dict[str, Any] = {
            "type": "library",
            "bom-ref": dep.purl,
            "name": dep.name,
            "version": dep.version or "unspecified",
            "purl": dep.purl,
            "scope": "excluded" if dep.scope.startswith(("dev", "test")) else "required",
            "properties": [
                {"name": "codekavach:direct", "value": str(dep.direct).lower()},
                {"name": "codekavach:internal", "value": str(dep.is_internal).lower()},
                {"name": "codekavach:resolved_from", "value": dep.resolved_from},
            ],
        }
        hashes = _hash_of(dep.integrity)
        if hashes:
            component["hashes"] = hashes
        if dep.licence_ids:
            component["licenses"] = [
                {"license": {"id" if lic in _SPDX_IDS else "name": lic}}
                for lic in dict.fromkeys(dep.licence_ids)
            ]
        seen[dep.purl] = component
    depends: dict[str, set[str]] = {purl: set() for purl in seen}
    for src, dst in graph.edges:
        if src in depends and dst in seen:
            depends[src].add(dst)
    digest = hashlib.sha256("".join(sorted(seen)).encode()).hexdigest()
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.UUID(digest[:32])}",
        "version": 1,
        "metadata": {
            "timestamp": _now(),
            "tools": {
                "components": [
                    {"type": "application", "name": "codekavach", "version": __version__}
                ]
            },
            "component": {"type": "application", "name": name, "bom-ref": "root"},
        },
        "components": list(seen.values()),
        "vulnerabilities": [],  # where exploitability (VEX) statements go
        "dependencies": [
            {"ref": ref, "dependsOn": sorted(targets)} for ref, targets in sorted(depends.items())
        ],
    }


def _declared(licences: tuple[str, ...]) -> str:
    """An SPDX licence expression, or NOASSERTION when any identifier is not on the list."""
    if not licences or any(lic not in _SPDX_IDS for lic in licences):
        return "NOASSERTION"
    return " AND ".join(dict.fromkeys(licences))


def to_spdx(graph: DependencyGraph, name: str = "application") -> dict[str, Any]:
    """An SPDX 2.3 JSON document derived from the same inventory."""
    application = "SPDXRef-Application"
    packages: list[dict[str, Any]] = []
    ids: dict[str, str] = {}
    for dep in graph.dependencies:
        if dep.purl in ids:
            continue
        spdx_id = f"SPDXRef-Package-{len(ids) + 1}"
        ids[dep.purl] = spdx_id
        packages.append(
            {
                "SPDXID": spdx_id,
                "name": dep.name,
                "versionInfo": dep.version or "NOASSERTION",
                "downloadLocation": "NOASSERTION",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": _declared(dep.licence_ids),
                "copyrightText": "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "PACKAGE-MANAGER",
                        "referenceType": "purl",
                        "referenceLocator": dep.purl,
                    }
                ],
            }
        )
    packages.append(
        {
            "SPDXID": application,
            "name": name,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
        }
    )
    relationships = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": application,
        }
    ]
    direct = dict.fromkeys(ids[d.purl] for d in graph.dependencies if d.direct)
    indirect = [i for i in ids.values() if i not in direct]
    relationships += [
        {
            "spdxElementId": application,
            "relationshipType": relation,
            "relatedSpdxElement": i,
        }
        for relation, members in (("DEPENDS_ON", direct), ("CONTAINS", indirect))
        for i in members
    ]
    relationships += [
        {"spdxElementId": ids[a], "relationshipType": "DEPENDS_ON", "relatedSpdxElement": ids[b]}
        for a, b in graph.edges
        if a in ids and b in ids
    ]
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": f"https://codekavach.invalid/spdx/{uuid.uuid4()}",
        "creationInfo": {"created": _now(), "creators": [f"Tool: codekavach-{__version__}"]},
        "packages": packages,
        "relationships": relationships,
    }
