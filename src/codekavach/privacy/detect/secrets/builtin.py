"""Register the built-in secret detectors: pattern, assignment, entropy, composed, and two more.

Owning epic: E08.
"""

from codekavach.privacy.detect.registry import DetectorRegistry
from codekavach.privacy.detect.secrets.assignment import AssignmentDetector
from codekavach.privacy.detect.secrets.composed import ComposedSecretDetector
from codekavach.privacy.detect.secrets.context import ContextDetector
from codekavach.privacy.detect.secrets.entropy import EntropyDetector
from codekavach.privacy.detect.secrets.fragments import FragmentDetector
from codekavach.privacy.detect.secrets.patterns import PatternDetector
from codekavach.privacy.detect.secrets.stats import ScanSecretStats


def secret_detectors(
    stats: ScanSecretStats | None = None,
) -> tuple[PatternDetector, AssignmentDetector, EntropyDetector, ComposedSecretDetector]:
    """The built-in secret detectors; ``stats`` feeds the entropy detector's repetition filter."""
    return PatternDetector(), AssignmentDetector(), EntropyDetector(stats), ComposedSecretDetector()


def register_secret_detectors(
    registry: DetectorRegistry, stats: ScanSecretStats | None = None, *, fragments: bool = True
) -> DetectorRegistry:
    """Add the built-in secret detectors to ``registry`` and return it.

    ``fragments=False`` is for a caller that reports each hit as a hard-coded credential: the
    base64 lines ``secret.fragment`` finds can be a certificate or an image, and
    ``secret.context`` guesses from the words around a value. Whatever decides what may leave the
    machine keeps the default.
    """
    for detector in secret_detectors(stats):
        registry.register(detector)
    if fragments:
        registry.register(FragmentDetector())
        registry.register(ContextDetector())
    return registry
