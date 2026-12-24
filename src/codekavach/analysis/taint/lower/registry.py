"""The registry of taint lowerings (E17-01).

Owning epic: E17. ``register_all`` registers each lowering that exists. For another language
``get_lowering`` raises ``LoweringUnavailable``, so the caller records a coverage note instead of
failing (``codekavach.analysis.taint.lowering``).
"""

from codekavach.analysis.taint.lowering import register_lowering
from codekavach.core.models import Language


def register_all() -> None:
    """Register every lowering; idempotent."""
    from codekavach.analysis.taint.lower.csharp import CSharpLowering  # noqa: PLC0415
    from codekavach.analysis.taint.lower.go import GoLowering  # noqa: PLC0415
    from codekavach.analysis.taint.lower.java import JavaLowering  # noqa: PLC0415
    from codekavach.analysis.taint.lower.javascript import JavaScriptLowering  # noqa: PLC0415
    from codekavach.analysis.taint.lower.php import PhpLowering  # noqa: PLC0415
    from codekavach.analysis.taint.lower.python import PythonLowering  # noqa: PLC0415

    register_lowering(Language.PYTHON, PythonLowering)
    register_lowering(Language.JAVASCRIPT, lambda s: JavaScriptLowering(s, Language.JAVASCRIPT))
    register_lowering(Language.TYPESCRIPT, lambda s: JavaScriptLowering(s, Language.TYPESCRIPT))
    register_lowering(Language.JAVA, JavaLowering)
    register_lowering(Language.GO, GoLowering)
    register_lowering(Language.PHP, PhpLowering)
    register_lowering(Language.CSHARP, CSharpLowering)
