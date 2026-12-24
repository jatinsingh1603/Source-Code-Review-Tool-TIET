"""A project's registered code and values on the server.

Owning epic: E32.

The command line keeps the store of protected content beside the project's vault. On the server
every scan has a vault and a state directory of its own, so the store belongs to the project: a
column of its row holds the same authenticated document (``ProtectStore.dumps``), in the database
that every worker reads. The key comes from the organisation's data key and the project's id, so a
document copied to another project or organisation does not open.

``protected_store`` writes the document into the workspace of a scan and says where it is. When it
cannot be opened there, the pipeline sends nothing (I4); when the key or the row cannot be read the
scan fails before anything is prepared.
"""

import hashlib
import hmac
from pathlib import Path
from typing import TYPE_CHECKING

from sqlalchemy.orm import Session

from codekavach.server.db.models import Project, Tenant
from codekavach.server.db.secrets import tenant_data_key
from codekavach.server.db.tenancy import DEFAULT_TENANT
from codekavach.server.results import ScanPaths
from codekavach.server.state import ServerState

if TYPE_CHECKING:
    from codekavach.core.pipeline.context import ProtectedStoreRef
    from codekavach.core.pipeline.salt import ScanSalt
    from codekavach.privacy.protect.match import Protection
    from codekavach.privacy.protect.store import ProtectStore


def _secret(session: Session, state: ServerState, project: Project) -> "ScanSalt":
    from codekavach.core.pipeline.salt import ScanSalt  # noqa: PLC0415

    tenant = session.get(Tenant, project.tenant_id or DEFAULT_TENANT)
    if tenant is None:
        raise LookupError("the project belongs to no organisation")
    key = tenant_data_key(session, tenant, state.server_key())
    message = f"protected-content:{project.id}".encode()
    return ScanSalt(hmac.new(key, message, hashlib.sha256).digest())


def read(session: Session, state: ServerState, project: Project) -> "Protection":
    """What is registered for ``project``.

    Raises:
        ProtectError: there is a document and it cannot be trusted.
    """
    from codekavach.privacy.protect.match import Protection  # noqa: PLC0415
    from codekavach.privacy.protect.store import ProtectKey, ProtectStore  # noqa: PLC0415

    key = ProtectKey.from_salt(_secret(session, state, project))
    raw = project.protected_content
    return Protection(ProtectStore() if raw is None else ProtectStore.loads(raw, key), key)


def write(project: Project, protection: "Protection", store: "ProtectStore") -> None:
    """Keep ``store`` as what is registered for ``project``."""
    project.protected_content = store.dumps(protection.key) if store.entries else None


def protected_store(
    state: ServerState, project_id: str, paths: ScanPaths
) -> "ProtectedStoreRef | None":
    """The registered content for one run over ``paths``, or ``None`` when there is none."""
    from codekavach.core.pipeline.context import ProtectedStoreRef  # noqa: PLC0415
    from codekavach.core.store.layout import atomic_write_bytes  # noqa: PLC0415

    target: Path = paths.protected_json
    with state.db.transaction() as session:
        project = session.get(Project, project_id)
        if project is None:
            raise LookupError("the project of the scan is gone")
        raw = project.protected_content
        if raw is None:
            target.unlink(missing_ok=True)
            return None
        secret = _secret(session, state, project)
    atomic_write_bytes(target, raw)
    return ProtectedStoreRef(target, secret)
