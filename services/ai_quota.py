"""Reserve Gemini requests within the configured per-project and per-user allowance."""

import threading
from datetime import datetime, timedelta, timezone

from models import AIUsageEvent


_AI_QUOTA_LOCK = threading.Lock()


def reserve_gemini_request(session, project_id: int, user_id: int, action: str, *, hourly_limit: int) -> bool:
    """Reserve one real Gemini call within the project/user hourly allowance.

    The reservation is committed before calling the provider.  A failed
    provider request is intentionally still counted: it may already have
    reached the provider, and this prevents retry loops from bypassing the
    free-tier limit.  Cached or deterministic local answers never call this
    helper and therefore do not consume quota.
    """
    # Thread lock protects local quota reservations.
    with _AI_QUOTA_LOCK:
        cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
        request_count = (session.query(AIUsageEvent)
                         .filter(AIUsageEvent.project_id == project_id,
                                 AIUsageEvent.user_id == user_id,
                                 AIUsageEvent.created_at >= cutoff).count())
        if request_count >= hourly_limit:
            return False
        session.add(AIUsageEvent(project_id=project_id, user_id=user_id, action=action))
        session.commit()
        return True
