"""Reuse route identities while presenting the same saved evidence."""

from core.request_memo import request_memo


@request_memo(24000)
def active_route_display_key(method, value):
    from scanning.pipeline import _active_route_url_key

    return _active_route_url_key(method, value)
