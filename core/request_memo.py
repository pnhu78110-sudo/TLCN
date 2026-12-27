"""Bounded reuse of read-only calculations within one Flask request."""

from functools import wraps

from flask import g, has_request_context


def request_memo(limit, *, snapshot=False):
    def decorate(function):
        @wraps(function)
        def wrapped(*args, **kwargs):
            if not has_request_context():
                return function(*args, **kwargs)
            if kwargs:
                return function(*args, **kwargs)
            if not hasattr(g, "_sentriai_memo"):
                g._sentriai_memo = {}
            values = g._sentriai_memo.setdefault(function, {})
            key = id(args[0]) if snapshot else args
            try:
                if key in values:
                    return values[key][1]
            except TypeError:
                return function(*args)
            value = function(*args)
            if len(values) < limit:
                # Retain snapshot arguments so Python cannot recycle the identity.
                values[key] = (args, value)
            return value
        return wrapped
    return decorate
