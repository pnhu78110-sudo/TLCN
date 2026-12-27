"""Find unambiguous authentication URL candidates without sending credentials."""
import re
from urllib.parse import unquote, urljoin, urlsplit

from .dast_auth_auto import (_load_openapi_document, _preferred_property, _request_schema,
                             _resolve_local_ref, _schema_properties, _USERNAME_KEYS, _PASSWORD_KEYS)
from .dast_scope import is_dast_url_in_scope
from .dast_execution_policy import is_read_only_verify_url
from repository.route_inventory import suggest_auth_urls

_LOGIN = re.compile(r'(?:^|/)(?:login|log-in|signin|sign-in|token)(?:/|$)', re.I)
_UNSAFE = re.compile(r'(?:^|/)(?:login|logout|register|signup|reset|delete|remove)(?:/|$)', re.I)


def _safe_url(origin, path):
    if not isinstance(path, str) or not path.startswith('/') or path.startswith('//'):
        return None
    if any(part in {'.', '..'} for part in unquote(path).split('/')) or re.search(r'[{}<>*]', path):
        return None
    candidate = urljoin(origin.rstrip('/') + '/', path.lstrip('/'))
    parsed = urlsplit(candidate)
    if parsed.query or parsed.fragment or not is_dast_url_in_scope(candidate, origin):
        return None
    return candidate


def _servers_in_scope(origin, servers):
    if servers is None:
        return True
    if not isinstance(servers, list) or not servers:
        return False
    for server in servers:
        value = server.get('url') if isinstance(server, dict) else None
        if not isinstance(value, str) or '{' in value:
            return False
        try:
            resolved = urljoin(origin.rstrip('/') + '/', value)
        except ValueError:
            return False
        if (not is_dast_url_in_scope(resolved, origin) or
                urlsplit(resolved).path.rstrip('/') != urlsplit(origin).path.rstrip('/')):
            return False
    return True


def _openapi_candidates(origin, document):
    login, protected = set(), set()
    if urlsplit(origin).path.rstrip('/') and not document.get('servers'):
        return login, protected
    if not _servers_in_scope(origin, document.get('servers')):
        return login, protected
    if document.get('basePath') not in (None, '', '/'):
        return login, protected
    schemes = (document.get('components', {}).get('securitySchemes', {})
               if isinstance(document.get('components'), dict) else {})
    if not isinstance(schemes, dict):
        schemes = {}
    for scheme in schemes.values():
        scheme = _resolve_local_ref(document, scheme)
        flows = scheme.get('flows', {}) if isinstance(scheme, dict) and scheme.get('type') == 'oauth2' else {}
        password = flows.get('password', {}) if isinstance(flows, dict) else {}
        token_url = password.get('tokenUrl') if isinstance(password, dict) else None
        if isinstance(token_url, str):
            try:
                token = urljoin(origin.rstrip('/') + '/', token_url)
            except ValueError:
                continue
            if is_dast_url_in_scope(token, origin) and not urlsplit(token).query and not urlsplit(token).fragment:
                login.add(token)
    paths = document.get('paths', {})
    for path, item in paths.items() if isinstance(paths, dict) else []:
        url = _safe_url(origin, path)
        item = _resolve_local_ref(document, item)
        if not url or not isinstance(item, dict) or not _servers_in_scope(origin, item.get('servers')):
            continue
        post = _resolve_local_ref(document, item.get('post'))
        if isinstance(post, dict) and _LOGIN.search(path) and _servers_in_scope(origin, post.get('servers')):
            try:
                properties = _schema_properties(document, _request_schema(document, post))
            except RecursionError:
                continue
            if _preferred_property(properties, _USERNAME_KEYS) and _preferred_property(properties, _PASSWORD_KEYS):
                login.add(url)
        get = _resolve_local_ref(document, item.get('get'))
        if (isinstance(get, dict) and _servers_in_scope(origin, get.get('servers'))
                and not _UNSAFE.search(path) and is_read_only_verify_url(url)):
            security = get.get('security', document.get('security'))
            if isinstance(security, list) and security and all(isinstance(s, dict) and s for s in security):
                protected.add(url)
    return login, protected


def code_scan_auth_suggestions(target, extra_origin, catalog):
    """Keep source-only auth hints within the same limits as automatic selection."""
    items = catalog.get('items', []) if isinstance(catalog, dict) else []
    trusted = ([item for item in items if isinstance(item, dict) and item.get('mount_unknown') is False]
               if not extra_origin and isinstance(items, list) else [])
    suggestions = suggest_auth_urls(target, {'items': trusted})
    for kind in ('login', 'verify'):
        if len(suggestions[kind]) != 1:
            suggestions[f'default_{kind}_url'] = None
    return suggestions


def discover_auth_urls(target, extra_origin, catalog, *, login_url='', verify_url='', loader=None):
    """Use authorized origins and explicit evidence; never submit credentials."""
    loader = loader or _load_openapi_document
    origins = [target] + ([extra_origin] if extra_origin and extra_origin.rstrip('/') != target.rstrip('/') else [])
    found = []
    for origin in origins:
        document = loader(origin, '')
        if isinstance(document, dict):
            login, verify = _openapi_candidates(origin, document)
            found.append((origin, login, verify))
    # A source-only route has no proven origin when frontend and backend differ.
    if len(origins) == 1:
        candidates = code_scan_auth_suggestions(target, extra_origin, catalog)
        if not found:
            found.append((target, set(), set()))
        found[0][1].update(item['url'] for item in candidates.get('login', []))
        found[0][2].update(item['url'] for item in candidates.get('verify', []))
    login_candidates, verify_candidates = set(), set()
    for origin, login, verify in found:
        if verify_url and not is_dast_url_in_scope(verify_url, origin):
            login = set()
        if login_url and not is_dast_url_in_scope(login_url, origin):
            verify = set()
        login_candidates.update(login)
        verify_candidates.update(verify)
    selected_login = login_url or (next(iter(login_candidates)) if len(login_candidates) == 1 else None)
    selected_verify = verify_url or (next(iter(verify_candidates)) if len(verify_candidates) == 1 else None)
    ambiguous = (not login_url and len(login_candidates) > 1) or (not verify_url and len(verify_candidates) > 1)
    if not login_url and not verify_url and selected_login and selected_verify and not any(
        selected_login in login and selected_verify in verify for _, login, verify in found
    ):
        # Independently discovered API URLs do not prove a shared authentication flow.
        return {'login_url': None, 'verify_url': None, 'reason': 'ambiguous'}
    return {'login_url': selected_login, 'verify_url': selected_verify,
            'reason': 'ambiguous' if ambiguous else 'candidate' if selected_login or selected_verify else 'missing'}
