from repository.route_inventory import collect_route_candidates, suggest_auth_urls
from dast.dast_endpoint_inventory import entries_from_routes


def test_nextjs_app_router_routes_and_auth_suggestions_are_static(tmp_path):
    login = tmp_path / "src" / "app" / "(auth)" / "login"
    app = tmp_path / "src" / "app" / "app"
    api = tmp_path / "src" / "app" / "api" / "auth" / "[...nextauth]"
    health = tmp_path / "src" / "app" / "health"
    for folder in (login, app, api, health):
        folder.mkdir(parents=True, exist_ok=True)
    (login / "page.tsx").write_text("export default function Login() {}", encoding="utf-8")
    (app / "page.tsx").write_text("export default function App() {}", encoding="utf-8")
    (api / "route.ts").write_text(
        "export async function GET() {}\nexport async function POST() {}", encoding="utf-8")
    (health / "route.ts").write_text("export const GET = async () => Response.json({})", encoding="utf-8")

    catalog = collect_route_candidates(tmp_path)
    routes = {(item["method"], item["path"], item["framework"])
              for item in catalog["items"]}
    assert ("GET", "/login", "Next.js") in routes
    assert ("GET", "/app", "Next.js") in routes
    assert ("GET", "/health", "Next.js") in routes
    assert ("GET", "/api/auth/{...nextauth}", "Next.js") in routes
    assert ("POST", "/api/auth/{...nextauth}", "Next.js") in routes

    suggestions = suggest_auth_urls("http://localhost:3000", catalog)
    assert suggestions["default_login_url"] == "http://localhost:3000/login"
    assert suggestions["default_verify_url"] == "http://localhost:3000/app"
    assert all("{" not in item["path"] for item in suggestions["login"] + suggestions["verify"])


def test_auth_suggestions_do_not_invent_routes_without_code_catalog():
    suggestions = suggest_auth_urls("http://localhost:3000", {})
    assert suggestions["login"] == []
    assert suggestions["verify"] == []
    assert suggestions["default_login_url"] is None
    assert suggestions["default_verify_url"] is None


def test_django_include_keeps_protected_create_route_out_of_verify_suggestions(tmp_path):
    config = tmp_path / "config"
    blog = tmp_path / "blog"
    config.mkdir()
    blog.mkdir()
    (config / "urls.py").write_text(
        "from django.urls import include, path\n"
        "urlpatterns = [\n"
        "    path('accounts/', include('allauth.urls')),\n"
        "    path('blog/', include('blog.urls')),\n"
        "]\n", encoding="utf-8")
    (blog / "urls.py").write_text(
        "from django.urls import path\n"
        "from .views import BlogCreateView\n"
        "urlpatterns = [path('post/create/', BlogCreateView.as_view())]\n", encoding="utf-8")
    (blog / "views.py").write_text(
        "from django.contrib.auth.mixins import LoginRequiredMixin\n"
        "class BlogCreateView(LoginRequiredMixin):\n"
        "    pass\n", encoding="utf-8")

    catalog = collect_route_candidates(tmp_path)
    suggestions = suggest_auth_urls("http://localhost:8001", catalog)

    assert suggestions["default_login_url"] == "http://localhost:8001/accounts/login/"
    assert any(item["path"] == "/blog/post/create/" and item["auth_required"] for item in catalog["items"])
    assert suggestions["default_verify_url"] is None and suggestions["verify"] == []


def test_common_server_framework_routes_can_supply_auth_url_candidates(tmp_path):
    (tmp_path / "AuthController.java").write_text(
        "@RequestMapping(\"/api\")\n"
        "class AuthController {\n"
        "  @PostMapping(\"/login\") void login() {}\n"
        "  @GetMapping(\"/me\") void me() {}\n"
        "}\n", encoding="utf-8")
    (tmp_path / "AccountController.cs").write_text(
        "[Route(\"api/[controller]\")]\n[Authorize]\n"
        "class AccountController { [HttpPost(\"login\")] void Login() {} "
        "[HttpGet(\"me\")] void Me() {} }\n", encoding="utf-8")
    (tmp_path / "routes.rb").write_text(
        "post '/login', to: 'sessions#create'\nget '/profile', to: 'users#show'\n", encoding="utf-8")
    (tmp_path / "main.go").write_text(
        'router.POST("/login", login)\nrouter.GET("/me", me)\n', encoding="utf-8")

    catalog = collect_route_candidates(tmp_path)
    routes = {(item["framework"], item["method"], item["path"]) for item in catalog["items"]}
    assert ("Spring", "POST", "/api/login") in routes
    assert ("ASP.NET", "POST", "/api/account/login") in routes
    assert ("Rails", "POST", "/login") in routes
    assert ("Go", "GET", "/me") in routes

    suggestions = suggest_auth_urls("http://localhost:8080", catalog)
    assert suggestions["default_login_url"]
    assert suggestions["default_verify_url"].endswith("/me")


def test_flask_login_required_route_beats_a_name_only_verify_candidate(tmp_path):
    (tmp_path / "app.py").write_text(
        "@app.route('/login', methods=['GET', 'POST'])\n"
        "def login(): pass\n\n"
        "@app.route('/private')\n@login_required\n"
        "def private(): pass\n\n"
        "@app.route('/profile')\ndef profile(): pass\n", encoding="utf-8")

    suggestions = suggest_auth_urls("http://localhost:5000", collect_route_candidates(tmp_path))
    assert suggestions["default_login_url"] == "http://localhost:5000/login"
    assert suggestions["default_verify_url"] == "http://localhost:5000/private"


def test_plain_php_paths_keep_a_target_subdirectory_when_suggested(tmp_path):
    (tmp_path / "new-login.php").write_text("<?php // login page", encoding="utf-8")
    (tmp_path / "dashboard.php").write_text("<?php // protected dashboard", encoding="utf-8")

    suggestions = suggest_auth_urls(
        "http://localhost/Project-Taaza/", collect_route_candidates(tmp_path))

    assert suggestions["default_login_url"] == "http://localhost/Project-Taaza/new-login.php"
    assert suggestions["default_verify_url"] == "http://localhost/Project-Taaza/dashboard.php"
def test_route_catalog_keeps_large_files_and_more_than_two_thousand_routes(tmp_path):
    source = tmp_path / "app.js"
    source.write_text("// " + ("x" * (1024 * 1024)) + "\n" +
                      "\n".join(f"app.get('/route-{i}', handler)" for i in range(2001)),
                      encoding="utf-8")
    catalog = collect_route_candidates(tmp_path)
    assert len(catalog["items"]) == 2001
    assert not catalog["truncated"]


def test_repository_openapi_yaml_extracts_operations_and_preserves_source_and_server_base(tmp_path):
    (tmp_path / "app.py").write_text("@app.get('/health')\ndef health(): pass\n", encoding="utf-8")
    spec = tmp_path / "api-contract.yml"
    spec.write_text(
        "openapi: 3.0.3\n"
        "servers:\n  - url: https://api.example.test:8443/base/v2\n"
        "paths:\n"
        "  /health:\n    get:\n      responses: {'200': {description: ok}}\n"
        "  /items:\n    post:\n      responses: {'201': {description: created}}\n"
        "  /items/{item_id}:\n    get:\n      responses: {'200': {description: ok}}\n",
        encoding="utf-8")

    catalog = collect_route_candidates(tmp_path)
    api = catalog["api_documents"]
    health = [item for item in catalog["items"] if item["method"] == "GET" and item["path"] == "/health"]
    assert api["documents_valid"] == 1
    assert api["operation_count"] == api["endpoint_count"] == 3
    assert api["duplicate_operations"] == 0
    assert api["methods"] == {"GET": 2, "POST": 1}
    assert api["documents"][0]["server_bases"] == ["https://api.example.test:8443/base/v2"]
    assert len(health) == 1
    assert set(health[0]["source_kinds"]) == {"source_code", "repository_openapi"}
    assert health[0]["openapi_files"] == ["api-contract.yml"]
    assert health[0]["server_bases"] == ["https://api.example.test:8443/base/v2"]
    entries = entries_from_routes(catalog)
    health_sources = {entry["source"] for entry in entries if entry["method"] == "GET" and entry["path"] == "/health"}
    assert health_sources == {"code", "openapi"}


def test_openapi_duplicates_keep_all_files_and_count_unique_operations(tmp_path):
    import json

    document = {"openapi": "3.0.1", "servers": [{"url": "http://localhost:8000/api"}],
                "paths": {"/health": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    (tmp_path / "openapi.json").write_text(json.dumps(document), encoding="utf-8")
    (tmp_path / "swagger.yaml").write_text(
        "openapi: 3.0.1\nservers:\n  - url: http://localhost:8000/api\n"
        "paths:\n  /health:\n    get:\n      responses:\n        '200':\n          description: ok\n",
        encoding="utf-8")

    catalog = collect_route_candidates(tmp_path)
    assert catalog["api_documents"]["operation_count"] == 2
    assert catalog["api_documents"]["endpoint_count"] == 1
    assert catalog["api_documents"]["duplicate_operations"] == 1
    route = next(item for item in catalog["items"] if item["path"] == "/health")
    assert route["openapi_files"] == ["openapi.json", "swagger.yaml"]


def test_openapi_without_absolute_server_is_retained_but_does_not_invent_origin(tmp_path):
    from scanning.pipeline import _repository_openapi_seed_origins

    (tmp_path / "openapi.yaml").write_text(
        "openapi: 3.0.0\nservers:\n  - url: /relative/api\n"
        "paths:\n  /health:\n    get:\n      responses:\n        '200':\n          description: ok\n",
        encoding="utf-8")
    (tmp_path / "swagger.yaml").write_text(
        "swagger: '2.0'\nhost: api.example.test\nbasePath: /v2\n"
        "paths:\n  /swagger-health:\n    get:\n      responses:\n        '200':\n          description: ok\n",
        encoding="utf-8")

    catalog = collect_route_candidates(tmp_path)
    relative = next(item for item in catalog["items"] if item["file"] == "openapi.yaml")
    swagger2 = next(item for item in catalog["items"] if item["path"] == "/swagger-health")
    assert relative["server_bases"] == []
    assert relative["server_states"] == ["relative_or_invalid"]
    assert _repository_openapi_seed_origins(relative, "http://localhost:8000", None) == {}
    assert swagger2["server_bases"] == []  # Swagger 2 has no declared scheme.
    assert swagger2["server_states"] == ["relative_or_invalid"]
    swagger_document = next(item for item in catalog["api_documents"]["documents"]
                           if item["file"] == "swagger.yaml")
    assert swagger_document["server_bases"] == []
    assert swagger_document["server_states"] == ["relative_or_invalid"]


def test_swagger_2_builds_explicit_origin_and_base_path_without_guessing(tmp_path):
    from scanning.pipeline import _repository_openapi_seed_origins

    (tmp_path / "api-spec.yaml").write_text(
        "swagger: '2.0'\nhost: api.example.test:8443\nschemes: [https]\nbasePath: /v2\n"
        "paths:\n  /health:\n    get:\n      responses:\n        '200':\n          description: ok\n",
        encoding="utf-8")
    route = next(item for item in collect_route_candidates(tmp_path)["items"] if item["path"] == "/health")
    assert route["server_bases"] == ["https://api.example.test:8443/v2"]
    assert route["server_states"] == ["absolute"]
    assert _repository_openapi_seed_origins(route, "https://api.example.test:8443", None) == {
        "https://api.example.test:8443/v2/health": "target"}


def test_invalid_yaml_aliases_external_refs_and_oversized_specs_fail_soft(tmp_path):
    (tmp_path / "openapi-alias.yaml").write_text(
        "openapi: 3.0.0\npaths: &paths\n  /health:\n    get:\n      responses: {'200': {description: ok}}\n"
        "copy: *paths\n", encoding="utf-8")
    (tmp_path / "swagger-invalid.yaml").write_text(
        "openapi: 3.0.0\npaths: !!python/object/apply:os.system ['whoami']\n", encoding="utf-8")
    (tmp_path / "api.json").write_text(
        '{"openapi":"3.0.0","servers":[{"url":"http://api.example.test"}],'
        '"paths":{"/health":{"get":{"responses":{"200":{"$ref":"https://example.invalid/response.json"}}}}}}',
        encoding="utf-8")
    large = tmp_path / "openapi-large.yaml"
    large.write_bytes(b"openapi: 3.0.0\npaths: {}\n" + b" " * (5 * 1024 * 1024))

    catalog = collect_route_candidates(tmp_path)
    assert catalog["api_documents"]["documents_valid"] == 1
    assert catalog["api_documents"]["documents_rejected"] == 3
    assert any("5 MiB" in item.get("reason", "") for item in catalog["api_documents"]["documents"])
    assert any(item["path"] == "/health" and "api.json" in item.get("openapi_files", [])
               for item in catalog["items"])
    assert not catalog["truncated"]


def test_openapi_rejects_encoded_separator_and_dot_segment_paths():
    from repository.route_inventory import _safe_openapi_path

    assert _safe_openapi_path("/api/v2/health")
    assert not _safe_openapi_path("//outside.example/health")
    assert not _safe_openapi_path("/api/../admin")
    assert not _safe_openapi_path("/api/%2e%2e/admin")
    assert not _safe_openapi_path("/api%2f..%2fadmin")
    assert not _safe_openapi_path("/api/%252e%252e/admin")


def test_code_scan_seed_preview_uses_explicit_origin_with_two_services():
    from types import SimpleNamespace

    from dast.route_seed_preview import code_route_seed_preview

    project = SimpleNamespace(dast_enabled=True, dast_authorized=True,
                              dast_target_url="http://localhost:3000",
                              dast_extra_origin="http://localhost:8000", dast_auth_enabled=False)
    static = {"method": "GET", "path": "/health", "mount_unknown": False}
    explicit = dict(static, source_kind="repository_openapi", server_bases=["http://host.docker.internal:8000/api"])
    catalog = {"items": [
        static, explicit, dict(explicit, auth_required=True), dict(explicit, method="POST"),
        dict(explicit, server_bases=["https://outside.example"]), dict(explicit, path="/{id}"),
    ]}
    preview = code_route_seed_preview(catalog, project, repository_current=True)
    assert [row["state"] for row in preview["rows"]] == [
        "conditional", "eligible", "conditional", "excluded", "excluded", "excluded",
    ]
    assert preview["counts"] == {"eligible": 1, "conditional": 2, "excluded": 3}
    assert preview["rows"][0]["origin"] is None
    assert preview["rows"][1]["origin"] == "http://host.docker.internal:8000"
    assert code_route_seed_preview(catalog, project, repository_current=False)["counts"]["eligible"] == 0
