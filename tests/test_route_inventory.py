from repository.route_inventory import collect_route_candidates, suggest_auth_urls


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


def test_django_include_tree_yields_login_and_protected_verify_candidates(tmp_path):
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
    assert suggestions["default_verify_url"] == "http://localhost:8001/blog/post/create/"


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
