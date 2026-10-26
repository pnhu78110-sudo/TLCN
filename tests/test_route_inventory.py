from route_inventory import collect_route_candidates, suggest_auth_urls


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
