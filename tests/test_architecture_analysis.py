import json

from repository.architecture_analysis import analyze_web_architecture


def test_nextjs_is_classified_as_full_stack_hybrid(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next": "15", "react": "19"}}), encoding="utf-8")
    page = tmp_path / "src" / "app" / "(auth)" / "login"
    page.mkdir(parents=True)
    (page / "page.tsx").write_text("export default function Login() {}", encoding="utf-8")

    result = analyze_web_architecture(tmp_path, {"items": []})
    assert result["classification"] == "full_stack_hybrid"
    assert result["confidence"] == "high"
    assert result["client_spider_hint"] is True
    assert result["possible_separate_backend"] is False


def test_vite_frontend_and_backend_are_classified_as_split_spa(tmp_path):
    frontend = tmp_path / "frontend"
    backend = tmp_path / "backend"
    frontend.mkdir(); backend.mkdir()
    (frontend / "package.json").write_text(json.dumps({"dependencies": {"react": "18"}, "devDependencies": {"vite": "5"}}), encoding="utf-8")
    (frontend / "vite.config.ts").write_text("export default {}", encoding="utf-8")
    (backend / "package.json").write_text(json.dumps({"dependencies": {"@nestjs/core": "10"}}), encoding="utf-8")

    result = analyze_web_architecture(tmp_path, {"items": [{"framework": "NestJS"}]})
    assert result["classification"] == "spa_separate_backend"
    assert result["client_spider_hint"] is True
    assert result["possible_separate_backend"] is True


def test_django_template_project_is_classified_as_traditional_mpa(tmp_path):
    (tmp_path / "manage.py").write_text("# django", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("Django>=5\n", encoding="utf-8")
    (tmp_path / "templates").mkdir()

    result = analyze_web_architecture(tmp_path)
    assert result["classification"] == "traditional_mpa"
    assert result["client_spider_hint"] is False
    assert result["openapi_probe_hint"] is False


def test_static_openapi_resource_or_fastapi_enables_bounded_openapi_probe_hint(tmp_path):
    (tmp_path / "requirements.txt").write_text("fastapi>=0.110\n", encoding="utf-8")
    (tmp_path / "openapi.local.yaml").write_text("openapi: 3.1.0\n", encoding="utf-8")

    result = analyze_web_architecture(tmp_path)

    assert result["classification"] == "api_service_or_unknown"
    assert result["openapi_probe_hint"] is True
    assert any("OpenAPI" in item for item in result["openapi_probe_reasons"])


def test_unknown_repository_is_not_overclassified(tmp_path):
    (tmp_path / "README.md").write_text("documentation only", encoding="utf-8")
    result = analyze_web_architecture(tmp_path)
    assert result["classification"] == "unknown"
    assert result["confidence"] == "low"


def test_architecture_offers_non_binding_runtime_and_auth_hints(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "dependencies": {"next": "15", "react": "19"},
        "scripts": {"dev": "next dev -p 3100"},
    }), encoding="utf-8")
    (tmp_path / "compose.yaml").write_text(
        "services:\n  app:\n    ports:\n      - '127.0.0.1:3100:3000'\n",
        encoding="utf-8",
    )

    result = analyze_web_architecture(tmp_path)

    assert [item["url"] for item in result["runtime_candidates"]] == ["http://localhost:3100"]
    assert result["runtime_candidates"][0]["source"] in {
        "compose.yaml · port Docker Compose", "package.json · script dev",
    }
    assert result["auth_mode_hint"]["mode"] == "browser"


def test_runtime_hints_exclude_data_services_and_framework_default_when_compose_is_explicit(tmp_path):
    (tmp_path / "client").mkdir()
    (tmp_path / "client" / "package.json").write_text(json.dumps({
        "dependencies": {"react": "19"},
        "scripts": {"dev": "vite"},
    }), encoding="utf-8")
    (tmp_path / "docker-compose.yml").write_text(
        "services:\n"
        "  client:\n    ports:\n      - '3000:3000'\n"
        "  server:\n    ports:\n      - '3001:3001'\n"
        "  db:\n    image: postgres:16\n    ports:\n      - '5432:5432'\n",
        encoding="utf-8",
    )

    result = analyze_web_architecture(tmp_path)

    assert [item["url"] for item in result["runtime_candidates"]] == [
        "http://localhost:3000", "http://localhost:3001",
    ]


def test_django_runtime_hint_uses_default_development_port(tmp_path):
    (tmp_path / "manage.py").write_text("# django", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("Django>=5\n", encoding="utf-8")
    result = analyze_web_architecture(tmp_path)
    assert {item["url"] for item in result["runtime_candidates"]} == {"http://localhost:8000"}
    assert result["auth_mode_hint"]["mode"] == "form"
