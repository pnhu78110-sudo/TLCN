import json

from architecture_analysis import analyze_web_architecture
from runtime_readiness import analyze_runtime_readiness


def _readiness(tmp_path):
    architecture = analyze_web_architecture(tmp_path, {"items": []})
    return analyze_runtime_readiness(tmp_path, architecture)


def test_compose_and_node_are_guided_without_executing_project(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "scripts": {"dev": "vite --port 3100"},
        "dependencies": {"react": "19"},
    }), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")
    (tmp_path / "compose.yml").write_text(
        "services:\n  web:\n    ports:\n      - '3100:3100'\n",
        encoding="utf-8",
    )

    readiness = _readiness(tmp_path)

    assert readiness["state"] == "guided"
    assert [(item["kind"], item.get("command")) for item in readiness["methods"]] == [
        ("docker_compose", "docker compose up --build"),
        ("node", "npm run dev"),
    ]
    node = readiness["methods"][1]
    assert node["setup_command"] == "npm ci"
    assert readiness["runtime_candidates"] == [{
        "url": "http://localhost:3100", "source": "compose.yml · port Docker Compose",
    }]


def test_php_apache_is_guided_but_does_not_invent_an_xampp_url(tmp_path):
    (tmp_path / "public").mkdir()
    (tmp_path / "public" / "index.php").write_text("<?php echo 'ok';", encoding="utf-8")
    (tmp_path / ".env.example").write_text("APP_KEY=example", encoding="utf-8")

    readiness = _readiness(tmp_path)

    assert readiness["state"] == "guided"
    assert readiness["methods"][0]["kind"] == "php_apache"
    assert "XAMPP" in readiness["methods"][0]["label"]
    assert readiness["runtime_candidates"] == []
    assert all("APP_KEY=example" not in value for value in readiness["requirements"])
    assert any("không đọc hoặc tạo .env" in value for value in readiness["requirements"])


def test_django_gets_a_bounded_start_hint_and_default_candidate(tmp_path):
    (tmp_path / "manage.py").write_text("# django", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("Django>=5", encoding="utf-8")

    readiness = _readiness(tmp_path)

    django = next(item for item in readiness["methods"] if item["kind"] == "django")
    assert django["command"] == "python manage.py runserver"
    assert django["setup_command"] == "python -m pip install -r requirements.txt"
    assert readiness["runtime_candidates"] == [{
        "url": "http://localhost:8000", "source": "manage.py · Django development default",
    }]


def test_unknown_repository_requires_manual_runtime_instead_of_making_up_a_command(tmp_path):
    (tmp_path / "README.md").write_text("Project documentation", encoding="utf-8")

    readiness = _readiness(tmp_path)

    assert readiness["state"] == "needs_manual_runtime"
    assert readiness["methods"] == []
    assert readiness["runtime_candidates"] == []
    assert "Không nhận diện được" in readiness["notices"][0]
