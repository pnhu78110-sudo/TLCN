import json

from repository.architecture_analysis import analyze_web_architecture
from repository.runtime_readiness import (analyze_runtime_readiness, is_runtime_setup_question,
                               render_runtime_setup_answer)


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
    answer = render_runtime_setup_answer(readiness, clone_url="https://github.com/example/demo-php.git")
    assert "http://localhost/demo-php/" in answer
    assert "Chỉ khi project nằm tại" in answer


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


def test_dev_compose_is_preferred_over_bare_django_and_exposes_safe_follow_up_steps(tmp_path):
    (tmp_path / "manage.py").write_text("# django", encoding="utf-8")
    (tmp_path / "Pipfile").write_text("[packages]\ndjango = '*'", encoding="utf-8")
    (tmp_path / ".env_dev.sample").write_text(
        "ALLOWED_HOSTS=\nDB_NAME=\nDB_USER=\nDB_PASSWORD=\n", encoding="utf-8"
    )
    (tmp_path / "docker-compose-dev.yml").write_text(
        "services:\n  web:\n    ports:\n      - '8000:8000'\n  database:\n    ports:\n      - '5432:5432'\n",
        encoding="utf-8",
    )
    (tmp_path / "docker-compose-prod.yml").write_text(
        "services:\n  web:\n    ports:\n      - '80:8000'\n", encoding="utf-8"
    )
    (tmp_path / "Makefile").write_text(
        "migrate-dev:\n\t@docker-compose -f docker-compose-dev.yml run --rm web python ./manage.py migrate\n"
        "load-data:\n\t@docker-compose -f docker-compose-dev.yml run --rm web python ./manage.py loaddata website/fixtures/initial.json\n",
        encoding="utf-8",
    )

    readiness = _readiness(tmp_path)

    assert [(item["kind"], item["source"]) for item in readiness["methods"]] == [
        ("docker_compose", "docker-compose-dev.yml"),
    ]
    assert readiness["methods"][0]["command"] == "docker compose -f 'docker-compose-dev.yml' up --build"
    assert readiness["environment_templates"] == [".env_dev.sample"]
    assert readiness["environment_requirements"]["blank"] == [
        "ALLOWED_HOSTS", "DB_NAME", "DB_USER", "DB_PASSWORD",
    ]
    assert readiness["runtime_candidates"] == [{
        "url": "http://localhost:8000", "source": "docker-compose-dev.yml · port Docker Compose",
    }]
    assert [item["label"] for item in readiness["post_start_commands"]] == [
        "Chạy migration", "Nạp dữ liệu mẫu",
    ]
    answer = render_runtime_setup_answer(readiness)
    assert "Copy-Item '.env_dev.sample' .env" in answer
    assert "`DB_NAME`, `DB_USER`, `DB_PASSWORD`" in answer
    assert "`ALLOWED_HOSTS`" in answer
    assert "python manage.py runserver" not in answer
    assert "http://localhost:8000" in answer


def test_docker_runtime_warns_about_crlf_shell_entrypoints(tmp_path):
    (tmp_path / "compose.dev.yml").write_text("services:\n  app:\n    image: demo\n", encoding="utf-8")
    scripts = tmp_path / "initdb"
    scripts.mkdir()
    (scripts / "01-init.sh").write_bytes(b"#!/usr/bin/env sh\r\necho init\r\n")

    readiness = _readiness(tmp_path)

    assert any("initdb/01-init.sh" in item and "CRLF" in item for item in readiness["requirements"])


def test_fastapi_and_flask_require_visible_app_objects_before_commands_are_offered(tmp_path):
    (tmp_path / "requirements.txt").write_text("fastapi\nflask\nuvicorn\n", encoding="utf-8")
    (tmp_path / "main.py").write_text(
        "from fastapi import FastAPI\napi = FastAPI()\n", encoding="utf-8"
    )
    (tmp_path / "legacy.py").write_text(
        "from flask import Flask\napp = Flask(__name__)\n", encoding="utf-8"
    )

    readiness = _readiness(tmp_path)
    methods = {item["kind"]: item for item in readiness["methods"]}

    assert methods["fastapi"]["command"] == "python -m uvicorn main:api --reload"
    assert methods["fastapi"]["setup_command"] == "python -m pip install -r requirements.txt"
    assert methods["flask"]["command"] == "python -m flask --app legacy:app run"
    assert {item["url"] for item in readiness["runtime_candidates"]} == {
        "http://localhost:8000", "http://localhost:5000",
    }


def test_spring_boot_uses_wrapper_and_static_port_setting(tmp_path):
    (tmp_path / "pom.xml").write_text("<artifactId>spring-boot-starter-web</artifactId>", encoding="utf-8")
    (tmp_path / "mvnw.cmd").write_text("@echo off", encoding="utf-8")
    resources = tmp_path / "src" / "main" / "resources"
    resources.mkdir(parents=True)
    (resources / "application.properties").write_text("server.port=8181", encoding="utf-8")

    readiness = _readiness(tmp_path)
    spring = next(item for item in readiness["methods"] if item["kind"] == "spring_boot")

    assert spring["command"] == ".\\mvnw.cmd spring-boot:run"
    assert readiness["runtime_candidates"] == [{
        "url": "http://localhost:8181", "source": "pom.xml · Spring Boot configuration",
    }]


def test_dotnet_rails_and_go_are_guided_without_inventing_go_port(tmp_path):
    web = tmp_path / "web"
    (web / "Properties").mkdir(parents=True)
    (web / "Web.csproj").write_text('<Project Sdk="Microsoft.NET.Sdk.Web" />', encoding="utf-8")
    (web / "Program.cs").write_text("var app = WebApplication.CreateBuilder(args);", encoding="utf-8")
    (web / "Properties" / "launchSettings.json").write_text(
        '{"profiles":{"http":{"applicationUrl":"http://localhost:5160;https://localhost:7160"}}}',
        encoding="utf-8",
    )
    rails = tmp_path / "rails"
    (rails / "bin").mkdir(parents=True)
    (rails / "Gemfile").write_text("gem 'rails'", encoding="utf-8")
    (rails / "bin" / "rails").write_text("#!/usr/bin/env ruby", encoding="utf-8")
    go = tmp_path / "goapp"
    go.mkdir()
    (go / "go.mod").write_text("module example/goapp", encoding="utf-8")
    (go / "main.go").write_text(
        'package main\nimport "net/http"\nfunc main(){ http.ListenAndServe(":9090", nil) }',
        encoding="utf-8",
    )

    readiness = _readiness(tmp_path)
    methods = {item["kind"]: item for item in readiness["methods"]}

    assert methods["aspnet_core"]["command"] == "Set-Location -LiteralPath 'web'\ndotnet run"
    assert methods["rails"]["command"] == "Set-Location -LiteralPath 'rails'\nbundle exec rails server"
    assert methods["go"]["command"] == "Set-Location -LiteralPath 'goapp'\ngo run ."
    assert {item["url"] for item in readiness["runtime_candidates"]} == {
        "http://localhost:5160", "http://localhost:3000", "http://localhost:9090",
    }


def test_unknown_repository_requires_manual_runtime_instead_of_making_up_a_command(tmp_path):
    (tmp_path / "README.md").write_text("Project documentation", encoding="utf-8")

    readiness = _readiness(tmp_path)

    assert readiness["state"] == "needs_manual_runtime"
    assert readiness["methods"] == []
    assert readiness["runtime_candidates"] == []
    assert "Không nhận diện được" in readiness["notices"][0]


def test_runtime_setup_answer_leads_with_copyable_commands_not_generic_prose(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({
        "scripts": {"dev": "vite --port 3100"},
        "dependencies": {"react": "19"},
    }), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text("{}", encoding="utf-8")

    answer = render_runtime_setup_answer(
        _readiness(tmp_path), clone_url="https://github.com/example/demo.git",
    )

    assert answer.startswith("## Lệnh chạy được xác minh")
    assert "```powershell\nnpm.cmd ci\n```" in answer
    assert "```powershell\nnpm.cmd run dev\n```" in answer
    assert "git clone https://github.com/example/demo.git" in answer
    assert "http://localhost:3100" in answer
    assert is_runtime_setup_question("Cho mình lệnh chạy dự án")
    assert is_runtime_setup_question("How do I run it with Docker?")
    assert is_runtime_setup_question("Mở web ở link nào sau khi chạy?")
    assert is_runtime_setup_question("URL Target DAST là gì?")
    assert not is_runtime_setup_question("Finding này có ảnh hưởng gì?")
def test_large_manifest_is_available_to_architecture_and_runtime(tmp_path):
    package = {"description": "x" * (513 * 1024), "scripts": {"dev": "next dev"},
               "dependencies": {"next": "15", "react": "19"}}
    (tmp_path / "package.json").write_text(json.dumps(package), encoding="utf-8")
    architecture = analyze_web_architecture(tmp_path)
    readiness = analyze_runtime_readiness(tmp_path, architecture)
    assert architecture["classification"] == "full_stack_hybrid"
    assert any(method.get("kind") == "node" for method in readiness["methods"])
