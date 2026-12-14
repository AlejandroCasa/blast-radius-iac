.PHONY: install dev test check security docker

install:
	uv sync --frozen

dev:
	uv run uvicorn app.main:app --reload --host 127.0.0.1 --port 8080

test:
	uv run pytest -v --cov=app --cov-report=term-missing --cov-fail-under=85

check:
	uv lock --check
	uv run ruff check .
	uv run black --check .
	uv run isort --check-only --profile black .
	uv run mypy --strict app tests scripts
	uv run bandit -c pyproject.toml -r app/
	uv run xenon --max-absolute B --max-modules A --max-average A app/
	uv run pytest -q --cov=app --cov-fail-under=85

security:
	uvx zizmor .github/workflows/
	uvx semgrep scan --config p/python --config p/owasp-top-ten --error app/

docker:
	docker build -t blast-radius-iac:local .
