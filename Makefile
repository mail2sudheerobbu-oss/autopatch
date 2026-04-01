.PHONY: help install dev demo test lint push-github

PYTHON = python3
PIP = pip3

help:
	@echo "AutoPatch — Available Commands"
	@echo "────────────────────────────────────────────────"
	@echo "  make install      Install Python dependencies"
	@echo "  make dev          Start full dev stack (Docker)"
	@echo "  make demo         Start demo mode (no credentials needed)"
	@echo "  make test         Run test suite"
	@echo "  make lint         Run linters (ruff + mypy)"
	@echo "  make logs         Tail all service logs"
	@echo "  make stop         Stop all containers"
	@echo "  make clean        Remove containers and volumes"

install:
	$(PIP) install -r requirements.txt

dev:
	docker compose up -d --build
	@echo "✅ Dev stack running at http://localhost:8000"
	@echo "   Docs: http://localhost:8000/docs"
	@echo "   Flower: http://localhost:5555"

demo:
	chmod +x demo/run_demo.sh
	./demo/run_demo.sh

test:
	pytest tests/ -v --cov=api

lint:
	ruff check . --fix
	mypy api/ --ignore-missing-imports

logs:
	docker compose logs -f

stop:
	docker compose down

clean:
	docker compose down -v --remove-orphans

migrate:
	alembic upgrade head

migration:
	alembic revision --autogenerate -m "$(MSG)"
