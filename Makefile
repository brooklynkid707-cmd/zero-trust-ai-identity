.PHONY: install api ui dev test lint typecheck demo-data build docker

install:
	pip install -r backend/requirements.txt -r backend/requirements-dev.txt
	cd frontend && npm install

api:            ## run the API on :8000 (dev auth, synthetic tenant)
	cd backend && python wsgi.py

ui:             ## run the dashboard on :5173 (proxies /api to :8000)
	cd frontend && npm run dev

test:
	cd backend && pytest

lint:
	cd backend && ruff check . && mypy

typecheck:
	cd frontend && npm run typecheck

demo-data:      ## regenerate the synthetic Fabrikam tenant fixture
	python scripts/dev/generate_demo_tenant.py > backend/icp/posture/fixtures/demo_tenant.json

build:
	cd frontend && npm run build

docker:
	docker build -t identity-control-plane .
