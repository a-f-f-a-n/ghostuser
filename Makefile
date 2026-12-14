.PHONY: up down logs ps test test-ts test-py test-java test-runbooks test-benchmarks test-go benchmark remediate

up:
	docker compose up --build -d

down:
	docker compose down -v

ps:
	docker compose ps

logs:
	docker compose logs -f --tail=100

test: test-ts test-py test-java test-runbooks test-benchmarks test-go

test-ts:
	cd demo-target && npm run typecheck && npm test
	cd personas && npm run typecheck && npm test

test-py:
	cd api-suite && uv run --extra dev ruff check . && uv run --extra dev pytest -v

test-java:
	mvn -f java-contract-tests/pom.xml -B test

test-runbooks:
	bash -n runbooks/*.sh
	uv run --project api-suite --extra dev pytest -v runbooks/tests

test-benchmarks:
	uv run --project api-suite --extra dev ruff check benchmarks/ runbooks/
	uv run --project api-suite --extra dev pytest -v benchmarks/tests

test-go:
	cd control-plane && npm run css && templ generate && go vet ./... && go test -race ./...

benchmark:
	uv run --project api-suite python benchmarks/runner.py --iterations 1

remediate:
	./runbooks/auto_remediate.sh
