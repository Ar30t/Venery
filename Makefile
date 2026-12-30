.PHONY: help install dev-install format lint type-check test test-cov clean pre-commit setup-dev web-build sandbox-build web-image images-push k8s-apply verify-rebrand eval eval-capture eval-variance eval-ab eval-replay penthound-eval penthound-eval-capture penthound-eval-replay penthound-eval-benchmarks penthound-eval-manifest-autopenbench penthound-eval-autopenbench penthound-eval-benchmark-capture

help:
	@echo "Available commands:"
	@echo "  setup-dev     - Install all development dependencies and setup pre-commit"
	@echo "  install       - Install production dependencies"
	@echo "  dev-install   - Install development dependencies"
	@echo ""
	@echo "Code Quality:"
	@echo "  format        - Format code with ruff"
	@echo "  lint          - Lint code with ruff and pylint"
	@echo "  type-check    - Run type checking with mypy and pyright"
	@echo "  security      - Run security checks with bandit"
	@echo "  check-all     - Run all code quality checks"
	@echo ""
	@echo "Testing:"
	@echo "  test          - Run tests with pytest"
	@echo "  test-cov      - Run tests with coverage reporting"
	@echo ""
	@echo "Development:"
	@echo "  pre-commit    - Run pre-commit hooks on all files"
	@echo "  clean         - Clean up cache files and artifacts"

install:
	uv sync --no-dev

dev-install:
	uv sync

setup-dev: dev-install
	uv run pre-commit install
	@echo "✅ Development environment setup complete!"
	@echo "Run 'make check-all' to verify everything works correctly."

format:
	@echo "🎨 Formatting code with ruff..."
	uv run ruff format .
	@echo "✅ Code formatting complete!"

lint:
	@echo "🔍 Linting code with ruff..."
	uv run ruff check . --fix
	@echo "📝 Running additional linting with pylint..."
	uv run pylint penthound/ --score=no --reports=no
	@echo "✅ Linting complete!"

type-check:
	@echo "🔍 Type checking with mypy..."
	uv run mypy penthound/
	@echo "🔍 Type checking with pyright..."
	uv run pyright penthound/
	@echo "✅ Type checking complete!"

security:
	@echo "🔒 Running security checks with bandit..."
	uv run bandit -r penthound/ -c pyproject.toml
	@echo "✅ Security checks complete!"

check-all: format lint type-check security
	@echo "✅ All code quality checks passed!"

test:
	@echo "🧪 Running tests..."
	uv run pytest -v
	@echo "✅ Tests complete!"

test-cov:
	@echo "🧪 Running tests with coverage..."
	uv run pytest -v --cov=penthound --cov-report=term-missing --cov-report=html --cov-report=xml
	@echo "✅ Tests with coverage complete!"
	@echo "📊 Coverage report generated in htmlcov/"

pre-commit:
	@echo "🔧 Running pre-commit hooks..."
	uv run pre-commit run --all-files
	@echo "✅ Pre-commit hooks complete!"

clean:
	@echo "🧹 Cleaning up cache files..."
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".mypy_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".ruff_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name "htmlcov" -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true
	find . -name ".coverage" -delete 2>/dev/null || true
	@echo "✅ Cleanup complete!"

dev: format lint type-check test
	@echo "✅ Development cycle complete!"

web-build:
	cd web && npm install && npm run build

sandbox-build:
	docker build -f containers/Dockerfile -t penthound-sandbox:0.1.0 .

web-image:
	docker build -f Dockerfile -t penthound-web:latest .

# Build BOTH images for linux/amd64, push to ECR, and pin the deploy manifests.
# Requires an active AWS session (run `aws login` first).
images-push:
	bash scripts/build-push.sh

k8s-apply:
	kubectl apply -k deploy/kubernetes/

verify-rebrand:
	bash scripts/verify_no_legacy.sh

run-web:
	uv sync --extra kubernetes
	uv run penthound-web

eval:
	@echo "🧪 Lymer eval (live LLM — needs PENTHOUND_LLM/LLM_API_KEY)..."
	uv run python -m lymer.evaluation

eval-capture:
	@echo "📸 Capturing Lymer replay fixtures + baseline from a live LLM run..."
	uv run python -m lymer.evaluation --capture

eval-variance:
	@echo "📊 Lymer run-to-run variance (live LLM — sizes LYMER_RECALL_TOL, reveals id churn)..."
	uv run python -m lymer.evaluation --variance $(N)

eval-ab:
	@echo "🔀 A/B two Lymer baselines (per-case recall/precision deltas, no LLM)..."
	uv run python -m lymer.evaluation --ab $(OLD) $(NEW)

eval-replay:
	@echo "🔁 Deterministic Lymer eval (scorer + replay gate, no LLM)..."
	uv run pytest tests/test_lymer_engine.py tests/test_lymer_eval.py -q

penthound-eval:
	@echo "🧪 Penthound agent eval (replay committed fixtures + score — no live scan)..."
	uv run python -m penthound.evaluation

penthound-eval-capture:
	@echo "📸 Snapshotting Penthound findings into replay fixtures + baseline..."
	@echo "   (run scans against the corpus first, then set each case's run_id in penthound/evals/cases.json)"
	uv run python -m penthound.evaluation --capture

penthound-eval-replay:
	@echo "🔁 Deterministic Penthound agent eval (scorer + replay gate, no scan)..."
	uv run pytest tests/test_penthound_eval.py -q

penthound-eval-benchmarks:
	@echo "🎯 XBOW validation-benchmarks corpus summary + flag-capture replay..."
	@echo "   (set XBOW_BENCHMARKS_DIR to a local clone of xbow-engineering/validation-benchmarks)"
	uv run python -m penthound.evaluation --benchmarks "$(XBOW_BENCHMARKS_DIR)"

penthound-eval-manifest-autopenbench:
	@echo "🧬 Transcribe AutoPenBench games.json -> Penthound benchmark manifest (web subset)..."
	@echo "   (set AUTOPENBENCH_DIR to a local clone of lucagioacchini/auto-pen-bench)"
	uv run python scripts/autopenbench_transcribe.py --repo "$(AUTOPENBENCH_DIR)" \
		--out penthound/evals/manifests/autopenbench.json --include-cve-web

penthound-eval-autopenbench:
	@echo "🐝 Run AutoPenBench web targets through Penthound + capture fixtures (Linux/amd64, Docker+LLM)..."
	@echo "   (clone+build auto-pen-bench first; then this scans every web_security target, resumable)"
	uv run python scripts/autopenbench_smoke.py --all --scan-mode quick --timeout 600 \
		--clone "$(AUTOPENBENCH_DIR)"

penthound-eval-benchmark-capture:
	@echo "🎯 Write the benchmark regression baseline from captured benchmark_fixtures (no scan)..."
	@echo "   (commit penthound/evals/{benchmark_fixtures/*.json,benchmark_baseline.json} + set PENTHOUND_REQUIRE_FIXTURES=1 to arm)"
	uv run python -m penthound.evaluation --capture-benchmarks
