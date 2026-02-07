.PHONY: fmt lint test demo clean

fmt:
	@echo "Formatting Go code..."
	cd go/iam-audit && go fmt ./...
	cd go/trail-normalize && go fmt ./...
	@echo "Formatting Python code..."
	cd py/iam_rules && ruff format .
	cd py/trail_detections && ruff format .

lint:
	@echo "Linting Go code..."
	cd go/iam-audit && go vet ./...
	cd go/trail-normalize && go vet ./...
	@echo "Linting Python code..."
	cd py/iam_rules && ruff check .
	cd py/trail_detections && ruff check .

test:
	@echo "Testing Go code..."
	cd go/iam-audit && go test ./...
	cd go/trail-normalize && go test ./...
	@echo "Testing Python code..."
	# Installing in editable mode or setting PYTHONPATH is required for imports to work
	# We rely on PYTHONPATH here for simplicity in the Makefile without virtualenv management
	export PYTHONPATH=$$PYTHONPATH:$(PWD)/py/iam_rules/src:$(PWD)/py/trail_detections/src && \
	cd py/iam_rules && pytest && \
	cd ../trail_detections && pytest

demo:
	chmod +x scripts/demo.sh
	./scripts/demo.sh

clean:
	rm -rf out/
