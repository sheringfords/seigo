.PHONY: build repro-check check-fast test race race-server race-full mutants mutants-changed fuzz sim demo clean

BIN := bin/seigo

# The race detector without the C code of SQLite, translated to Go, which takes
# most of the time. Never exclude more: see internal/conformance/race_flags_test.go.
RACE_FLAGS := -race -gcflags=modernc.org/sqlite/lib=-race=false
SHARDS := 4

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o $(BIN) ./cmd/seigo

repro-check:
	@set -eu; \
	tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$$tmp/seigo-1" ./cmd/seigo && \
	CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$$tmp/seigo-2" ./cmd/seigo && \
	cmp -s "$$tmp/seigo-1" "$$tmp/seigo-2" && \
	echo "reproducible build verified" || { echo "reproducible build check failed"; exit 1; }

# Between two edits: gofmt, a build, and go vet and the fast tests of what changed since
# SINCE, committed or not. It proves less than race, which is the gate for a merge.
check-fast:
	@go run ./tools/testrun -changed -since "$(SINCE)"

test:
	go vet ./...
	go test -count=1 ./...

# Both report the slowest tests.
race: race-server
	go vet ./...
	go run ./tools/testrun -- $(RACE_FLAGS) $$(go list ./... | grep -v '/internal/server$$')

# internal/server, in shards that take about the same time. SHARD=2 runs one.
race-server:
	go run ./tools/testrun -shards $(SHARDS) $(if $(SHARD),-shard $(SHARD)) -- $(RACE_FLAGS) ./internal/server

# With SQLite. The release workflow runs this.
race-full:
	go vet ./...
	go test -race -count=1 -timeout 40m ./...

# Every mutant. Only this is the proof.
mutants:
	SEIGO_MUTATION=1 go test -count=1 -timeout 0 -v -run '^TestMutantsAreKilled$$' ./internal/conformance

# The mutants that the changes since SINCE can concern.
SINCE := origin/main
mutants-changed:
	SEIGO_MUTATION=1 SEIGO_MUTATION_SINCE=$(SINCE) go test -count=1 -timeout 0 -v -run '^TestMutantsAreKilled$$' ./internal/conformance

# Every fuzz target, each for FUZZTIME.
FUZZTIME := 15s
fuzz:
	@grep -rEo '^func Fuzz[A-Za-z0-9_]+' --include='*_test.go' cmd internal sdk | sort | \
	while IFS=: read -r file target; do \
		echo "$${target#func } in $$(dirname "$$file")"; \
		go test -run '^$$' -fuzz "^$${target#func }\$$" -fuzztime $(FUZZTIME) -fuzzminimizetime 10x "./$$(dirname "$$file")" </dev/null || exit 1; \
	done

# With the 1,000 seeds of the probe packs, of which race runs 100.
sim:
	go run ./cmd/seigo-sim --seed 20260301 --schedules 5000
	go test -count=1 -v -run '^(TestProbePackDST|TestTargetsThatFail|TestProbesThatAreFalse)' ./internal/sim

demo:
	bash examples/ambiguous-migration-demo.sh

clean:
	rm -f $(BIN) seigo
