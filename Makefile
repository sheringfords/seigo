.PHONY: build test race sim demo clean

BIN := bin/seigo

build:
	@mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o $(BIN) ./cmd/seigo

test:
	go vet ./...
	go test -count=1 ./...

race:
	go vet ./...
	go test -race -count=1 ./...

sim:
	go run ./cmd/seigo-sim --seed 20260301 --schedules 5000

demo:
	bash examples/ambiguous-migration-demo.sh

clean:
	rm -f $(BIN) seigo
