# Benchmarks

| Operation | Median Latency | Allocations |
| :--- | ---: | ---: |
| Policy decision alone (8 rules) | **1.6 us** | 0 allocs |
| Full refused HTTP request | 12.5 ms | 109 KB, 1,849 allocs |
| Full allowed write (durable signed record + local target) | 29.9 ms | 225 KB, 3,369 allocs |
| Direct call to local target without Seigo | 0.1 ms | 6.5 KB, 79 allocs |

Medians of 5 runs on a 2017 dual-core Intel Core i5-7360U with 8 GB of RAM and SQLite on a local disk, on macOS. Most of the time goes to commits that wait until the drive has written its cache (`F_FULLFSYNC`). Without that wait, which earlier versions did not have on macOS, the two requests take 2.3 ms and 5.6 ms. To repeat: `go test ./internal/server -run xxx -bench=BenchmarkDeterministicGate -benchmem -count=5`

Latency at a fixed rate of 10 requests per second, counted from the moment when each was due (1,000 requests each, same machine):

| Request | Database | p50 | p95 | p99 | p99.9 |
| :--- | :--- | ---: | ---: | ---: | ---: |
| Write, target on loopback | SQLite | 30.6 ms | 38.9 ms | 49.4 ms | 78.4 ms |
| | PostgreSQL 14 | 13.6 ms | 15.9 ms | 19.1 ms | 52.6 ms |
| Write, target with TLS 10 ms away | SQLite | 63.1 ms | 71.5 ms | 81.1 ms | 97.7 ms |
| | PostgreSQL 14 | 46.6 ms | 50.3 ms | 53.7 ms | 76.6 ms |
| Read, target with TLS 10 ms away | SQLite | 34.6 ms | 35.9 ms | 38.0 ms | 43.5 ms |
| The same read in `keep_alive_reads` | SQLite | 11.9 ms | 12.8 ms | 13.1 ms | 15.5 ms |

PostgreSQL ran on the same machine with its default settings, which on macOS do not wait for the cache of the drive, so the two databases do not promise the same here. The distance is simulated. To repeat: `go test ./internal/server -run xxx -bench=BenchmarkGateLatency -benchtime=1000x`, with `-v` for histograms and `SEIGO_TEST_PG_DSN` for PostgreSQL
