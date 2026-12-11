# Performance & Benchmarks

All figures below were directly measured on this workspace's test host (`Linux 7.0.0-44-generic x86_64`, `AMD Ryzen 7 7735HS with Radeon Graphics`, `go1.27.2`).

## Observed Benchmark & Load Results

### 1. Concurrent High-Volume Burst (`TestHighVolumeLoadOverflowAndRepeatedRestarts`)

- **Workload**: 8 concurrent producer goroutines submitting 4,000 events into bounded channels -> sharded correlation workers -> normalized 10-table SQLite WAL batched writer (`batch_size=256`, `flush_interval=20ms`, `enable_tamper_digest=true`).
- **Non-race (`go test -count=1 -v -run TestHighVolumeLoadOverflowAndRepeatedRestarts ./modules/core/...`)**:
  - Persisted: `4,000` events (`0` lost)
  - Elapsed: `239.54ms`
  - Sustained SQLite WAL ingestion throughput: `16,699 events/sec`
  - Last DB batch write latency: `9.08ms`
  - Live goroutines: `13`
  - Open file descriptors (`/proc/self/fd`): `8`
  - Heap allocation (`HeapAlloc`): `34.46 MiB`
- **Race detector enabled (`go test -race -count=1`)**:
  - Persisted: `4,000` events (`0` lost)
  - Elapsed: `4.62s` (`865 events/sec`), `dbBatchMs=170.29`, `13` goroutines, `8` FDs, `37.75 MiB` heap.

### 2. Pipeline & Control-Plane Microbenchmarks

- **Core Pipeline (`BenchmarkEnginePipeline-16`, `go test -bench=BenchmarkEnginePipeline -benchmem ./modules/core/...`)**:
  - `9,911 ns/op`, `1,733 B/op`, `13 allocs/op`, `38,929` persisted during the 1s batch window (`0` dropped)
- **Transactional SQLite Configuration Activation (`BenchmarkSQLiteApplyConfiguration-16`, `./modules/configuration/...`)**:
  - `3.43 ms/op` (`3,429,398 ns/op`), `127,222 B/op`, `598 allocs/op` (full SQLite WAL transaction across `monitoring_profiles`, `monitoring_roots`, `operation_policies`, `alert_policies`, `configuration_revisions`, `configuration_state`, `configuration_audit` + IPC apply)
- **Bounded SSE Fan-Out Overhead (`BenchmarkControlPlaneDashboardAndSSEPublish-16`, `./modules/controlplane/...`)**:
  - `21.6 µs/op` (`21,622 ns/op`), `2,435 B/op`, `3 allocs/op` (JSON serialization + non-blocking bounded channel publish; stalled subscribers are disconnected safely)

### 3. CPU & Memory Profile Highlights (`pprof`)

- Bounded negative-miss caching in `Enricher.lookupOrHash` eliminates repeated `os.Stat` syscalls for missing or short-lived executables (reducing `BenchmarkEnginePipeline` allocations from `2,135 B/op, 17 allocs/op` down to `1,837 B/op, 14 allocs/op`).
- Primary CPU consumers under load: clock timestamping (`time.runtimeNow`), SQLite WAL disk commits (`modernc.org/sqlite/lib._sqlite3VdbeExec`), and syscall transitions.
- Primary memory consumers: correlation LRU entries (`CorrelationEngine.putLocked`) and SQLite prepared-statement driver bindings.

### 4. Unmeasured Target-OS Metrics

Native kernel callback latencies (eBPF ringbuf roundtrip, Windows `FswPreOperation`/`FswPostOperation` DPC latency, macOS `AUTH` deadline latency) depend on target OS hardware/drivers and were not executed in this unprivileged Linux sandbox.
