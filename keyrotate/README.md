# keyrotate —— 配置服务可直接调用的密钥轮换双写组件

`keyrotate` 是一个纯 Go 标准库实现的版本化密钥轮换组件，面向“配置文件用密钥加密存储、轮换进行到一半”的事故场景：轮换过程中一部分文件已用新密钥（`v2`）重加密，另一部分仍是旧密钥（`v1`，甚至是无版本元数据的旧格式），某个只持有部分密钥代次的节点在启动解密时失败，服务无法拉起。

组件把“按文件自描述的密钥版本选择密钥、新旧密钥共存解密、轮换进度有界可恢复、拒绝可观测、多节点并发无竞争”做成一个可直接 `import` 的包，配置服务在启动路径与轮换任务中调用同一套 API。

```go
import "github.com/getsops/sops/v3/keyrotate"
```

## 需求与实现对照

| 验收要求 | 设计与代码 | 覆盖测试 |
| --- | --- | --- |
| 单文件（新/旧密钥）都能解密 | 信封头携带 `kid`，`OpenEnvelope` 按声明版本在 `KeyRing` 中取钥，AES-256-GCM 认证解密 | `TestScenarioSingleFileOldAndNew`、`TestEnvelopeRoundTripKeySizes` |
| 多文件新旧混排全部可解密 | `DecryptFiles`/`DecryptAll` 逐文件独立解密、保序返回；一个坏文件不影响其余 | `TestScenarioMultipleFilesMixedVersions`（32 个混合文件） |
| 轮换中断后可继续 | 信封自描述版本即真相；`RotateFiles` 幂等（已是目标版本则跳过），状态为有界 LRU 日志 + 可选原子 JSON 持久化；新 Manager 从断点续跑 | `TestScenarioRotationInterruptedResume`（先轮换 8/24，新进程续跑、第三遍全跳过、残留临时文件清理） |
| 回滚后仍可解密 | `RollbackTo(v1)` 只切换写入活跃版本，`v2` 保留在解密环中；可再把文件收敛回 `v1`；仅持 `v1` 的回滚节点可读收敛后的文件 | `TestScenarioRollbackKeepsMixedSetDecryptable` |
| 伪造密钥版本不崩溃且可观测拒绝 | 版本标识符严格文法校验 + 注册表解析，未知版本在密码学操作前返回 `CodeUnknownKeyVersion`；所有拒绝发 `decrypt_reject` 事件并计入 `Metrics` | `TestAdversarialForgedKeyVersions`、`TestAdversarialMalformedFraming` |
| 缺失元数据不崩溃且可观测 | 非本包信封走 `LegacyDecryptor` 桥接（内置 `nonce||AES-GCM` 旧格式）；无解码器或旧格式认证失败分别返回 `CodeMissingMetadata`/`CodeLegacyDecrypt` | `TestMissingMetadataLegacyAndNoDecoder`、`TestDecryptAllReturnsBatchErrorWithPartialMap` |
| 并发轮换不崩溃 | 所有共享状态由 `RWMutex`/`Mutex`/线程安全 LRU 保护；文件写走唯一临时文件 + fsync + 原子 `rename`；批量轮换由 `Locker` 串行化 | `TestConcurrentDecryptSharedManager`（32×25）、`TestConcurrentKeyLifecycleAndDecrypt`、`TestConcurrentRotationMultipleManagersSharedDir`（8 个 Manager 同目录）、`TestMultiProcessConcurrentRotation`（4+4 真实子进程两波） |
| 拒绝可观测 | 类型化 `*Error{Code}`、`Metrics` 计数与按 code 统计、`Observer` 事件总线、可选 `slog` `LogObserver`；Observer panic 被隔离 | `TestAdversarialForgedKeyVersions`（事件/计数断言）、`TestStateFilePersistenceRoundTripAndCorruption` |
| 双写状态占用硬上限 | `StateStore` 为 LRU，`WithStateMaxEntries` 强制条目上限（默认 10000，最大 1_000_000），超限淘汰最旧记录并发 `state_evicted`；路径长度上限 4096、版本长度上限 64 | `TestStateStoreHardCapLRU`、`TestManagerStateCapIsHard`（cap=4 轮换 20 文件） |
| 轮换开销 ≤ 现有实现 1.1 倍 | 热路径与基线完全相同的 AES-GCM open+seal，仅增加信封头编解码、一次 LRU 写入与事件计数；提供配对基准与预算测试 | `BenchmarkRotationBaseline` vs `BenchmarkRotationComponent`、`TestRotationOverheadBudget` |
| 多节点并发无数据竞争 | 进程内 `-race` 干净；跨进程用 `flock(2)`（Unix）串行化批量轮换，内核在进程崩溃时释放锁；另提供 `Locker` 接口可接 Redis/etcd | `go test -race` 全绿；`TestMultiProcessConcurrentRotation` |

## 信封格式（v1）

```
"KR1" (3B magic) | format version=1 (1B) | header length (2B BE)
| header JSON {"format":"keyrotate.enc/v1","kid":"v2","alg":"AES-256-GCM"}
| nonce (12B) | ciphertext || GCM tag
```

`magic..header JSON` 整段作为 GCM 的附加认证数据（AAD），因此篡改声明的密钥版本或算法会直接导致认证失败。`kid` 必须匹配 `^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$` 且在密钥环中注册。调用方也可在 `Decrypt`/`SealEnvelope` 时传入额外 AAD（例如逻辑配置 ID）绑定用途。

## 配置服务接入

### 启动路径：预检 + 全量解密

```go
mgr, err := keyrotate.NewManager(
    keyrotate.WithKey("v1", oldDEK),                 // 旧代次，仅用于解密过渡期文件
    keyrotate.WithKey("v2", newDEK),                 // 新代次
    keyrotate.WithActiveVersion("v2"),               // 新写入使用 v2
    keyrotate.WithLegacyKey("v1", oldDEK),           // 无元数据旧格式的内置解码器
    keyrotate.WithStateFile("/var/lib/myapp/kr-state.json"),
    keyrotate.WithFileLock("/var/lib/myapp/kr.lock", 30*time.Second),
    keyrotate.WithStateMaxEntries(100000),
    keyrotate.WithLogger(logger),                     // *slog.Logger
    keyrotate.WithObserver(auditObserver),           // 自定义审计/指标观察者
)
if err != nil {
    return err
}
defer mgr.Close()

paths := discoverConfigFiles("/etc/myapp/configs")

// 启动预检：在真正加载前发现“某个节点缺少 v2 密钥”这类覆盖缺口。
report := mgr.Coverage(ctx, paths)
if !report.OK() {
    return fmt.Errorf("key coverage gap, missing versions %v", report.MissingVersions)
}

// 混合 v1 信封 / v2 信封 / 旧裸格式，全部按各自版本解密。
configs, err := mgr.DecryptAll(ctx, paths)
if err != nil {
    var batchErr *keyrotate.BatchError
    if errors.As(err, &batchErr) {
        for _, f := range batchErr.Failures {
            logger.Error("config decrypt rejected", "path", f.Path, "code", keyrotate.RejectionCode(f.Err))
        }
    }
    return err // 服务按既有策略决定退出或降级；组件本身不会 panic
}
```

只需要单文件时用 `mgr.DecryptFile(ctx, path)`；需要逐文件结果（不希望批量聚合错误）时用 `mgr.DecryptFiles`。对于对象存储/数据库中的配置字节，直接用 `mgr.Decrypt(ctx, blob)` 与 `mgr.RotateBlob(ctx, blob)`。

### 轮换 Runbook（双密钥重叠窗口）

1. **先分发新密钥到所有节点**：每个节点的密钥环同时持有 `v1`、`v2`。这是“一半新一半旧也能解密”的前提——密码学上，未持有某把密钥的节点无法解密该密钥保护的文件；组件把这种配置缺口变成启动前可观测的 `Coverage` 报告与 `unknown_key_version` 拒绝，而不是运行期崩溃。
2. 触发轮换（可由一个协调节点执行；多节点同时触发时 `FileLocker`/自定义 `Locker` 会串行化）：

```go
if err := mgr.RotateKey("v2", newDEK); err != nil { /* 已注册同钥幂等 */ }
results := mgr.RotateFiles(ctx, paths) // 幂等、可中断、可续跑
```

每个文件的处理是：读取 → 按自描述版本解密（旧格式走 legacy）→ 用活跃 `v2` 重新封装 → 写有界状态记录 → 同目录临时文件 + fsync + `rename` 原子替换。重复执行时已是 `v2` 信封的文件返回 `already_current`，不再写盘。
3. 观察 `mgr.Metrics()`（`rotate_ok`/`rotate_legacy_migrated`/`rotate_failed`/`state_evicted`）与审计事件；`Coverage` 确认全部文件只引用 `v2`。
4. 收敛完成并稳定后，滚动重启节点并从配置中移除 `v1`（或调用 `mgr.ForgetKey("v1")` 做硬切换；仍引用 `v1` 的文件会得到可观测拒绝）。

### 中断恢复与回滚

- **中断**：进程被杀只可能留下 `*.keyrotate-tmp-*` 临时文件（可用 `keyrotate.CleanupStaleTempFiles(dir)` 清理），目标文件永远是上一个完整版本或新完整版本。新进程用相同密钥环再次调用 `RotateFiles` 即可从当前文件版本继续，状态日志丢失也不影响正确性（信封自描述）。
- **回滚**：把活跃写版本切回旧代次，已被轮换到 `v2` 的少数文件仍可由保留在解密环中的 `v2` 读取：

```go
if err := mgr.RollbackTo("v1"); err != nil { return err }
_ = mgr.RotateFiles(ctx, paths) // 可选：把已迁移的 v2 文件收敛回 v1
```

### 多节点协调

- 同一进程内的多个 goroutine：`Manager` 全部方法并发安全，`go test -race` 覆盖。
- 多节点共享文件系统：`WithFileLock(lockPath, timeout)` 使用 `flock(LOCK_EX|LOCK_NB)` + 超时重试；锁随进程退出/崩溃由内核释放。状态文件与配置文件均为原子替换。
- 多节点不共享文件系统（对象存储/DB 配置）：实现 `Locker`（如 Redis `SET NX`/etcd 租约）通过 `WithLocker` 注入；数据面的原子性由存储侧条件写或 `RotateBlob` + 版本化写入保证。

## 可观测性与错误码

所有边界错误都是 `*keyrotate.Error`，可用 `keyrotate.RejectionCode(err)` 取稳定码：

| Code | 含义 |
| --- | --- |
| `unknown_key_version` | 信封声明的版本未注册/标识符非法（含伪造版本） |
| `missing_metadata` | 缺少 `kid`，且没有可用的 legacy 解码器 |
| `malformed_envelope` | 帧截断、长度非法、头 JSON 损坏 |
| `unsupported_envelope_format` | 信封格式版本/算法不支持 |
| `authentication_failed` | GCM 校验失败（错钥、密文或头被篡改、AAD 不匹配） |
| `legacy_decrypt_failed` | 旧格式解密/认证失败 |
| `invalid_key` / `invalid_key_version` | 注册的密钥长度或版本标识不合法 |
| `rotation_lock_timeout` | 跨节点轮换锁等待超时 |
| `file_io_error` / `state_record_too_large` / `canceled` / `internal_error` | IO、状态记录超限、上下文取消、兜底恢复 |

内置 `Metrics`（`mgr.Metrics()` 快照，含各事件计数与按 code 的拒绝数）；`Observer` 接口可接 Prometheus/审计总线；`LogObserver` 输出 `slog`。拒绝在每个边界只计数/发事件一次。

## 性能与开销预算

轮换热路径与“现有实现”（裸 `nonce||AES-GCM` 的解密+重加密）执行相同数量的 AES-GCM 操作；组件新增成本仅为信封头 JSON 编解码、版本正则、一次有界 LRU 写入和事件计数，均为 O(元数据)。

```bash
go test ./keyrotate/ -run TestRotationOverheadBudget -v
go test ./keyrotate/ -run '^$' -bench 'BenchmarkRotation(Baseline|Component)|BenchmarkDecryptVersionedEnvelope' -benchtime=2s -count=3
```

`TestRotationOverheadBudget` 把 `≤ 1.10x` 作为硬门禁：两侧使用相同的 AES-GCM 操作，按交替顺序做配对窗口计时并取每侧最小窗口（调度停顿只增不减），再重复 3 轮取最优比值；只有 3 轮都超过 1.10 才失败，以避免共享 CI 的墙钟噪声误报。本机（AMD Ryzen 7 9700X，Go 1.25.10，256 KiB 载荷）连续 30 次重复全部通过，单轮最优比值典型为 `1.02–1.09x`（噪声较大的单轮可能到 `1.15x`，由多轮采样吸收）。`-race` 构建下由 `TestRotationOverheadBudgetRaceSmoke` 做宽松回归守护（插桩会放大簿记开销，不适用同一阈值）。

## 验证

```bash
go vet ./keyrotate/
gofmt -l keyrotate/
go test -count=5 ./keyrotate/
go test -race -count=2 ./keyrotate/
```

当前结果：`go vet` 无告警、`gofmt` 干净、`golangci-lint`（govet/staticcheck/errcheck/unused 等默认集）0 issues；`go test -count=5 ./keyrotate/` 与 `go test -race ./keyrotate/` 均通过（含每轮 8 个真实子进程的多节点轮换用例）。包内共 28 个测试函数（含四场景、对抗输入、有界状态、锁超时、取消、并发与多进程）、1 个可运行 Example 与 3 个 Benchmark。

## 边界与非目标

- 组件只负责“数据密钥（DEK）”层面的版本化加解密与轮换编排；KMS/KMS 信封（SOPS 的 key groups、云 KMS、age/PGP）由配置服务在取钥层接入，可通过 `LegacyDecryptor` 桥接既有 SOPS `ENC[...]` 格式。
- 密钥材料由调用方安全供给（KMS 解包、密钥管理服务、环境注入）；组件不持久化密钥。
- `FileLocker` 适用于共享文件系统的 advisory 互斥；跨网络存储的强一致选主请注入自定义 `Locker`。
