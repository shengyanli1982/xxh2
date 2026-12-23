// Package xxh2 提供 XXH32 与 XXH64 极速非加密哈希算法的纯 Go 实现，
// 输出与 Cyan4973/xxHash 参考实现（spec v0.2.0）逐位一致；运行时零第三方依赖。
//
// 警告一（零值）：零值 Digest32/Digest64 不可用——必须先经 New32/New64/New32WithSeed/
// New64WithSeed 构造，或对零值调用 Reset/ResetWithSeed，或经 UnmarshalBinary 合法快照
// 恢复就绪后再 Write。直接对零值 Write 产生静默错误结果（不 panic、不报错）。
//
// 警告二（并发）：Digest 写方法（Write/WriteString/Reset/ResetWithSeed/UnmarshalBinary）
// 非并发安全——同一 Digest 禁止多 goroutine 并发调用写方法、或写方法与任何方法并发；
// 只读方法（Sum/Sum32/Sum64/Size/BlockSize/MarshalBinary）不改状态，同一 Digest 多
// goroutine 并发调用只读方法安全。需要写并发时由调用方加锁或每 goroutine 独立 Digest。
// 库内禁止加 mutex。
//
// 警告三（非加密）：xxHash 为非加密哈希，禁止用于密码存储、签名、防篡改等对抗性场景；
// 抗碰撞攻击能力为零。
//
// 错误值约定：全库唯一 error 返回路径是 Digest32/Digest64 的 UnmarshalBinary
// （无效快照校验），失败返回导出哨兵错误 ErrSnapshotMagic/ErrSnapshotLength/
// ErrBufferCount 之一，可用 errors.Is 精确判别；其余方法的 error 恒为 nil——
// Write/WriteString 恒返回 (len, nil)（hash 契约），MarshalBinary 恒返回
// (快照, nil)。
//
// 调用方注意事项：哈希输出域包含 0（0 是合法输出值），禁止把 0 当作「空/
// 已释放」哨兵使用。
package xxh2

// Sum64 计算 b 的 XXH64 哈希值（seed=0）；等价于 Sum64Seed(b, 0)。
func Sum64(b []byte) uint64 { return Sum64Seed(b, 0) }

// Sum64Seed 以指定 seed 计算 b 的 XXH64 哈希值。
func Sum64Seed(b []byte, seed uint64) uint64 { return sum64(b, seed) }

// Sum32 计算 b 的 XXH32 哈希值（seed=0）；等价于 Sum32Seed(b, 0)。
func Sum32(b []byte) uint32 { return Sum32Seed(b, 0) }

// Sum32Seed 以指定 seed 计算 b 的 XXH32 哈希值。
func Sum32Seed(b []byte, seed uint32) uint32 { return sum32(b, seed) }

// Sum64String 计算 s 的 XXH64 哈希值（seed=0）；等价于 Sum64Seed([]byte(s), 0)，
// 但经 strBytes 零拷贝只读视图转发内核，无 string→[]byte 转换分配。
// 必须保持可内联（TestInlining 守卫）。
func Sum64String(s string) uint64 { return Sum64Seed(strBytes(s), 0) }

// Sum64StringSeed 以指定 seed 计算 s 的 XXH64 哈希值；经 strBytes 零拷贝只读
// 视图，等价于 Sum64Seed([]byte(s), seed)。
func Sum64StringSeed(s string, seed uint64) uint64 { return Sum64Seed(strBytes(s), seed) }

// Sum32String 计算 s 的 XXH32 哈希值（seed=0）；等价于 Sum32Seed([]byte(s), 0)，
// 但经 strBytes 零拷贝只读视图转发内核，无 string→[]byte 转换分配。
// 必须保持可内联（TestInlining 守卫）。
func Sum32String(s string) uint32 { return Sum32Seed(strBytes(s), 0) }

// Sum32StringSeed 以指定 seed 计算 s 的 XXH32 哈希值；经 strBytes 零拷贝只读
// 视图，等价于 Sum32Seed([]byte(s), seed)。
func Sum32StringSeed(s string, seed uint32) uint32 { return Sum32Seed(strBytes(s), seed) }
