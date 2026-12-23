package xxh2

import (
	"bytes"
	"encoding"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"math/bits"
)

// round64 XXH64 核心轮：acc += lane*prime64_2，左旋 31 位，再乘 prime64_1。
// 热路径必须保持内联友好（TestInlining 守卫）。
func round64(acc, lane uint64) uint64 {
	acc += lane * prime64_2
	acc = bits.RotateLeft64(acc, 31)
	return acc * prime64_1
}

// mergeRound64 XXH64 收敛合并轮：acc ^= round64(0, val)，随后 acc*prime64_1 +
// prime64_4。XXH32 的收敛阶段无此步骤。
func mergeRound64(acc, val uint64) uint64 {
	acc ^= round64(0, val)
	return acc*prime64_1 + prime64_4
}

// avalanche64 XXH64 终局雪崩：h ^= h>>33、h *= prime64_2、h ^= h>>29、
// h *= prime64_3、h ^= h>>32，使输出位充分混合。
func avalanche64(h uint64) uint64 {
	h ^= h >> 33
	h *= prime64_2
	h ^= h >> 29
	h *= prime64_3
	h ^= h >> 32
	return h
}

// finalizeTail64 处理尾部 8B/4B/1B 三段并以 avalanche64 收尾；入参 b 为 stripe
// 循环消费后的剩余字节，len(b)<32。流式 Digest64.Sum64 专用（每次收敛仅调用一次，
// 处于热循环之外，开销可忽略）；一次性内核 sum64 为短输入免调用开销，将同样的
// 尾部三段内联进本体——两处逻辑语义逐条一致，修改必须同步（逐位一致性由
// golden/property/fuzz 测试裁判）。
// 读取一律 binary.LittleEndian 常量下标，旋转一律 bits.RotateLeft64，禁止 unsafe
// 直读；循环条件本身即 BCE 提示。
func finalizeTail64(h uint64, b []byte) uint64 {
	for len(b) >= 8 { // 尾部 8B 段
		h ^= round64(0, binary.LittleEndian.Uint64(b[:8]))
		h = bits.RotateLeft64(h, 27)*prime64_1 + prime64_4
		b = b[8:]
	}
	if len(b) >= 4 { // 尾部 4B 段
		h ^= uint64(binary.LittleEndian.Uint32(b[:4])) * prime64_1
		h = bits.RotateLeft64(h, 23)*prime64_2 + prime64_3
		b = b[4:]
	}
	for len(b) > 0 { // 尾部 1B 段
		h ^= uint64(b[0]) * prime64_5
		h = bits.RotateLeft64(h, 11) * prime64_1
		b = b[1:]
	}
	return avalanche64(h)
}

// sum64 XXH64 一次性内核，以官方 spec v0.2.0 XXH64 节为基准：n≥32 走 4-lane
// stripe 循环，rol1/rol7/rol12/rol18 收敛后逐个 mergeRound64；n<32 短路径用单
// 累加器 h=seed+prime64_5；加长度为全长 u64（XXH32 仅加低 32 位，此处不同）；
// 尾部三段直接内联，语义与 finalizeTail64 逐条一致，修改必须同步。
// 纪律：stripe 循环内累加器 v1..v4 局部化；stripe 循环是预留的汇编替换点
// （当前无汇编）；全程零堆分配、不写输入、无 panic 路径。
func sum64(b []byte, seed uint64) uint64 {
	n := len(b)
	var h uint64
	if n >= 32 {
		v1 := seed + prime64_1 + prime64_2
		v2 := seed + prime64_2
		v3 := seed
		v4 := seed - prime64_1
		for len(b) >= 32 { // stripe 循环：每 32B 对 v1..v4 各做一次 round64
			// 三索引重切片：子切片长度恒为常量，边界检查消除（BCE）不依赖
			// 编译器 prove 传播。
			v1 = round64(v1, binary.LittleEndian.Uint64(b[0:8:len(b)]))
			v2 = round64(v2, binary.LittleEndian.Uint64(b[8:16:len(b)]))
			v3 = round64(v3, binary.LittleEndian.Uint64(b[16:24:len(b)]))
			v4 = round64(v4, binary.LittleEndian.Uint64(b[24:32:len(b)]))
			b = b[32:len(b):len(b)]
		}
		h = bits.RotateLeft64(v1, 1) + bits.RotateLeft64(v2, 7) +
			bits.RotateLeft64(v3, 12) + bits.RotateLeft64(v4, 18)
		h = mergeRound64(h, v1)
		h = mergeRound64(h, v2)
		h = mergeRound64(h, v3)
		h = mergeRound64(h, v4)
	} else {
		h = seed + prime64_5 // 短路径：单累加器
	}
	h += uint64(n) // 加长度：全长 u64（官方 spec 规定）
	// 尾部三段内联（与 finalizeTail64 语义逐条一致，修改必须同步；len(b)<32）
	for len(b) >= 8 { // 尾部 8B 段
		h ^= round64(0, binary.LittleEndian.Uint64(b[:8]))
		h = bits.RotateLeft64(h, 27)*prime64_1 + prime64_4
		b = b[8:]
	}
	if len(b) >= 4 { // 尾部 4B 段
		h ^= uint64(binary.LittleEndian.Uint32(b[:4])) * prime64_1
		h = bits.RotateLeft64(h, 23)*prime64_2 + prime64_3
		b = b[4:]
	}
	for len(b) > 0 { // 尾部 1B 段
		h ^= uint64(b[0]) * prime64_5
		h = bits.RotateLeft64(h, 11) * prime64_1
		b = b[1:]
	}
	return avalanche64(h)
}

// —— 快照序列化常量与错误（xxh32.go 直接引用，禁止重定义）——

// 快照 magic 头常量：magic 头 = 算法标识 + 格式版本字节。字节值自定义，
// 与其他 xxHash 库的快照格式互不兼容，避免跨库反序列化混淆。
const (
	magicV1   byte   = 0x01   // 快照格式版本字节（版本 1）
	algoXXH64 string = "XH64" // XXH64 算法标识（magic 头前 4 字节）
	algoXXH32 string = "XH32" // XXH32 算法标识（magic 头前 4 字节）
)

// 完整 magic 头 = 算法标识 + 版本字节。Go 常量数组不可下标访问，故以 var 初始
// 化器从上列常量派生（杜绝字面量两处漂移）；全库只读，任何代码不得修改。
var (
	magic64 = [5]byte{algoXXH64[0], algoXXH64[1], algoXXH64[2], algoXXH64[3], magicV1}
	magic32 = [5]byte{algoXXH32[0], algoXXH32[1], algoXXH32[2], algoXXH32[3], magicV1}
)

// Digest64 快照布局常量（固定小端）：magic(5) + total u64(8) + v1..v4 u64(4×8)
// + n u32(4) = 固定头 49B，尾部为 mem[:n] 原始字节；无校验和。
const (
	snapshotFixedLen64 = len(magic64) + 8 + 4*8 + 4 // 固定头长度 = 49
	snapshotMaxN64     = 31                         // n 值域上界（块长 32 - 1）
)

// MaxSnapshotLen64 是 Digest64 快照（MarshalBinary 输出）的最大字节长度
// （固定头 49 + 尾部至多 31），供调用方预分配缓冲或规划定长存储；快照
// 格式版本随 magic 头冻结，该值为稳定契约。
const MaxSnapshotLen64 = 80

// UnmarshalBinary 校验哨兵错误（导出）：Digest32/Digest64 的 UnmarshalBinary
// 是全库唯一 error 返回路径，失败时返回以下哨兵之一，调用方以 errors.Is 精确
// 判别失败原因（三类失配互斥：非本库对应算法的快照 / 长度不符 / 缓冲计数
// 越域）。校验失败不 panic、不污染现有状态；错误文本为英文。
var (
	// ErrSnapshotMagic 表示快照 magic 头失配：数据不是本库对应算法的快照
	// ——算法标识或格式版本字节错误（含跨算法误用与其他库的快照）。
	ErrSnapshotMagic = errors.New("xxh2: invalid snapshot magic")
	// ErrSnapshotLength 表示快照长度不符：短于固定头（空数据/截断）或总长
	// 与声明的尾部字节数不一致（尾部缺失或有多余字节）。
	ErrSnapshotLength = errors.New("xxh2: invalid snapshot length")
	// ErrBufferCount 表示快照缓冲计数字段 n 越出值域（XXH32 为 0..15、
	// XXH64 为 0..31），即快照数据损坏。
	ErrBufferCount = errors.New("xxh2: buffer count out of range")
)

// Digest64 是 XXH64 的流式计算状态。字段布局上 u64 字段前置作 32 位平台对齐
// 保险；全部字段为数值、无指针（GC noscan，约 80B）。零值不可用（包文档警告一）：
// 必须经 New64/New64WithSeed 构造，或对零值调用 Reset/ResetWithSeed，或经
// UnmarshalBinary 合法快照恢复后再 Write。写方法（Write/WriteString/Reset/
// ResetWithSeed/UnmarshalBinary）非并发安全；只读方法（Sum/Sum64/Size/BlockSize/
// MarshalBinary）不改状态，多 goroutine 并发调用安全（包文档警告二）。库内不加
// mutex、不用 sync.Pool。
type Digest64 struct {
	v1, v2, v3, v4 uint64   // 4 累加器
	total          uint64   // 总输入长度（u64 字段前置：32 位对齐保险）
	mem            [32]byte // 部分块缓冲（定长数组：noscan、不逃逸）
	n              int      // mem 已用字节数（值域 0..31）
}

// New64 创建 seed=0 的 XXH64 流式哈希实例。
func New64() *Digest64 { return New64WithSeed(0) }

// New64WithSeed 创建指定 seed 的 XXH64 流式哈希实例。
func New64WithSeed(seed uint64) *Digest64 {
	d := new(Digest64)
	d.ResetWithSeed(seed) // 初始态统一由此设置
	return d
}

// Write 将 p 追加进哈希状态，恒返回 (len(p), nil)（hash.Hash 契约：Write 永不
// 返回错误）。四步分块：① 新数据不足填满一块时只进缓冲；② 有旧残块时先补满
// 消费一块；③ 剩余 ≥ 块长时 stripe 循环直接消费不拷贝；④ 尾部不足一块缓冲
// 入 mem。任意切分序列的结果与一次性计算一致（property/fuzz 测试守卫）。
func (d *Digest64) Write(p []byte) (int, error) {
	n := len(p)
	d.total += uint64(n)
	if n < 32-d.n { // ① 新数据不足填块：只进缓冲（d.n&31 掩码恒等：d.n∈0..31，
		// 值域收窄帮助编译器消除 d.mem[d.n:] 边界检查；d.n += n 不用 copy 返回值
		// ——分支条件保证目的容量 32-d.n ≥ n 必为满拷贝，语义等价，且加法不依赖
		// memmove 返回值、可先行发射）
		copy(d.mem[d.n&(len(d.mem)-1):], p)
		d.n += n
		return n, nil
	}
	if d.n > 0 { // ② 有旧残块：先补满消费一块（mem 定长数组 + 常量下标，免边界检查）
		k := copy(d.mem[d.n&(len(d.mem)-1):], p) // 掩码同①
		d.v1 = round64(d.v1, binary.LittleEndian.Uint64(d.mem[0:8]))
		d.v2 = round64(d.v2, binary.LittleEndian.Uint64(d.mem[8:16]))
		d.v3 = round64(d.v3, binary.LittleEndian.Uint64(d.mem[16:24]))
		d.v4 = round64(d.v4, binary.LittleEndian.Uint64(d.mem[24:32]))
		p = p[k:]
		d.n = 0
	}
	if len(p) >= 32 { // ③ 剩余 ≥ 块长：stripe 直接消费不拷贝，循环整体内联于
		// Write（免调用开销）：进循环前 v1..v4 提升为局部变量驻留寄存器（累加器
		// 局部化）、循环后一次写回 d；三索引重切片 p[lo:hi:len(p)] 使子切片长度
		// 恒为常量，BCE 免除不依赖 prove 传播）
		v1, v2, v3, v4 := d.v1, d.v2, d.v3, d.v4
		for len(p) >= 32 {
			v1 = round64(v1, binary.LittleEndian.Uint64(p[0:8:len(p)]))
			v2 = round64(v2, binary.LittleEndian.Uint64(p[8:16:len(p)]))
			v3 = round64(v3, binary.LittleEndian.Uint64(p[16:24:len(p)]))
			v4 = round64(v4, binary.LittleEndian.Uint64(p[24:32:len(p)]))
			p = p[32:len(p):len(p)]
		}
		d.v1, d.v2, d.v3, d.v4 = v1, v2, v3, v4
	}
	d.n = copy(d.mem[:], p) // ④ 尾部 < 块：缓冲入 mem
	return n, nil
}

// WriteString 将 s 追加进哈希状态，恒返回 (len(s), nil)。输入经 strBytes 零拷贝
// 只读视图（见 str.go）；不接收内层 Write 返回值以节省内联预算（返回值必然为
// len(s) 与 nil；TestInlining 守卫）。
func (d *Digest64) WriteString(s string) (int, error) {
	d.Write(strBytes(s))
	return len(s), nil
}

// Sum64 返回已写入全部数据的 XXH64 哈希值（64 位）。在 ~80B 的栈副本上收敛、
// 不就地修改 d，因此重复调用幂等，调用后仍可继续 Write。total<32 时 v3 仍为
// 初始 seed（ResetWithSeed 置 v3=seed，total 单调递增保证该关系恒成立）；尾部
// 处理与一次性内核共享 finalizeTail64。
func (d *Digest64) Sum64() uint64 {
	c := *d // 值副本（~80B 栈拷贝），禁止就地修改 d
	var h uint64
	if c.total >= 32 {
		h = bits.RotateLeft64(c.v1, 1) + bits.RotateLeft64(c.v2, 7) +
			bits.RotateLeft64(c.v3, 12) + bits.RotateLeft64(c.v4, 18)
		h = mergeRound64(h, c.v1)
		h = mergeRound64(h, c.v2)
		h = mergeRound64(h, c.v3)
		h = mergeRound64(h, c.v4)
	} else {
		h = c.v3 + prime64_5 // total<32 时 v3 仍为初始 seed
	}
	h += c.total                          // 加长度：全长 u64（官方 spec 规定，与 sum64 一致）
	return finalizeTail64(h, c.mem[:c.n]) // 只消费缓冲已用部分
}

// Sum 将当前哈希值按 canonical 大端序追加 8 字节到 b 并返回结果切片，不改
// 状态。自身零分配；b 容量不足引发的 append 增长属调用方分配。
func (d *Digest64) Sum(b []byte) []byte {
	return binary.BigEndian.AppendUint64(b, d.Sum64())
}

// Size 返回哈希输出字节数（恒 8，hash.Hash 契约）。
func (d *Digest64) Size() int { return 8 }

// BlockSize 返回真实 stripe 块长（恒 32）。返回真实值而非 1，调用方可据此做
// 块对齐优化。
func (d *Digest64) BlockSize() int { return 32 }

// Reset 将实例重置回 seed=0 初始态（等价 ResetWithSeed(0)），支持复用。
func (d *Digest64) Reset() { d.ResetWithSeed(0) }

// ResetWithSeed 将实例重置回指定 seed 的初始态：v1=seed+prime64_1+prime64_2、
// v2=seed+prime64_2、v3=seed、v4=seed-prime64_1，total=0、n=0。
// mem 无需清零：finalize 只读 mem[:n]。
func (d *Digest64) ResetWithSeed(seed uint64) {
	d.v1 = seed + prime64_1 + prime64_2
	d.v2 = seed + prime64_2
	d.v3 = seed
	d.v4 = seed - prime64_1
	d.total = 0
	d.n = 0
}

// MarshalBinary 返回当前状态的只读快照（固定小端，跨 GOARCH 恢复一致）：
// magic64(5B) + total u64 LE(8B) + v1..v4 u64 LE(32B) + n u32 LE(4B) + mem[:n]；
// 无校验和。不改状态（只读方法，并发安全）；返回新分配 []byte（单次分配，
// 非热路径）；error 恒 nil（无失败分支）。
func (d *Digest64) MarshalBinary() ([]byte, error) {
	buf := make([]byte, 0, snapshotFixedLen64+d.n)
	buf = append(buf, magic64[:]...)
	buf = binary.LittleEndian.AppendUint64(buf, d.total)
	buf = binary.LittleEndian.AppendUint64(buf, d.v1)
	buf = binary.LittleEndian.AppendUint64(buf, d.v2)
	buf = binary.LittleEndian.AppendUint64(buf, d.v3)
	buf = binary.LittleEndian.AppendUint64(buf, d.v4)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(d.n))
	buf = append(buf, d.mem[:d.n]...)
	return buf, nil
}

// UnmarshalBinary 从 MarshalBinary 快照恢复状态（encoding.BinaryUnmarshaler
// 标准契约）。校验顺序：固定头长度 → magic（XXH32 快照头在此必然失配）→
// n 值域（0..31）→ 总长 == 49+n；任一不符返回导出哨兵错误（ErrSnapshotMagic/
// ErrSnapshotLength/ErrBufferCount，支持 errors.Is 判别）且不 panic；先全量
// 校验后恢复，失败不污染现有状态。成功即就绪态：零值 Digest64 经合法快照
// 恢复后可直接 Write，等价于「Reset 后 Write 同一序列」。属写方法，并发纪律
// 见包文档警告二。
func (d *Digest64) UnmarshalBinary(b []byte) error {
	if len(b) < snapshotFixedLen64 {
		return ErrSnapshotLength
	}
	if !bytes.Equal(b[:len(magic64)], magic64[:]) {
		return ErrSnapshotMagic
	}
	n := binary.LittleEndian.Uint32(b[45:49])
	if n > snapshotMaxN64 {
		return ErrBufferCount
	}
	if len(b) != snapshotFixedLen64+int(n) {
		return ErrSnapshotLength
	}
	d.total = binary.LittleEndian.Uint64(b[5:13])
	d.v1 = binary.LittleEndian.Uint64(b[13:21])
	d.v2 = binary.LittleEndian.Uint64(b[21:29])
	d.v3 = binary.LittleEndian.Uint64(b[29:37])
	d.v4 = binary.LittleEndian.Uint64(b[37:45])
	d.n = int(n)
	copy(d.mem[:], b[snapshotFixedLen64:]) // 恰为 n 字节（总长已校验）
	return nil
}

// 编译期接口断言：接口是唯一多态出口，热路径禁止经接口调用。io.StringWriter
// 断言文档化零拷贝 WriteString 面（fmt 系列会优先走该接口）。
var _ hash.Hash64 = (*Digest64)(nil)
var _ io.Writer = (*Digest64)(nil)
var _ io.StringWriter = (*Digest64)(nil)
var _ encoding.BinaryMarshaler = (*Digest64)(nil)
var _ encoding.BinaryUnmarshaler = (*Digest64)(nil)
