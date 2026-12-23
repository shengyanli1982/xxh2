package xxh2

import (
	"bytes"
	"encoding"
	"encoding/binary"
	"hash"
	"io"
	"math/bits"
)

// round32 XXH32 核心轮：acc += lane*prime32_2，左旋 13 位（rol13，与 XXH64
// 的 rol31 不同），再乘 prime32_1。热路径必须保持内联友好（TestInlining 守卫）。
func round32(acc, lane uint32) uint32 {
	acc += lane * prime32_2
	acc = bits.RotateLeft32(acc, 13)
	return acc * prime32_1
}

// avalanche32 XXH32 终局雪崩：h ^= h>>15、h *= prime32_2、h ^= h>>13、
// h *= prime32_3、h ^= h>>16（移位/乘法序列与 XXH64 不同）。
func avalanche32(h uint32) uint32 {
	h ^= h >> 15
	h *= prime32_2
	h ^= h >> 13
	h *= prime32_3
	h ^= h >> 16
	return h
}

// finalizeTail32 处理尾部 4B/1B 两段并以 avalanche32 收尾；入参 b 为 stripe
// 循环消费后的剩余字节，len(b)<16。XXH32 无 8B 尾部段：4B 段 rol17(h+lane*
// prime32_3)*prime32_4，1B 段 rol11(h+b*prime32_5)*prime32_1（与 XXH64 的
// 8B→4B→1B 三段不同）。sum32 与流式 Digest32.Sum32 共享本 helper。
// 读取一律 binary.LittleEndian 常量下标，旋转一律 bits.RotateLeft32，禁止
// unsafe 直读；循环条件本身即 BCE 提示。
func finalizeTail32(h uint32, b []byte) uint32 {
	for len(b) >= 4 { // 尾部 4B 段
		h += binary.LittleEndian.Uint32(b[:4]) * prime32_3
		h = bits.RotateLeft32(h, 17) * prime32_4
		b = b[4:]
	}
	for len(b) > 0 { // 尾部 1B 段
		h += uint32(b[0]) * prime32_5
		h = bits.RotateLeft32(h, 11) * prime32_1
		b = b[1:]
	}
	return avalanche32(h)
}

// sum32 XXH32 一次性内核，以官方 spec v0.2.0 XXH32 节为基准：n≥16 走 4-lane
// stripe 循环（块长 16B、lane 4B×4）+ rol1/rol7/rol12/rol18 收敛——无 mergeRound
// 阶段（XXH64 收敛后逐个 mergeRound64，XXH32 无此步骤）；n<16 短路径用单累加器
// h=seed+prime32_5；加长度仅低 32 位 h += uint32(n)（n 为 int，uint32 转换即
// 截断，与官方 C 实现的 (U32)len 一致）；尾部委托 finalizeTail32。
// 纪律：stripe 循环内累加器 v1..v4 局部化；stripe 循环是预留的汇编替换点
// （当前无汇编）；全程零堆分配、不写输入、无 panic 路径。
func sum32(b []byte, seed uint32) uint32 {
	n := len(b)
	var h uint32
	if n >= 16 {
		v1 := seed + prime32_1 + prime32_2
		v2 := seed + prime32_2
		v3 := seed
		v4 := seed - prime32_1
		for len(b) >= 16 { // stripe 循环：每 16B 对 v1..v4 各做一次 round32
			v1 = round32(v1, binary.LittleEndian.Uint32(b[0:4:len(b)]))
			v2 = round32(v2, binary.LittleEndian.Uint32(b[4:8:len(b)]))
			v3 = round32(v3, binary.LittleEndian.Uint32(b[8:12:len(b)]))
			v4 = round32(v4, binary.LittleEndian.Uint32(b[12:16:len(b)]))
			b = b[16:len(b):len(b)]
		}
		h = bits.RotateLeft32(v1, 1) + bits.RotateLeft32(v2, 7) +
			bits.RotateLeft32(v3, 12) + bits.RotateLeft32(v4, 18)
	} else {
		h = seed + prime32_5 // 短路径：单累加器
	}
	h += uint32(n) // 加长度：仅低 32 位（官方 spec 规定，int→uint32 转换即截断）
	return finalizeTail32(h, b)
}

// —— Digest32 流式状态与序列化：对称镜像 xxh64.go 的 Digest64，参数差异为
// 块长 16、lane 4B×4、收敛无 mergeRound、加长度仅低 32 位、尾部 4B→1B、
// avalanche32。序列化 magic32 与哨兵错误（ErrSnapshotMagic/ErrSnapshotLength/
// ErrBufferCount）复用 xxh64.go 中的定义，禁止重定义——

// Digest32 快照布局常量（固定小端，命名风格对照 xxh64.go 的
// snapshotFixedLen64=49/snapshotMaxN64=31）：
// magic(5) + total u64(8) + v1..v4 u32(4×4) + n u32(4) = 固定头 33B，
// 尾部为 mem[:n] 原始字节；无校验和。
const (
	snapshotFixedLen32 = len(magic32) + 8 + 4*4 + 4 // 固定头长度 = 33
	snapshotMaxN32     = 15                         // n 值域上界（块长 16 - 1）
)

// MaxSnapshotLen32 是 Digest32 快照（MarshalBinary 输出）的最大字节长度
// （固定头 33 + 尾部至多 15），供调用方预分配缓冲或规划定长存储；快照
// 格式版本随 magic 头冻结，该值为稳定契约。
const MaxSnapshotLen32 = 48

// Digest32 是 XXH32 的流式计算状态。total 为唯一 u64 字段、置首作 32 位平台
// 对齐保险（spec 规定 totalLen 在 32 位平台仍为 64 位）；全部字段为数值、无
// 指针（GC noscan，约 48B）。零值不可用（包文档警告一）：必须经 New32/
// New32WithSeed 构造，或对零值调用 Reset/ResetWithSeed，或经 UnmarshalBinary
// 合法快照恢复后再 Write；直接对零值 Write 产生静默错误结果（不 panic、不
// 报错）。写方法（Write/WriteString/Reset/ResetWithSeed/UnmarshalBinary）非并
// 发安全；只读方法（Sum/Sum32/Size/BlockSize/MarshalBinary）不改状态，同一
// Digest 多 goroutine 并发调用安全（包文档警告二）。库内不加 mutex、不用
// sync.Pool。
type Digest32 struct {
	total          uint64   // 总输入长度（唯一 u64 字段，置首：32 位对齐保险）
	v1, v2, v3, v4 uint32   // 4 累加器
	mem            [16]byte // 部分块缓冲（定长数组：noscan、不逃逸）
	n              int      // mem 已用字节数（值域 0..15）
}

// New32 创建 seed=0 的 XXH32 流式哈希实例。
func New32() *Digest32 { return New32WithSeed(0) }

// New32WithSeed 创建指定 seed 的 XXH32 流式哈希实例。
func New32WithSeed(seed uint32) *Digest32 {
	d := new(Digest32)
	d.ResetWithSeed(seed) // 初始态统一由此设置
	return d
}

// Write 将 p 追加进哈希状态，恒返回 (len(p), nil)（hash.Hash 契约：Write 永不
// 返回错误）。四步分块（与 Digest64.Write 对称，块长 16）：① 新数据不足填满
// 一块时只进缓冲；② 有旧残块时先补满消费一块；③ 剩余 ≥ 块长时 stripe 循环
// 直接消费不拷贝；④ 尾部不足一块缓冲入 mem。任意切分序列的结果与一次性计算
// 一致（property/fuzz 测试守卫）。
func (d *Digest32) Write(p []byte) (int, error) {
	n := len(p)
	d.total += uint64(n)
	if n < 16-d.n { // ① 新数据不足填块：只进缓冲（d.n&15 掩码恒等：d.n∈0..15，
		// 值域收窄帮助编译器消除 d.mem[d.n:] 边界检查；d.n += n 不用 copy 返回值
		// ——分支条件保证目的容量 16-d.n ≥ n 必为满拷贝，语义等价，且加法不依赖
		// memmove 返回值、可先行发射）
		copy(d.mem[d.n&(len(d.mem)-1):], p)
		d.n += n
		return n, nil
	}
	if d.n > 0 { // ② 有旧残块：先补满消费一块（mem 定长数组 + 常量下标，免边界检查）
		k := copy(d.mem[d.n&(len(d.mem)-1):], p) // 掩码同①
		d.v1 = round32(d.v1, binary.LittleEndian.Uint32(d.mem[0:4]))
		d.v2 = round32(d.v2, binary.LittleEndian.Uint32(d.mem[4:8]))
		d.v3 = round32(d.v3, binary.LittleEndian.Uint32(d.mem[8:12]))
		d.v4 = round32(d.v4, binary.LittleEndian.Uint32(d.mem[12:16]))
		p = p[k:]
		d.n = 0
	}
	if len(p) >= 16 { // ③ 剩余 ≥ 块长：stripe 直接消费不拷贝，循环整体内联于
		// Write（免调用开销）：进循环前 v1..v4 提升为局部变量驻留寄存器（累加器
		// 局部化）、循环后一次写回 d；三索引重切片 p[lo:hi:len(p)] 使子切片长度
		// 恒为常量，BCE 免除不依赖 prove 传播）
		v1, v2, v3, v4 := d.v1, d.v2, d.v3, d.v4
		for len(p) >= 16 {
			v1 = round32(v1, binary.LittleEndian.Uint32(p[0:4:len(p)]))
			v2 = round32(v2, binary.LittleEndian.Uint32(p[4:8:len(p)]))
			v3 = round32(v3, binary.LittleEndian.Uint32(p[8:12:len(p)]))
			v4 = round32(v4, binary.LittleEndian.Uint32(p[12:16:len(p)]))
			p = p[16:len(p):len(p)]
		}
		d.v1, d.v2, d.v3, d.v4 = v1, v2, v3, v4
	}
	d.n = copy(d.mem[:], p) // ④ 尾部 < 块：缓冲入 mem
	return n, nil
}

// WriteString 将 s 追加进哈希状态，恒返回 (len(s), nil)。输入经 strBytes 零拷贝
// 只读视图（见 str.go）；不接收内层 Write 返回值以节省内联预算（返回值必然为
// len(s) 与 nil；TestInlining 守卫）。
func (d *Digest32) WriteString(s string) (int, error) {
	d.Write(strBytes(s))
	return len(s), nil
}

// Sum32 返回已写入全部数据的 XXH32 哈希值（32 位）。在 ~48B 的栈副本上收敛、
// 不就地修改 d，因此重复调用幂等，调用后仍可继续 Write。total<16 时 v3 仍为
// 初始 seed（ResetWithSeed 置 v3=seed，total 单调递增保证该关系恒成立）；
// 收敛 rol1+rol7+rol12+rol18 后无 mergeRound（与 XXH64 不同）；尾部处理与
// 一次性内核共享 finalizeTail32。
func (d *Digest32) Sum32() uint32 {
	c := *d // 值副本（~48B 栈拷贝），禁止就地修改 d
	var h uint32
	if c.total >= 16 {
		h = bits.RotateLeft32(c.v1, 1) + bits.RotateLeft32(c.v2, 7) +
			bits.RotateLeft32(c.v3, 12) + bits.RotateLeft32(c.v4, 18)
	} else {
		h = c.v3 + prime32_5 // total<16 时 v3 仍为初始 seed
	}
	h += uint32(c.total) // 加长度：仅低 32 位（官方 spec 规定；c.total 为 u64，uint32 转换即截断）
	return finalizeTail32(h, c.mem[:c.n])
}

// Sum 将当前哈希值按 canonical 大端序追加 4 字节到 b 并返回结果切片，不改
// 状态。自身零分配；b 容量不足引发的 append 增长属调用方分配。
func (d *Digest32) Sum(b []byte) []byte {
	return binary.BigEndian.AppendUint32(b, d.Sum32())
}

// Size 返回哈希输出字节数（恒 4，hash.Hash 契约）。
func (d *Digest32) Size() int { return 4 }

// BlockSize 返回真实 stripe 块长（恒 16）。返回真实值而非 1，调用方可据此做
// 块对齐优化。
func (d *Digest32) BlockSize() int { return 16 }

// Reset 将实例重置回 seed=0 初始态（等价 ResetWithSeed(0)），支持复用。
func (d *Digest32) Reset() { d.ResetWithSeed(0) }

// ResetWithSeed 将实例重置回指定 seed 的初始态：v1=seed+prime32_1+prime32_2、
// v2=seed+prime32_2、v3=seed、v4=seed-prime32_1，total=0、n=0。
// mem 无需清零：finalize 只读 mem[:n]。
func (d *Digest32) ResetWithSeed(seed uint32) {
	d.v1 = seed + prime32_1 + prime32_2
	d.v2 = seed + prime32_2
	d.v3 = seed
	d.v4 = seed - prime32_1
	d.total = 0
	d.n = 0
}

// MarshalBinary 返回当前状态的只读快照（固定小端，跨 GOARCH 恢复一致）：
// magic32(5B) + total u64 LE(8B) + v1..v4 u32 LE(16B) + n u32 LE(4B) + mem[:n]；
// 无校验和。不改状态（只读方法，并发安全）；返回新分配 []byte（单次分配，
// 非热路径）；error 恒 nil（无失败分支）。
func (d *Digest32) MarshalBinary() ([]byte, error) {
	buf := make([]byte, 0, snapshotFixedLen32+d.n)
	buf = append(buf, magic32[:]...)
	buf = binary.LittleEndian.AppendUint64(buf, d.total)
	buf = binary.LittleEndian.AppendUint32(buf, d.v1)
	buf = binary.LittleEndian.AppendUint32(buf, d.v2)
	buf = binary.LittleEndian.AppendUint32(buf, d.v3)
	buf = binary.LittleEndian.AppendUint32(buf, d.v4)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(d.n))
	buf = append(buf, d.mem[:d.n]...)
	return buf, nil
}

// UnmarshalBinary 从 MarshalBinary 快照恢复状态（encoding.BinaryUnmarshaler
// 标准契约；哨兵错误复用 xxh64.go 中的定义）。校验顺序（与 Digest64 对称）：
// 固定头长度 → magic（XXH64 快照头在此必然失配）→ n 值域（0..15）→
// 总长 == 33+n；任一不符返回导出哨兵错误（ErrSnapshotMagic/ErrSnapshotLength/
// ErrBufferCount，支持 errors.Is 判别）且不 panic；先全量校验后恢复，失败不
// 污染现有状态。成功即就绪态：零值 Digest32 经合法快照恢复后可直接 Write，
// 等价于「Reset 后 Write 同一序列」。属写方法，并发纪律见包文档警告二。
func (d *Digest32) UnmarshalBinary(b []byte) error {
	if len(b) < snapshotFixedLen32 {
		return ErrSnapshotLength
	}
	if !bytes.Equal(b[:len(magic32)], magic32[:]) {
		return ErrSnapshotMagic
	}
	n := binary.LittleEndian.Uint32(b[29:33])
	if n > snapshotMaxN32 {
		return ErrBufferCount
	}
	if len(b) != snapshotFixedLen32+int(n) {
		return ErrSnapshotLength
	}
	d.total = binary.LittleEndian.Uint64(b[5:13])
	d.v1 = binary.LittleEndian.Uint32(b[13:17])
	d.v2 = binary.LittleEndian.Uint32(b[17:21])
	d.v3 = binary.LittleEndian.Uint32(b[21:25])
	d.v4 = binary.LittleEndian.Uint32(b[25:29])
	d.n = int(n)
	copy(d.mem[:], b[snapshotFixedLen32:]) // 恰为 n 字节（总长已校验）
	return nil
}

// 编译期接口断言：接口是唯一多态出口，热路径禁止经接口调用。io.StringWriter
// 断言文档化零拷贝 WriteString 面（fmt 系列会优先走该接口）。
var _ hash.Hash32 = (*Digest32)(nil)
var _ io.Writer = (*Digest32)(nil)
var _ io.StringWriter = (*Digest32)(nil)
var _ encoding.BinaryMarshaler = (*Digest32)(nil)
var _ encoding.BinaryUnmarshaler = (*Digest32)(nil)
