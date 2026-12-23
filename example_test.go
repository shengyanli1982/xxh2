package xxh2_test

import (
	"errors"
	"fmt"

	"github.com/shengyanli1982/xxh2"
)

// ExampleSum64 演示一次性 XXH64 哈希：无需构造状态对象，对 []byte 直接求值。
// 首行为空输入结果，与官方 sanity 向量一致（seed=0、len=0）。
func ExampleSum64() {
	fmt.Printf("%016x\n", xxh2.Sum64(nil))
	fmt.Printf("%016x\n", xxh2.Sum64([]byte("xxh2")))
	// Output:
	// ef46db3751d8e999
	// 1fb77e29ff48777f
}

// ExampleSum32 演示一次性 XXH32 哈希。
// 首行为空输入结果，与官方 sanity 向量一致（seed=0、len=0）。
func ExampleSum32() {
	fmt.Printf("%08x\n", xxh2.Sum32(nil))
	fmt.Printf("%08x\n", xxh2.Sum32([]byte("xxh2")))
	// Output:
	// 02cc5d05
	// 68fef453
}

// ExampleSum32StringSeed 演示 String 零拷贝版本 + 自定义 seed：直接对 string 求值，
// 无 string→[]byte 转换分配；结果与同 seed 的 []byte 版本逐位一致。
func ExampleSum32StringSeed() {
	fmt.Printf("%08x\n", xxh2.Sum32StringSeed("xxh2", 42))
	fmt.Printf("%08x\n", xxh2.Sum32Seed([]byte("xxh2"), 42))
	// Output:
	// 548384eb
	// 548384eb
}

// ExampleNew64 演示流式（增量）哈希：New64 构造就绪实例 → 多次 Write → Sum64。
// 任意切分序列与一次性计算结果逐位一致；Sum64 不改状态，其后仍可继续 Write。
func ExampleNew64() {
	d := xxh2.New64()
	d.Write([]byte("xx"))
	d.Write([]byte("h2"))
	fmt.Printf("%016x\n", d.Sum64())
	// 与一次性调用输出完全一致
	fmt.Printf("%016x\n", xxh2.Sum64([]byte("xxh2")))
	// Output:
	// 1fb77e29ff48777f
	// 1fb77e29ff48777f
}

// ExampleNew32WithSeed 演示流式 + 自定义 seed：New32WithSeed 构造 → WriteString →
// Sum32。WriteString 与 Write 语义一致（零拷贝只读视图）。
func ExampleNew32WithSeed() {
	d := xxh2.New32WithSeed(0x9E3779B1)
	d.WriteString("xxh2")
	fmt.Printf("%08x\n", d.Sum32())
	// Output:
	// 95e31772
}

// ExampleDigest64_MarshalBinary 演示状态序列化 round-trip：计算中途经 MarshalBinary
// 导出只读快照，再经 UnmarshalBinary 恢复到新实例（实例经合法快照恢复后即就绪，
// 可直接 Write，详见包文档），续写结果与不中断计算逐位一致。
func ExampleDigest64_MarshalBinary() {
	// 不中断参照：连续写入前缀与后缀
	full := xxh2.New64()
	full.Write([]byte("Hello, "))
	full.Write([]byte("xxh2"))

	// 中途快照：写入前缀后导出状态（MarshalBinary 为只读方法，error 恒 nil）
	src := xxh2.New64()
	src.Write([]byte("Hello, "))
	snapshot, err := src.MarshalBinary()
	if err != nil {
		panic(err)
	}

	// 恢复到实例：UnmarshalBinary 成功后即就绪（无效快照会返回 error，全库唯一
	// error 返回路径），续写后缀
	var restored xxh2.Digest64
	if err := restored.UnmarshalBinary(snapshot); err != nil {
		panic(err)
	}
	restored.Write([]byte("xxh2"))

	fmt.Printf("%016x\n", restored.Sum64())
	fmt.Printf("%016x\n", full.Sum64())
	// Output:
	// 06dcc97c5c54cded
	// 06dcc97c5c54cded
}

// ExampleDigest64_UnmarshalBinary 演示无效快照的错误判别：UnmarshalBinary 是
// 全库唯一 error 返回路径，失败返回导出哨兵错误，用 errors.Is 精确区分失败
// 原因（ErrSnapshotLength=长度不符；ErrSnapshotMagic=magic 头失配，如外来
// 数据；ErrBufferCount=缓冲计数字段越域）。校验失败不污染现有状态。
func ExampleDigest64_UnmarshalBinary() {
	var d xxh2.Digest64

	// 截断数据：短于固定头（49B）→ ErrSnapshotLength
	err := d.UnmarshalBinary([]byte("truncated"))
	fmt.Println("length:", errors.Is(err, xxh2.ErrSnapshotLength))

	// 49B 全零数据：长度通过前置校验、magic 头失配 → ErrSnapshotMagic
	err = d.UnmarshalBinary(make([]byte, 49))
	fmt.Println("magic:", errors.Is(err, xxh2.ErrSnapshotMagic))

	// 非法恢复不污染状态：实例仍是零值，经 Reset 后即可正常使用
	d.Reset()
	d.Write([]byte("xxh2"))
	fmt.Printf("%016x\n", d.Sum64())
	// Output:
	// length: true
	// magic: true
	// 1fb77e29ff48777f
}
