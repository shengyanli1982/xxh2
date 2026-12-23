package xxh2

import (
	"strconv"
	"testing"
)

// 基准纪律：一律 b.Loop 写法（go1.24+ 引入），禁止旧式 b.N 写法混用；setup 置于
// 循环外——b.Loop 首次调用重置计时器，setup 不计入测量（go doc testing.B.Loop）；
// 循环体内参数/结果自动保活防 DCE，禁止手写 sink；计时循环体内禁止任何 testify
// 断言（断言开销与分配会污染 allocs/op、ns/op）。
//
// 流式档口径：Digest 于 setup 构造（b.Loop 外）——构造是否逃逸由调用方决定，
// 不计入循环测量；热路径方法（Reset/Write）本身零分配，-benchmem 下全档
// 0 B/op、0 allocs/op 为 CI 门禁判据。

// benchSizes 长度档（输入分层）：0 至 10MB，覆盖短输入、stripe 边界与典型大块。
var benchSizes = []int{0, 4, 16, 32, 100, 256, 1024, 4096, 1 << 20, 10 << 20}

// benchMaxSize 最大长度档（10MB），共享输入缓冲长度。
const benchMaxSize = 10 << 20

// benchSeed seed 档基准的代表性 seed（任意非零值；无类型常量同时适配
// uint64/uint32 形参）。
const benchSeed = 42

// sizeName 长度档 → 子基准名（如 BenchmarkSum64/4KB）。
func sizeName(n int) string {
	switch {
	case n >= 1<<20:
		return strconv.Itoa(n>>20) + "MB"
	case n >= 1024:
		return strconv.Itoa(n>>10) + "KB"
	default:
		return strconv.Itoa(n) + "B"
	}
}

// BenchmarkSum64 XXH64 一次性路径。输入缓冲由 fillTestBuffer 生成器构造
// （golden_test.go，与官方 C 参考实现同源）。
func BenchmarkSum64(b *testing.B) {
	buf := fillTestBuffer(benchMaxSize)
	for _, size := range benchSizes {
		data := buf[:size]
		b.Run(sizeName(size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				Sum64(data)
			}
		})
	}
}

// BenchmarkSum32 XXH32 一次性路径。
func BenchmarkSum32(b *testing.B) {
	buf := fillTestBuffer(benchMaxSize)
	for _, size := range benchSizes {
		data := buf[:size]
		b.Run(sizeName(size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				Sum32(data)
			}
		})
	}
}

// BenchmarkSum64Seed XXH64 一次性 seed 路径。
func BenchmarkSum64Seed(b *testing.B) {
	buf := fillTestBuffer(benchMaxSize)
	for _, size := range benchSizes {
		data := buf[:size]
		b.Run(sizeName(size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				Sum64Seed(data, benchSeed)
			}
		})
	}
}

// BenchmarkSum32Seed XXH32 一次性 seed 路径。
func BenchmarkSum32Seed(b *testing.B) {
	buf := fillTestBuffer(benchMaxSize)
	for _, size := range benchSizes {
		data := buf[:size]
		b.Run(sizeName(size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				Sum32Seed(data, benchSeed)
			}
		})
	}
}

// BenchmarkSum64String XXH64 String 零拷贝路径。string 转换属 setup（b.Loop 外，
// 不计入测量）；闭包内禁止 []byte(s) 回转（测量失真）。
func BenchmarkSum64String(b *testing.B) {
	buf := fillTestBuffer(benchMaxSize)
	for _, size := range benchSizes {
		s := string(buf[:size])
		b.Run(sizeName(size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				Sum64String(s)
			}
		})
	}
}

// BenchmarkSum32String XXH32 String 零拷贝路径。
func BenchmarkSum32String(b *testing.B) {
	buf := fillTestBuffer(benchMaxSize)
	for _, size := range benchSizes {
		s := string(buf[:size])
		b.Run(sizeName(size), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				Sum32String(s)
			}
		})
	}
}

// BenchmarkDigest64Write XXH64 流式路径。循环体 d.Reset(); d.Write(data)；
// Digest 于 setup 构造（b.Loop 外，不计入循环测量）。
func BenchmarkDigest64Write(b *testing.B) {
	buf := fillTestBuffer(benchMaxSize)
	for _, size := range benchSizes {
		data := buf[:size]
		b.Run(sizeName(size), func(b *testing.B) {
			d := New64()
			b.ReportAllocs()
			for b.Loop() {
				d.Reset()
				d.Write(data)
			}
		})
	}
}

// BenchmarkDigest32Write XXH32 流式路径（与 Digest64 侧对称）。
func BenchmarkDigest32Write(b *testing.B) {
	buf := fillTestBuffer(benchMaxSize)
	for _, size := range benchSizes {
		data := buf[:size]
		b.Run(sizeName(size), func(b *testing.B) {
			d := New32()
			b.ReportAllocs()
			for b.Loop() {
				d.Reset()
				d.Write(data)
			}
		})
	}
}
