//! 敏感字符串包装（自 SiteClaw infra/src/secret.rs 移植的最小自包含版本）：
//! `Drop` 时逐字节 volatile 清零堆内存，含 spare capacity。
//!
//! 与 SiteClaw 版差异：去掉 serde/trim 构造等宿主侧设施，仅保留掩码层所需的
//! new / expose_str / Debug / Drop。清零原语语义完全一致（write_volatile +
//! SeqCst fence，防编译器省略与弱序硬件重排）。

use std::fmt;

/// 敏感字符串：包装明文凭据，`Drop` 时 volatile 清零堆内存。
///
/// - 不实现 `Clone`：防止凭据经克隆产生不受控的明文副本，破坏"单点持有、drop 清零"保证；
/// - `Debug` 输出固定掩码，永不暴露明文；
/// - [`SecretString::expose_str`] 仅在"最后一刻"使用明文时调用。
pub struct SecretString(String);

impl SecretString {
    /// 由明文 `String` 构造（move，不产生额外拷贝）。
    pub fn new(s: String) -> Self {
        Self(s)
    }

    /// 暴露明文借用：仅在"最后一刻"使用时调用。
    pub fn expose_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(***)")
    }
}

/// 就地 volatile 清零 `[ptr, ptr + len)` 字节，并插入硬件内存屏障。
///
/// 可覆盖 `Vec`/`String` 的 spare capacity（`len..capacity`），避免历史截断或
/// `with_capacity` 后未填满时，明文残留在已分配但 `len` 之外的内存区域。
///
/// # Safety
/// 调用方须保证 `[ptr, ptr + len)` 是一段合法、对齐、可写的字节缓冲，
/// 且 `len` 不超过该分配的实际容量。
unsafe fn zero_volatile_raw(ptr: *mut u8, len: usize) {
    debug_assert!(len <= isize::MAX as usize, "len overflows isize");
    for i in 0..len {
        // SAFETY: 见函数级 SAFETY 约定；write_volatile 阻止编译器以"写入值无人读"
        // 为由省略该写入，确保明文字节被 0 覆写。
        unsafe { std::ptr::write_volatile(ptr.add(i), 0) };
    }
    // 硬件内存屏障：保证上述清零写入不会被 CPU 重排到缓冲释放之后。
    // `fence` 在弱序架构（ARM/AArch64 等）emit 硬件屏障；`compiler_fence` 仅阻止
    // 编译器重排，不足以保证弱序硬件上的可见性顺序。
    std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // 取出内部缓冲并按 capacity 全量 volatile 清零，随后释放（内容已清零）。
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        let cap = bytes.capacity();
        // SAFETY:
        // 1. bytes 持有 cap 字节的合法堆分配；as_mut_ptr() 返回该分配的起始可写指针。
        // 2. cap 不超过实际分配容量（Vec::capacity() 契约保证）。
        // 3. spare capacity 区域虽为 MaybeUninit<u8>，但属于已分配的堆内存，
        //    写入 0 不会产生未定义行为（只修改已知分配的内存内容）。
        unsafe { zero_volatile_raw(bytes.as_mut_ptr(), cap) };
        // bytes 退出作用域：释放已清零的堆内存。
    }
}

/// 清零原语单测：清零后缓冲全为 0（含 spare capacity 语义由 Drop 路径覆盖）
#[cfg(test)]
mod tests {
    #[test]
    fn zero_volatile_covers_len() {
        let mut v = vec![0x41u8; 8];
        unsafe { super::zero_volatile_raw(v.as_mut_ptr(), v.len()) };
        assert!(v.iter().all(|&b| b == 0));
    }
}
