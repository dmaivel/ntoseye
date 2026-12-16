//! This process, as the host names it.

/// The process's id, which temporary names carry so two processes writing
/// the same directory do not collide. WASI has no process ids
/// (`std::process::id` panics there), and a module is the only process its
/// sandbox has, so it is 0.
pub fn process_id() -> u32 {
    #[cfg(target_os = "wasi")]
    {
        0
    }
    #[cfg(not(target_os = "wasi"))]
    {
        std::process::id()
    }
}
