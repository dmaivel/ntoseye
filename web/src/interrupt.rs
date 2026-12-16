//! Ctrl+C while a command runs. The page cannot call into the module until
//! the command returns, so it raises a flag in memory it shares with the
//! worker, and ntoseye asks the worker for it wherever it checks for an
//! interrupt (`Target::interrupted`).

use ntoseye::nt::target::set_interrupt_source;

#[link(wasm_import_module = "ntoseye_host")]
unsafe extern "C" {
    /// 1 when Ctrl+C was pressed since the last call, else 0.
    fn interrupt_requested() -> u32;
}

/// Have ntoseye ask the page for Ctrl+C.
pub fn install() {
    // Installed by the first open; later ones find it there.
    let _ = set_interrupt_source(requested);
}

fn requested() -> bool {
    // SAFETY: an import that only returns a number.
    unsafe { interrupt_requested() != 0 }
}
