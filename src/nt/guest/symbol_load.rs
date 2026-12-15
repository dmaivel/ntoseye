//! Loading module symbols: discovery plans, acquisition and indexing
//! workers, per-module status, and the load report.

use super::pdb_recovery::{WantedPdb, recover_pdbs};
use super::{
    Guest, ModuleInfo, ModuleSymbolDiagnostic, ModuleSymbolLoadReport, PdbRecovery, ProcessInfo,
    SessionSpace,
};
use crate::arch::Arch;
use crate::{
    backend::phys::PhysMem,
    base::{
        error::Result, memory::AddressSpace, memory::MemoryOps, notice::Notice, output, types::*,
    },
    nt::pe::{ModuleExportInfo, read_pe_exports, read_pe_image},
    nt::symbols::{
        DownloadJob, ModuleSymbolDiscovery, ModuleSymbolLoad, ModuleSymbolSource,
        ModuleSymbolStatus, SymbolIndexDiagnostic, SymbolStore, download::download_jobs_parallel,
        pdb_from_memory_enabled,
    },
};
use indicatif::{ProgressBar, ProgressStyle};
use rayon::prelude::*;
use std::collections::HashSet;
use std::sync::Arc;

impl ModuleSymbolLoadReport {
    fn new(total: usize) -> Self {
        Self {
            total,
            ..Self::default()
        }
    }

    fn record_status(&mut self, status: &ModuleSymbolStatus) {
        match status {
            ModuleSymbolStatus::Loaded => {
                self.loaded += 1;
            }
            ModuleSymbolStatus::MissingDebugInfo => {
                self.no_pdb += 1;
            }
            ModuleSymbolStatus::Skipped => {
                self.skipped += 1;
            }
            ModuleSymbolStatus::Failed(_) => {
                self.failed += 1;
            }
            ModuleSymbolStatus::Fetching => {
                self.fetching += 1;
            }
        }
    }

    fn record_diagnostics(&mut self, module: &str, diagnostics: Vec<SymbolIndexDiagnostic>) {
        const REPORT_DIAGNOSTIC_LIMIT: usize = 64;
        self.diagnostic_count += diagnostics.len();
        let remaining = REPORT_DIAGNOSTIC_LIMIT.saturating_sub(self.diagnostics.len());
        self.diagnostics
            .extend(diagnostics.into_iter().take(remaining).map(|diagnostic| {
                ModuleSymbolDiagnostic {
                    module: module.to_string(),
                    phase: diagnostic.phase,
                    compiland: diagnostic.compiland,
                    message: diagnostic.message,
                }
            }));
    }

    pub fn failed_count(&self) -> usize {
        self.failed
    }

    /// Fold in a follow-up pass over modules already counted in `total`.
    fn absorb(&mut self, other: Self) {
        self.loaded += other.loaded;
        self.unloaded += other.unloaded;
        self.no_pdb += other.no_pdb;
        self.skipped += other.skipped;
        self.failed += other.failed;
        self.fetching += other.fetching;
        self.diagnostic_count += other.diagnostic_count;
        self.diagnostics.extend(other.diagnostics);
    }
}

/// What symbol discovery found for a batch of modules, before any file or
/// network work (see [`Guest::plan_module_symbol_loads`]).
#[derive(Default)]
struct ModuleSymbolPlan {
    /// PDB already on disk; only indexing remains.
    ready: Vec<ModuleSymbolLoad>,
    /// PDB identity known; the file must be acquired.
    downloads: Vec<ModuleSymbolLoad>,
    /// No PDB identity in memory; the image must be fetched to learn it,
    /// then treated as `downloads`.
    image_jobs: Vec<ImageLoad>,
}

/// A module whose PDB identity guest memory does not give (no CodeView
/// record, or its pages unreadable): its image is fetched to learn it.
struct ImageLoad {
    job: DownloadJob,
    module: ModuleInfo,
    /// The module's named exports, read during planning: its symbols if the
    /// image names no PDB, cannot be fetched, or its PDB cannot be.
    exports: Option<Vec<ModuleExportInfo>>,
}

impl ModuleSymbolPlan {
    fn queue(&mut self, symbols: &SymbolStore, load: ModuleSymbolLoad) {
        if self.is_ready(symbols, &load) {
            self.ready.push(load);
        } else {
            self.downloads.push(load);
        }
    }

    /// Parsed already, or on disk with the right identity: no source to
    /// consult, so it is never a fetch (which the stop render defers).
    fn is_ready(&self, symbols: &SymbolStore, load: &ModuleSymbolLoad) -> bool {
        symbols.has_matching_pdb(&load.job) || load.job.cached_pdb_matches()
    }

    /// Split off everything that needs the network, leaving `ready`.
    fn take_fetches(&mut self) -> Self {
        Self {
            ready: Vec::new(),
            downloads: std::mem::take(&mut self.downloads),
            image_jobs: std::mem::take(&mut self.image_jobs),
        }
    }

    fn absorb(&mut self, other: Self) {
        self.ready.extend(other.ready);
        self.downloads.extend(other.downloads);
        self.image_jobs.extend(other.image_jobs);
    }

    fn needs_fetch(&self) -> bool {
        !self.downloads.is_empty() || !self.image_jobs.is_empty()
    }

    fn len(&self) -> usize {
        self.ready.len() + self.downloads.len() + self.image_jobs.len()
    }

    fn modules(&self) -> impl Iterator<Item = &ModuleInfo> {
        self.ready
            .iter()
            .chain(&self.downloads)
            .map(|load| &load.module)
            .chain(self.image_jobs.iter().map(|image| &image.module))
    }

    fn module_names(&self) -> Vec<String> {
        self.modules().map(|module| module.name.clone()).collect()
    }
}

impl Guest {
    fn apply_module_symbol_status(
        symbols: &SymbolStore,
        report: &mut ModuleSymbolLoadReport,
        dtb: Dtb,
        module: &ModuleInfo,
        status: ModuleSymbolStatus,
    ) {
        symbols.set_module_symbol_status(dtb, module.base_address, status.clone());
        report.record_status(&status);
    }

    fn is_session_space(addr: VirtAddr) -> bool {
        let prefix = addr.0 >> 44;
        prefix == 0xFFFF8
            || prefix == 0xFFFF9
            || prefix == 0xFFFFA
            // Windows 7 and 8.1's fixed session space.
            || (0xFFFF_F900_0000_0000..0xFFFF_F980_0000_0000).contains(&addr.0)
    }

    /// Load symbols for `modules` under `dtb`: discover each module's PDB
    /// identity from guest memory, acquire the PDBs (cache, local stores,
    /// symbol servers), index them. Blocks for the whole of it; the stop
    /// render uses [`Guest::load_module_symbols_or_fetch_later`] instead so a
    /// stack walk through an uncached module never waits on the network.
    pub fn load_module_symbols(
        phys: &Arc<PhysMem>,
        symbols: &SymbolStore,
        modules: Vec<ModuleInfo>,
        dtb: Dtb,
        session_space: SessionSpace,
        arch: Arch,
        recovery: PdbRecovery,
    ) -> Result<ModuleSymbolLoadReport> {
        let mut report = ModuleSymbolLoadReport::new(modules.len());
        let plan = Self::plan_module_symbol_loads(
            phys,
            symbols,
            modules,
            dtb,
            &session_space,
            arch,
            recovery,
            &mut report,
        );
        let stale_identities =
            Self::complete_module_symbol_loads(symbols, plan, dtb, &mut report, false);

        // Modules whose remembered PDB no longer resolves: forget the record
        // and rediscover them from the target.
        if !stale_identities.is_empty() {
            for module in &stale_identities {
                symbols.forget_module_identity(module);
            }
            report.absorb(Self::load_module_symbols(
                phys,
                symbols,
                stale_identities,
                dtb,
                session_space,
                arch,
                recovery,
            )?);
        }

        Ok(report)
    }

    /// The stop-render variant of [`Guest::load_module_symbols`]: index what
    /// is already on disk now, and hand anything that needs a download to a
    /// background thread. Frames in a module being fetched render as
    /// `module+offset` until it lands; the store's load generation moves when
    /// it does, so the session re-resolves deferred breakpoints and the next
    /// backtrace shows names. Start and finish are reported through the
    /// store's notices.
    ///
    /// Discovery (guest memory) runs on the caller's thread: a KD-mediated
    /// memory source is only usable from the thread that owns the transport.
    /// A remembered identity that turns out stale is rediscovered once, here,
    /// before anything is handed off.
    pub fn load_module_symbols_or_fetch_later(
        phys: &Arc<PhysMem>,
        symbols: &Arc<SymbolStore>,
        modules: Vec<ModuleInfo>,
        dtb: Dtb,
        arch: Arch,
    ) -> ModuleSymbolLoadReport {
        let mut report = ModuleSymbolLoadReport::new(modules.len());
        let mut plan = Self::plan_module_symbol_loads(
            phys,
            symbols,
            modules,
            dtb,
            &SessionSpace::Load,
            arch,
            PdbRecovery::Automatic,
            &mut report,
        );
        let mut deferred = plan.take_fetches();
        let stale = Self::complete_module_symbol_loads(symbols, plan, dtb, &mut report, false);
        if !stale.is_empty() {
            for module in &stale {
                symbols.forget_module_identity(module);
            }
            let mut replan = Self::plan_module_symbol_loads(
                phys,
                symbols,
                stale,
                dtb,
                &SessionSpace::Load,
                arch,
                PdbRecovery::Automatic,
                &mut report,
            );
            deferred.absorb(replan.take_fetches());
            for module in
                Self::complete_module_symbol_loads(symbols, replan, dtb, &mut report, false)
            {
                Self::apply_module_symbol_status(
                    symbols,
                    &mut report,
                    dtb,
                    &module,
                    ModuleSymbolStatus::Failed(
                        "remembered PDB no longer matches the image".to_string(),
                    ),
                );
            }
        }

        if !deferred.needs_fetch() {
            return report;
        }
        // WASI starts no threads: the fetches run here, before the load
        // returns, and their modules are loaded or failed when it does.
        if cfg!(target_os = "wasi") {
            let stale =
                Self::complete_module_symbol_loads(symbols, deferred, dtb, &mut report, false);
            for module in &stale {
                symbols.forget_module_identity(module);
                Self::apply_module_symbol_status(
                    symbols,
                    &mut report,
                    dtb,
                    module,
                    ModuleSymbolStatus::Failed(
                        "remembered PDB no longer matches the image; run .reload <module>"
                            .to_string(),
                    ),
                );
            }
            return report;
        }
        let names = deferred.module_names();
        let deferred_bases: Vec<_> = deferred
            .modules()
            .map(|module| module.base_address)
            .collect();
        for module in deferred.modules() {
            Self::apply_module_symbol_status(
                symbols,
                &mut report,
                dtb,
                module,
                ModuleSymbolStatus::Fetching,
            );
        }
        symbols.push_notice(Notice::info(format!(
            "fetching symbols for {} in the background; frames there show module+offset \
             until it finishes (lm shows `fetching`)",
            names.join(", ")
        )));

        let store = Arc::clone(symbols);
        let spawned = std::thread::Builder::new()
            .name("ntoseye-symbol-fetch".to_string())
            .spawn(move || {
                let symbols = store;
                let mut report = ModuleSymbolLoadReport::new(deferred.len());
                let stale =
                    Self::complete_module_symbol_loads(&symbols, deferred, dtb, &mut report, true);
                for module in &stale {
                    symbols.forget_module_identity(module);
                    Self::apply_module_symbol_status(
                        &symbols,
                        &mut report,
                        dtb,
                        module,
                        ModuleSymbolStatus::Failed(
                            "remembered PDB no longer matches the image; run .reload <module>"
                                .to_string(),
                        ),
                    );
                }
                symbols.push_notice(Notice::info(format!(
                    "background symbol fetch finished for {}: {} loaded, {} failed",
                    names.join(", "),
                    report.loaded,
                    report.failed + report.no_pdb
                )));
            });
        if let Err(error) = spawned {
            let error = error.to_string();
            report.fetching -= deferred_bases.len();
            for base_address in deferred_bases {
                let status = ModuleSymbolStatus::Failed(error.clone());
                symbols.set_module_symbol_status(dtb, base_address, status.clone());
                report.record_status(&status);
            }
            symbols.push_notice(Notice::warning(format!(
                "could not start background symbol fetch: {error}"
            )));
        }
        report
    }

    /// Discovery half of a symbol load: read each module's debug directory
    /// from guest memory (or its remembered identity) and sort the modules
    /// into loads whose PDB is already on disk, loads that need a download,
    /// and modules whose headers were unreadable so the image itself must be
    /// fetched to learn the PDB identity. Touches guest memory; never the
    /// network.
    fn plan_module_symbol_loads(
        phys: &Arc<PhysMem>,
        symbols: &SymbolStore,
        modules: Vec<ModuleInfo>,
        dtb: Dtb,
        session_space: &SessionSpace,
        arch: Arch,
        recovery: PdbRecovery,
        report: &mut ModuleSymbolLoadReport,
    ) -> ModuleSymbolPlan {
        let mut plan = ModuleSymbolPlan::default();
        // Loads whose PDB no local source has, to rebuild from guest memory
        // in one walk after every module is planned.
        let mut from_memory = Vec::new();

        for module in modules {
            let session = Self::is_session_space(module.base_address);
            if *session_space == SessionSpace::Skip && session {
                Self::apply_module_symbol_status(
                    symbols,
                    report,
                    dtb,
                    &module,
                    ModuleSymbolStatus::Skipped,
                );
                continue;
            }
            // The roots the image may be read through, and the one it is:
            // the first whose view names its PDB, else the first.
            let roots = match session_space {
                SessionSpace::Through(roots) if session => roots.as_slice(),
                _ => std::slice::from_ref(&dtb),
            };
            let mut discovered = None;
            for &root in roots {
                let discovery = symbols.extract_download_job(phys, root, &module, arch);
                let ready = matches!(discovery, Ok(ModuleSymbolDiscovery::Ready { .. }));
                if discovered.is_none() || ready {
                    discovered = Some((root, discovery));
                }
                if ready {
                    break;
                }
            }
            let Some((image_dtb, discovery)) = discovered else {
                continue;
            };

            // A file no source had earlier this session is not asked for
            // again: the same image in the next process would fail the same way.
            let unavailable = |job: &DownloadJob| {
                symbols.unavailable(job).map(|error| {
                    ModuleSymbolStatus::Failed(format!(
                        "{error} (not retried this session; .reload retries)"
                    ))
                })
            };
            match discovery {
                Ok(ModuleSymbolDiscovery::Ready { job, guid, source }) => {
                    let mut load = ModuleSymbolLoad::new(job, guid, source, module, dtb);
                    let ready = plan.is_ready(symbols, &load);
                    if !ready {
                        // The PDB must be fetched or rebuilt, and may not
                        // exist anywhere: read the export table now, while
                        // guest memory is reachable from this thread, as the
                        // fallback symbols for that case.
                        load.exports =
                            Self::read_export_fallback(phys, image_dtb, arch, &load.module);
                    }
                    match unavailable(&load.job).filter(|_| !ready) {
                        Some(status) => {
                            Self::publish_export_fallback(symbols, dtb, &load);
                            Self::apply_module_symbol_status(
                                symbols,
                                report,
                                dtb,
                                &load.module,
                                status,
                            );
                        }
                        None if !ready
                            && pdb_from_memory_enabled()
                            // Rebuilding walks the kernel's file cache, which
                            // a user-mode target does not hold.
                            && !phys.is_user_dump()
                            && !phys.is_user_live()
                            && load.job.recorded_pdb_path().is_some() =>
                        {
                            from_memory.push(load)
                        }
                        None => plan.queue(symbols, load),
                    }
                }
                Ok(ModuleSymbolDiscovery::NeedsImage { image_job }) => {
                    // Memory names no PDB: if the image does not either, or
                    // cannot be fetched, its export table is all there is.
                    let exports = Self::read_export_fallback(phys, image_dtb, arch, &module);
                    match unavailable(&image_job) {
                        Some(status) => {
                            Self::publish_image_export_fallback(
                                symbols,
                                dtb,
                                &module,
                                exports.as_deref(),
                            );
                            Self::apply_module_symbol_status(symbols, report, dtb, &module, status)
                        }
                        None => plan.image_jobs.push(ImageLoad {
                            job: image_job,
                            module,
                            exports,
                        }),
                    }
                }
                Err(_e) if module.time_date_stamp.is_some() => {
                    let tds = module.time_date_stamp.unwrap();
                    match symbols.build_image_download_job(&module.name, tds, module.size) {
                        Ok(image_job) => match unavailable(&image_job) {
                            Some(status) => Self::apply_module_symbol_status(
                                symbols, report, dtb, &module, status,
                            ),
                            // The headers are unreadable, so the exports are too.
                            None => plan.image_jobs.push(ImageLoad {
                                job: image_job,
                                module,
                                exports: None,
                            }),
                        },
                        Err(e) => Self::apply_module_symbol_status(
                            symbols,
                            report,
                            dtb,
                            &module,
                            ModuleSymbolStatus::Failed(e.to_string()),
                        ),
                    }
                }
                Err(e) => {
                    Self::apply_module_symbol_status(
                        symbols,
                        report,
                        dtb,
                        &module,
                        ModuleSymbolStatus::Failed(e.to_string()),
                    );
                }
            }
        }
        if recovery == PdbRecovery::Requested || !phys.reads_through_target() {
            Self::recover_pdbs_from_memory(phys, symbols, arch, &mut from_memory);
        } else {
            for load in &mut from_memory {
                load.memory_recovery = Some(format!(
                    "not tried automatically while guest memory is read through the target; \
                     .reload {} rebuilds it",
                    load.module.short_name
                ));
            }
        }
        for load in from_memory {
            plan.queue(symbols, load);
        }
        plan
    }

    /// Rebuild the PDBs of `loads` that no local source has from the file's
    /// pages still in guest memory, installing them in the symbol cache; a
    /// load that is not rebuilt records why. Only PDBs the image records a
    /// full path for are asked for: Microsoft's own binaries record a bare
    /// file name, and their PDBs come from the symbol server.
    fn recover_pdbs_from_memory(
        phys: &PhysMem,
        symbols: &SymbolStore,
        arch: Arch,
        loads: &mut [ModuleSymbolLoad],
    ) {
        let mut pending: Vec<&mut ModuleSymbolLoad> = Vec::new();
        for load in loads.iter_mut() {
            match load.job.acquire_locally() {
                Ok(true) => {}
                Ok(false) | Err(_) => pending.push(load),
            }
        }
        if pending.is_empty() {
            return;
        }
        let wanted: Vec<WantedPdb<'_>> = pending
            .iter()
            .filter_map(|load| {
                Some(WantedPdb {
                    recorded_path: load.job.recorded_pdb_path()?,
                    identity: load.job.pdb_identity()?,
                })
            })
            .collect();
        let results = recover_pdbs(phys, symbols, arch, &wanted);
        drop(wanted);
        for (load, result) in pending.into_iter().zip(results) {
            let recorded = load.job.recorded_pdb_path().unwrap_or_default().to_string();
            match result.and_then(|bytes| {
                load.job
                    .install_pdb_bytes(&bytes)
                    .map_err(|error| error.to_string())
            }) {
                Ok(()) => symbols.push_notice(Notice::info(format!(
                    "rebuilt {recorded} for {} from guest memory",
                    load.module.name
                ))),
                Err(reason) => load.memory_recovery = Some(reason),
            }
        }
    }

    /// A module's named exports, read from its mapped image's export
    /// directory: the symbol fallback for a PDB no source has. `None` when
    /// the image's pages cannot be read or it exports nothing.
    fn read_export_fallback(
        phys: &Arc<PhysMem>,
        dtb: Dtb,
        arch: Arch,
        module: &ModuleInfo,
    ) -> Option<Vec<ModuleExportInfo>> {
        let reader_phys = Arc::clone(phys);
        // The module's own VA root for both halves, as PDB discovery reads
        // the same image.
        let kernel_dtb = dtb;
        let image = read_pe_image(module.base_address, move |address, buffer| {
            AddressSpace::for_arch(&reader_phys, dtb, kernel_dtb, arch).read_bytes(address, buffer)
        })
        .ok()?;
        let exports = read_pe_exports(&image, module.base_address).ok()?;
        (!exports.exports.is_empty()).then_some(exports.exports)
    }

    /// Index a module's stashed exports when its PDB could not be acquired:
    /// the last-resort symbols, so its frames resolve to
    /// `module!export+offset` rather than `module+offset`.
    fn publish_export_fallback(symbols: &SymbolStore, dtb: Dtb, load: &ModuleSymbolLoad) {
        if let Some(exports) = &load.exports {
            symbols.index_module_exports(dtb, &load.module, load.guid, exports);
        }
    }

    /// [`Self::publish_export_fallback`] for a module no PDB identity is
    /// known for, keyed by its image instead
    /// ([`SymbolStore::image_exports_key`]).
    fn publish_image_export_fallback(
        symbols: &SymbolStore,
        dtb: Dtb,
        module: &ModuleInfo,
        exports: Option<&[ModuleExportInfo]>,
    ) {
        if let Some(exports) = exports {
            let key = SymbolStore::image_exports_key(module);
            symbols.index_module_exports(dtb, module, key, exports);
        }
    }

    /// Whether a background fetch for `module` lost its `Fetching` status,
    /// which every cleanup path removes when the module goes away.
    fn fetch_abandoned(symbols: &SymbolStore, dtb: Dtb, module: &ModuleInfo) -> bool {
        !matches!(
            symbols.module_symbol_status(dtb, module.base_address),
            Some(ModuleSymbolStatus::Fetching)
        )
    }

    /// Acquisition half of a symbol load: download images and PDBs the plan
    /// asked for, then index everything that is on disk. Files and network
    /// only, so it may run off the session thread. Returns the modules whose
    /// remembered identity no longer resolves; the caller decides whether to
    /// rediscover them (needs guest memory) or give up.
    fn complete_module_symbol_loads(
        symbols: &SymbolStore,
        plan: ModuleSymbolPlan,
        dtb: Dtb,
        report: &mut ModuleSymbolLoadReport,
        background: bool,
    ) -> Vec<ModuleInfo> {
        let ModuleSymbolPlan {
            mut ready,
            mut downloads,
            image_jobs,
        } = plan;

        let image_results = download_jobs_parallel(
            image_jobs.iter().map(|image| image.job.clone()).collect(),
            background,
        );
        for (image, result) in image_jobs.into_iter().zip(image_results) {
            let ImageLoad {
                job: image_job,
                module,
                exports,
            } = image;
            if background && Self::fetch_abandoned(symbols, dtb, &module) {
                continue;
            }
            match result {
                Ok(_) => match symbols.extract_download_job_from_image_file(&image_job.path) {
                    Ok(Some((job, guid))) => {
                        let mut load = ModuleSymbolLoad::new(
                            job,
                            guid,
                            ModuleSymbolSource::Image,
                            module,
                            dtb,
                        );
                        load.exports = exports;
                        if symbols.has_matching_pdb(&load.job) || load.job.cached_pdb_matches() {
                            ready.push(load);
                        } else {
                            downloads.push(load);
                        }
                    }
                    Ok(None) => {
                        Self::publish_image_export_fallback(
                            symbols,
                            dtb,
                            &module,
                            exports.as_deref(),
                        );
                        Self::apply_module_symbol_status(
                            symbols,
                            report,
                            dtb,
                            &module,
                            ModuleSymbolStatus::MissingDebugInfo,
                        );
                    }
                    Err(e) => {
                        Self::publish_image_export_fallback(
                            symbols,
                            dtb,
                            &module,
                            exports.as_deref(),
                        );
                        Self::apply_module_symbol_status(
                            symbols,
                            report,
                            dtb,
                            &module,
                            ModuleSymbolStatus::Failed(e.to_string()),
                        );
                    }
                },
                Err(e) => {
                    symbols.remember_unavailable(&image_job, &e.to_string());
                    Self::publish_image_export_fallback(symbols, dtb, &module, exports.as_deref());
                    Self::apply_module_symbol_status(
                        symbols,
                        report,
                        dtb,
                        &module,
                        ModuleSymbolStatus::Failed(e.to_string()),
                    );
                }
            }
        }

        let download_results = download_jobs_parallel(
            downloads.iter().map(|load| load.job.clone()).collect(),
            background,
        );
        let mut stale_identities: Vec<ModuleInfo> = Vec::new();
        for (load, result) in downloads.into_iter().zip(download_results) {
            if background && Self::fetch_abandoned(symbols, dtb, &load.module) {
                continue;
            }
            match result {
                Ok(_) => ready.push(load),
                Err(_) if matches!(load.source, ModuleSymbolSource::Identity) => {
                    stale_identities.push(load.module);
                }
                Err(e) => {
                    symbols.remember_unavailable(&load.job, &e.to_string());
                    let error = match &load.memory_recovery {
                        Some(reason) => format!("{e}; guest memory: {reason}"),
                        None => e.to_string(),
                    };
                    Self::publish_export_fallback(symbols, dtb, &load);
                    Self::apply_module_symbol_status(
                        symbols,
                        report,
                        dtb,
                        &load.module,
                        ModuleSymbolStatus::Failed(error),
                    );
                }
            }
        }

        if !ready.is_empty() {
            let pb = if background {
                ProgressBar::hidden()
            } else {
                output::progress_bar(ready.len() as u64, "indexing symbols")
            };
            pb.set_style(
                ProgressStyle::with_template("Indexing [{bar:40}] {pos}/{len}")
                    .unwrap()
                    .progress_chars("#-"),
            );

            // Two modules can share a PDB guid, and indexing one guid is
            // serialized behind a per-guid `OnceLock` inside the symbol store.
            // Indexing also nests rayon, and a worker that blocks in a nested
            // region steals other items from this very loop: if it picked up a
            // second module with the guid it is already initializing, it would
            // park on that `OnceLock` waiting for itself. Give the parallel
            // pass one module per guid and run any duplicates afterwards, where
            // they take the already-indexed fast path.
            let (first_per_guid, duplicate_guids) =
                partition_first_occurrence(ready, |load| load.guid);

            let mut results = first_per_guid
                .into_par_iter()
                .map(|load| {
                    let result = symbols.load_downloaded_pdb(&load, background);
                    pb.inc(1);
                    (load, result)
                })
                .collect::<Vec<_>>();
            results.extend(duplicate_guids.into_iter().map(|load| {
                let result = symbols.load_downloaded_pdb(&load, background);
                pb.inc(1);
                (load, result)
            }));

            pb.finish_and_clear();

            for (load, result) in results {
                match result {
                    Ok(_) => {
                        report.record_status(&ModuleSymbolStatus::Loaded);
                        report.record_diagnostics(
                            &load.module.name,
                            symbols.index_diagnostics(load.guid),
                        );
                        if !matches!(load.source, ModuleSymbolSource::Identity) {
                            symbols.remember_module_identity(&load.module, &load.job);
                        }
                    }
                    // The module was unloaded while its PDB was fetched: it
                    // has no status left to report a failure in.
                    Err(_) if background && Self::fetch_abandoned(symbols, dtb, &load.module) => {}
                    Err(_) if matches!(load.source, ModuleSymbolSource::Identity) => {
                        stale_identities.push(load.module);
                    }
                    Err(e) => {
                        Self::publish_export_fallback(symbols, dtb, &load);
                        Self::apply_module_symbol_status(
                            symbols,
                            report,
                            dtb,
                            &load.module,
                            ModuleSymbolStatus::Failed(e.to_string()),
                        );
                    }
                }
            }
        }

        stale_identities
    }

    pub fn load_all_kernel_module_symbols(
        &self,
        phys: &Arc<PhysMem>,
        symbols: &SymbolStore,
    ) -> Result<ModuleSymbolLoadReport> {
        let mut modules = self.kernel_modules()?;
        if !modules
            .iter()
            .any(|module| module.base_address == self.ntoskrnl.base_address)
        {
            let size = self.ntoskrnl.binary_size().try_into().unwrap_or(u32::MAX);
            if size != 0 {
                modules.insert(
                    0,
                    ModuleInfo::new("ntoskrnl.exe".to_string(), self.ntoskrnl.base_address, size),
                );
            }
        }
        let dtb = self.ntoskrnl.dtb();
        let session_space = self.kernel_session_space(dtb, &modules, SessionSpace::Skip);
        Self::load_module_symbols(
            phys,
            symbols,
            modules,
            dtb,
            session_space,
            self.ntoskrnl.arch(),
            PdbRecovery::Automatic,
        )
    }

    /// How a load of `modules` under `dtb` treats session space: through a
    /// session process's root when `dtb` is the kernel's, a module lies in
    /// session space and a process is attached to a session; `otherwise`
    /// if not.
    fn kernel_session_space(
        &self,
        dtb: Dtb,
        modules: &[ModuleInfo],
        otherwise: SessionSpace,
    ) -> SessionSpace {
        if dtb != self.ntoskrnl.dtb()
            || !modules
                .iter()
                .any(|module| Self::is_session_space(module.base_address))
        {
            return otherwise;
        }
        let roots = self.session_process_dtbs();
        if roots.is_empty() {
            otherwise
        } else {
            SessionSpace::Through(roots)
        }
    }

    /// The page-table root of a process attached to each session, which
    /// maps that session's space where the kernel's root does not (win32k on
    /// Windows 7 and 8.1).
    fn session_process_dtbs(&self) -> Vec<Dtb> {
        let Some(session) = self
            .ntoskrnl
            .types()
            .layout("_EPROCESS")
            .ok()
            .and_then(|layout| layout.field_offset("Session").ok())
        else {
            return Vec::new();
        };
        let memory = self.ntoskrnl.memory();
        let mut sessions = HashSet::new();
        self.enumerate_processes()
            .unwrap_or_default()
            .into_iter()
            .filter(|process| {
                memory
                    .read_pointer(process.eprocess + session)
                    .is_ok_and(|pointer| !pointer.is_zero() && sessions.insert(pointer))
            })
            .map(|process| process.dtb)
            .collect()
    }

    pub fn load_missing_kernel_module_symbols(
        &self,
        phys: &Arc<PhysMem>,
        symbols: &SymbolStore,
    ) -> Result<ModuleSymbolLoadReport> {
        let dtb = self.ntoskrnl.dtb();
        let modules = self.kernel_modules()?;
        if modules.is_empty() {
            return Ok(ModuleSymbolLoadReport::new(0));
        }

        let unloaded = symbols.retain_modules_for_dtb(dtb, &modules);
        let missing = modules
            .into_iter()
            .filter(|module| {
                symbols
                    .module_symbol_status(dtb, module.base_address)
                    .is_none()
            })
            .collect::<Vec<_>>();

        let session_space = self.kernel_session_space(dtb, &missing, SessionSpace::Skip);
        let mut report = Self::load_module_symbols(
            phys,
            symbols,
            missing,
            dtb,
            session_space,
            self.ntoskrnl.arch(),
            PdbRecovery::Automatic,
        )?;
        report.unloaded = unloaded;
        Ok(report)
    }

    pub fn load_all_process_module_symbols(
        &self,
        phys: &Arc<PhysMem>,
        symbols: &SymbolStore,
        info: &ProcessInfo,
    ) -> Result<ModuleSymbolLoadReport> {
        let modules = self.process_modules(info)?;
        let dtb = info.dtb;
        Self::load_module_symbols(
            phys,
            symbols,
            modules,
            dtb,
            SessionSpace::Load,
            self.ntoskrnl.arch(),
            PdbRecovery::Automatic,
        )
    }

    /// Load symbols for an explicit set of modules under `dtb`. Used to lazily
    /// resolve the modules a backtrace touches (e.g. user-mode frames in a
    /// process we never attached to). Callers filter out already-attempted
    /// modules; this loads whatever it is given.
    pub fn load_symbols_for_modules(
        &self,
        phys: &Arc<PhysMem>,
        symbols: &SymbolStore,
        modules: Vec<ModuleInfo>,
        dtb: Dtb,
        recovery: PdbRecovery,
    ) -> Result<ModuleSymbolLoadReport> {
        let session_space = self.kernel_session_space(dtb, &modules, SessionSpace::Load);
        Self::load_module_symbols(
            phys,
            symbols,
            modules,
            dtb,
            session_space,
            self.ntoskrnl.arch(),
            recovery,
        )
    }
}

/// Split `items` into the first item per distinct key and every later item
/// sharing a key already seen, preserving input order in both halves.
///
/// Used to keep a parallel pass to one item per key while still processing the
/// rest; nothing is dropped.
fn partition_first_occurrence<T, K: Eq + std::hash::Hash>(
    items: Vec<T>,
    key: impl Fn(&T) -> K,
) -> (Vec<T>, Vec<T>) {
    let mut first = Vec::with_capacity(items.len());
    let mut rest = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        if seen.insert(key(&item)) {
            first.push(item);
        } else {
            rest.push(item);
        }
    }
    (first, rest)
}

#[cfg(test)]
mod tests {
    use super::partition_first_occurrence;
    use crate::nt::guest::ModuleSymbolLoadReport;
    use crate::nt::symbols::SymbolIndexDiagnostic;

    /// Indexing one PDB guid is serialized behind a per-guid `OnceLock`, and a
    /// rayon worker blocked in a nested parallel region steals other items
    /// from the same loop. Two modules sharing a guid must therefore never be
    /// in the parallel pass together, and neither may be dropped.
    #[test]
    fn same_key_items_are_deferred_out_of_the_parallel_pass() {
        let modules = vec![
            (7u32, "a.sys"),
            (9, "b.sys"),
            (7, "c.sys"),
            (8, "d.sys"),
            (7, "e.sys"),
            (9, "f.sys"),
        ];

        let (first, rest) = partition_first_occurrence(modules, |(guid, _)| *guid);

        assert_eq!(first, vec![(7, "a.sys"), (9, "b.sys"), (8, "d.sys")]);
        assert_eq!(rest, vec![(7, "c.sys"), (7, "e.sys"), (9, "f.sys")]);
    }

    #[test]
    fn symbol_report_preserves_index_diagnostics_and_total_count() {
        let mut report = ModuleSymbolLoadReport::new(1);
        let diagnostics = (0..70)
            .map(|index| SymbolIndexDiagnostic {
                phase: "line iteration",
                compiland: Some(format!("{index}.obj")),
                message: "malformed line record".to_string(),
            })
            .collect();
        report.record_diagnostics("driver.sys", diagnostics);

        assert_eq!(report.diagnostic_count, 70);
        assert_eq!(report.diagnostics.len(), 64);
        assert_eq!(report.diagnostics[0].module, "driver.sys");
        assert_eq!(report.diagnostics[0].compiland.as_deref(), Some("0.obj"));
    }
}
