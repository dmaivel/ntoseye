use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use owo_colors::OwoColorize;
use std::ffi::OsString;
use std::mem::take;

use std::path::PathBuf;

#[cfg(feature = "dap")]
use crate::hosts::dap;
#[cfg(feature = "gdbserver")]
use crate::hosts::gdbserver;
#[cfg(feature = "mcp")]
use crate::hosts::mcp;
use crate::hosts::repl::native;
use crate::{
    Backend, DbgsrvTarget, TargetSpec,
    backend::kd::{KdMemorySource, handshake_timeout},
    base::{
        diagnostics,
        error::{Error, Result},
        output,
    },
    hosts::{
        configure,
        repl::{
            Startup, command_reference_json, json_string, open_session, start_plain_repl,
            start_repl,
        },
    },
    nt::symbols,
};

#[derive(Parser)]
#[command(name = "ntoseye", about)]
struct Cli {
    /// Print version information
    #[arg(short = 'v', long)]
    version: bool,

    /// Print the steps to enable the QEMU gdbstub for the gdb backend
    #[arg(long)]
    gdbstub_instructions: bool,

    /// Print the steps to enable KD over serial in QEMU and Windows
    #[arg(long)]
    kd_instructions: bool,

    /// Use a line-based REPL with no terminal cursor queries, no completion,
    /// and no history
    #[arg(long)]
    plain_repl: bool,

    /// Run these debugger commands after attaching, each echoed after the
    /// prompt and run as if typed there (a ;-separated list, as at the
    /// prompt); give it more than once to run several lists in order
    #[arg(short = 'c', long = "command", value_name = "COMMANDS")]
    commands: Vec<String>,

    /// Quit after the -c commands instead of prompting, leaving a live
    /// target as q does, and print only the commands' output, not the
    /// startup summary or the stop. The exit status is 1 if a command
    /// reported an error
    #[arg(long, requires = "commands")]
    batch: bool,

    /// Print the command-line and REPL command help as JSON for the
    /// documentation build
    #[arg(long, hide = true)]
    dump_command_reference: bool,

    #[command(flatten)]
    target: TargetOptions,

    #[command(subcommand)]
    command: Option<Command>,
}

/// What to attach to and where symbols come from. Global, so they go before
/// or after a subcommand: `ntoseye gdbserver --backend gdb` and
/// `ntoseye --backend gdb gdbserver` are the same.
#[derive(Args)]
struct TargetOptions {
    /// The debugger backend: 'kd' (Windows KD over a serial pipe, the
    /// default), 'kdnet' (Windows KD over UDP), 'gdb' (QEMU GDB stub),
    /// 'dbgsrv' (a live user-mode process behind a DbgRpc process server), or
    /// 'memory' (passive inspection of a live VM)
    #[arg(short = 'b', long, global = true)]
    backend: Option<Backend>,

    /// The backend target: a GDB address, a KD pipe path, a KDNET listen
    /// address, or a dbgsrv endpoint (tcp:server=<host>,port=<port> or
    /// npipe:[server=<host>,]pipe=<name>, with optional password=<secret>).
    /// The memory backend does not use it
    #[arg(long, global = true)]
    connect: Option<String>,

    /// The id of a running process to debug over the dbgsrv backend, which
    /// it selects when --backend is not given
    #[arg(long, global = true, value_name = "PID")]
    pid: Option<u32>,

    /// The command line of a process to start under the debugger over the
    /// dbgsrv backend, which it selects when --backend is not given
    #[arg(long, global = true, value_name = "COMMAND")]
    create: Option<String>,

    /// The KDNET encryption key (four base-36 components), which the kdnet
    /// backend requires
    #[arg(long, global = true)]
    kdnet_key: Option<String>,

    /// Seconds to wait for the initial KD/KDNET handshake. Overrides
    /// NTOSEYE_KD_TIMEOUT; defaults to 8 seconds when neither is set
    #[arg(long, global = true, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..))]
    kd_handshake_timeout: Option<u64>,

    /// The memory source for KD and KDNET: auto (validated host memory first,
    /// then KD), host, or kd
    #[arg(long, global = true)]
    memory_source: Option<KdMemorySource>,

    /// Open a Windows kernel crash dump or user-mode minidump (.dmp) for
    /// offline analysis instead of attaching to a live VM
    #[arg(long, global = true)]
    dump: Option<PathBuf>,

    /// An additional PDB symbol server URL, which you can give more than once.
    /// ntoseye tries these servers before the default Microsoft server. The
    /// URL uses the standard symbol-server path layout:
    /// {server}/{filename}/{guid}{age}/{filename}
    #[arg(long, global = true)]
    pdb_server: Vec<String>,

    /// Append a local directory to the symbol path, which you can give more
    /// than once. ntoseye looks for PDB files (bare, in symbol-store layout,
    /// or in subdirectories) in these directories after checking the cache
    /// and before contacting symbol servers
    #[arg(long, global = true)]
    sympath_append: Vec<PathBuf>,

    /// Map source files the PDBs record to a local copy, which you can give
    /// more than once: a local root that holds the source tree, or
    /// recorded-prefix=local-root, as `.srcpath+` takes it. `ls`, the stop
    /// card, and the disassembly use these mappings from the start of the
    /// session
    #[arg(long, global = true)]
    srcpath: Vec<String>,

    /// Download the symbols again
    #[arg(long = "force-download-symbols", global = true)]
    redownload_symbols: bool,

    /// Do not rebuild a missing PDB from the pages of the file in guest
    /// memory. NTOSEYE_NO_PDB_FROM_MEMORY=1 in the environment has the same
    /// effect
    #[arg(long, global = true)]
    no_pdb_from_memory: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Configure a supported hypervisor for ntoseye interactively
    Configure,
    /// Show the configured hypervisor transports and recover launch commands
    Status,
    /// Run as an MCP server that makes the debugger available as tools
    ///
    /// If --backend/--connect/--dump names a target, the server attaches to it
    /// at launch, and otherwise the client attaches with the 'open' tool. The
    /// default transport is stdio, with the client starting this binary. Use
    /// --http to serve over the network.
    #[cfg(feature = "mcp")]
    Mcp(McpCommand),
    /// Run as a Debug Adapter Protocol server for use with editors
    ///
    /// If --backend/--connect/--dump names a target, the server attaches to it
    /// at launch, and otherwise to the target that the launch or attach
    /// arguments of the client name. The default transport is stdio. Use
    /// --port to serve one client over loopback TCP.
    #[cfg(feature = "dap")]
    Dap(DapCommand),
    /// Serve the session over the GDB remote protocol to IDA, Binary Ninja,
    /// Ghidra, gdb, and lldb
    ///
    /// The server attaches to the target that --backend/--connect/--dump
    /// names, and then serves one client at a time until you interrupt it.
    #[cfg(feature = "gdbserver")]
    Gdbserver(GdbserverCommand),
}

#[cfg(feature = "mcp")]
#[derive(Args)]
struct McpCommand {
    /// Serve the Streamable HTTP transport on this address (for example
    /// 127.0.0.1:8080), for web MCP clients that connect over the network.
    /// Without this option, the server uses stdio
    #[arg(long)]
    http: Option<String>,

    /// Let Streamable HTTP bind to a non-loopback address, answer requests
    /// addressed to any host, and accept any browser origin (CORS). This option
    /// makes the debugger control tools available to the network, so use it
    /// only on trusted hosts and networks. Without this option, HTTP binds only
    /// to loopback addresses, answers only requests addressed to a loopback
    /// host, and accepts cross-origin requests only from loopback origins.
    #[arg(long)]
    unsafe_http: bool,
}

#[cfg(feature = "dap")]
#[derive(Args)]
struct DapCommand {
    /// Serve one DAP client on 127.0.0.1:<port>, for clients configured with a
    /// debugServer port. Without this option, the server uses stdio
    #[arg(long)]
    port: Option<u16>,
}

#[cfg(feature = "gdbserver")]
#[derive(Args)]
struct GdbserverCommand {
    /// The address to listen on
    #[arg(long, default_value = gdbserver::DEFAULT_LISTEN)]
    listen: String,
}

static GDBSTUB_INSTRUCTIONS: &str =
    "The gdb backend connects to the QEMU gdbstub instead of Windows KD, so
it does not need Windows debug mode, but it also lacks the Windows-native
KD features, such as debug output and KD reboot signals. The debugger
still catches a bugcheck by breaking on nt!KeBugCheckEx and reading the
bugcheck code from the call.

To enable the gdbstub, give QEMU these arguments:

-s -S

Then start ntoseye:

ntoseye --backend gdb

If you start QEMU from the command line, add the arguments to your
command.

If you start QEMU through virt-manager, add this XML to the libvirt XML
file, which you can edit in the virt-manager GUI:

<domain xmlns:qemu=\"http://libvirt.org/schemas/domain/qemu/1.0\" type=\"kvm\">
  ...
  <qemu:commandline>
    <qemu:arg value=\"-s\"/>
    <qemu:arg value=\"-S\"/>
  </qemu:commandline>
</domain>";

#[cfg(unix)]
static KD_INSTRUCTIONS: &str = "The KD backend is the default backend of ntoseye.
It uses the same wire protocol as WinDbg, over a serial pipe between
QEMU and ntoseye. Because Windows must boot in debug mode, the KD backend
does not have the 'stealth' property of the gdb backend. When /debug
is on, anti-debug code, PatchGuard, and some Windows behaviors change.

GUEST: enable kernel debugging over a serial port. Run these commands
as Administrator, then restart Windows:

bcdedit /debug on
bcdedit /dbgsettings serial debugport:1 baudrate:115200

If your hypervisor connects the KD serial port as COM2 (see the
libvirt note below), use 'debugport:2'.

QEMU (command line): connect COM1 to a Unix socket on the host. This
path is the ntoseye default. If you use a different path, change it on
both sides:

-chardev socket,id=kd,path=/tmp/ntoseye-kd.sock,server=on,wait=off -serial chardev:kd

QEMU through virt-manager or libvirt: virt-manager automatically adds
a <serial> console device on COM1 to each VM. If you replace or remove
that device (recommended), the KD chardev becomes COM1. If you keep it,
the KD chardev becomes COM2, and you must use 'debugport:2' in bcdedit
instead of 'debugport:1'.

OPTION A (recommended): replace the automatically added <serial> with
one that points to the ntoseye Unix socket. KD is then COM1, so
'debugport:1' is correct.

<serial type=\"unix\">
  <source mode=\"bind\" path=\"/tmp/ntoseye-kd.sock\"/>
  <target type=\"isa-serial\" port=\"0\"/>
</serial>

OPTION B: keep the automatically added serial device and add the KD
chardev through qemu:commandline. KD becomes COM2, so use 'debugport:2'
in bcdedit.

<domain xmlns:qemu=\"http://libvirt.org/schemas/domain/qemu/1.0\" type=\"kvm\">
  ...
  <qemu:commandline>
    <qemu:arg value=\"-chardev\"/>
    <qemu:arg value=\"socket,id=kd,path=/tmp/ntoseye-kd.sock,server=on,wait=off\"/>
    <qemu:arg value=\"-serial\"/>
    <qemu:arg value=\"chardev:kd\"/>
  </qemu:commandline>
</domain>

When the guest starts to boot, or when it has booted and waits for
the debugger, run:

ntoseye --connect /tmp/ntoseye-kd.sock

By default, ntoseye waits 8 seconds for the first KD handshake.
For a very slow guest, set a different time:

ntoseye --kd-handshake-timeout 20

macOS (UTM): UTM runs QEMU in a sandbox, even in the unsigned build,
so the socket must be in the QEMUHelper container of UTM instead of
/tmp. In the VM settings, add this to 'Arguments (QEMU)':

-chardev socket,id=kd,path=/Users/YOU/Library/Containers/com.utmapp.QEMUHelper/Data/tmp/ntoseye-kd.sock,server=on,wait=off -serial chardev:kd

Then connect to that path as root:

sudo ntoseye --backend kd --connect \"$HOME/Library/Containers/com.utmapp.QEMUHelper/Data/tmp/ntoseye-kd.sock\"

ntoseye supports Windows ARM64 (machine 0xAA64). Disable Secure Boot,
or bcdedit /debug on does not work.";

#[cfg(windows)]
static KD_INSTRUCTIONS: &str = r#"The KD backend is the default backend of ntoseye.
It uses the same wire protocol as WinDbg, over a named pipe between
QEMU and ntoseye. Because Windows must boot in debug mode, the KD backend
does not have the 'stealth' property of the gdb backend. When /debug
is on, anti-debug code, PatchGuard, and some Windows behaviors change.

GUEST: enable kernel debugging over a serial port. Run these commands
as Administrator, then restart Windows:

bcdedit /debug on
bcdedit /dbgsettings serial debugport:1 baudrate:115200

If your hypervisor connects the KD serial port as COM2, use
'debugport:2'.

QEMU creates \\.\pipe\ntoseye-kd and waits for ntoseye to connect:

-chardev pipe,id=kd,path=ntoseye-kd -serial chardev:kd

Start QEMU, then:

ntoseye --connect \\.\pipe\ntoseye-kd

The default endpoint is \\.\pipe\ntoseye-kd; a bare name is taken
relative to \\.\pipe\.

By default, ntoseye waits 8 seconds for the first KD handshake.
For a very slow guest, set a different time:

ntoseye --kd-handshake-timeout 20

ntoseye supports Windows ARM64 (machine 0xAA64). Disable Secure Boot,
or bcdedit /debug on does not work."#;

pub fn main() {
    std::process::exit(run_with_args(std::env::args_os()));
}

/// `{"cli": [{"name", "help"}], "commands": [...]}`: `ntoseye --help` and
/// each subcommand's, as clap renders them, then every REPL command (see
/// [`command_reference_json`]).
fn reference_json() -> String {
    let mut root = Cli::command();
    root.build();
    let mut pages = vec![("ntoseye".to_string(), root.render_long_help().to_string())];
    for sub in root
        .get_subcommands()
        .filter(|sub| sub.get_name() != "help")
    {
        let name = format!("ntoseye {}", sub.get_name());
        pages.push((name, sub.clone().render_long_help().to_string()));
    }
    let cli: Vec<String> = pages
        .iter()
        .map(|(name, help)| {
            format!(
                "{{\"name\":{},\"help\":{}}}",
                json_string(name),
                json_string(help)
            )
        })
        .collect();
    format!(
        "{{\"cli\":[{}],\n\"commands\":{}}}",
        cli.join(",\n"),
        command_reference_json()
    )
}

/// Run the CLI on `args` (the program name first) and return the process
/// exit status. The wheel's `ntoseye` script calls this with `sys.argv`.
pub fn run_with_args(args: impl IntoIterator<Item = OsString>) -> i32 {
    let cli = parse_cli(args).unwrap_or_else(|error| error.exit());
    match run(cli) {
        Ok(status) => status,
        Err(error) => {
            diagnostics::print_error(error);
            1
        }
    }
}

/// The target options that can be given more than once.
const REPEATABLE_TARGET_OPTIONS: [&str; 3] = ["pdb_server", "sympath_append", "srcpath"];

fn parse_cli(args: impl IntoIterator<Item = OsString>) -> std::result::Result<Cli, clap::Error> {
    // Clap replaces a global argument's values from before the subcommand
    // with those after it, even for ArgAction::Append. Parse each repeatable
    // option as an ordinary argument at both levels instead, then join its
    // values in command-line order.
    let mut command = Cli::command();
    for id in REPEATABLE_TARGET_OPTIONS {
        command = command.mut_arg(id, |arg| arg.global(false));
        let arg = command
            .get_arguments()
            .find(|arg| arg.get_id() == id)
            .expect("repeatable options are target options")
            .clone();
        command = command.mut_subcommands(|subcommand| subcommand.arg(arg.clone()));
    }
    let matches = command.try_get_matches_from(args)?;
    let mut cli = Cli::from_arg_matches(&matches)?;
    cli.target.pdb_server = values_at_every_level(&matches, "pdb_server");
    cli.target.sympath_append = values_at_every_level(&matches, "sympath_append");
    cli.target.srcpath = values_at_every_level(&matches, "srcpath");
    Ok(cli)
}

/// The values of `id` before the subcommand, then those after it.
fn values_at_every_level<T: Clone + Send + Sync + 'static>(
    matches: &clap::ArgMatches,
    id: &str,
) -> Vec<T> {
    std::iter::once(matches)
        .chain(matches.subcommand().map(|(_, matches)| matches))
        .flat_map(|matches| matches.get_many::<T>(id).into_iter().flatten())
        .cloned()
        .collect()
}

/// Run the CLI; the process exit status.
fn run(cli: Cli) -> Result<i32> {
    let Cli {
        version,
        gdbstub_instructions,
        kd_instructions,
        plain_repl,
        commands,
        batch,
        dump_command_reference,
        target: mut args,
        command,
    } = cli;
    if version {
        println!("{} {}", env!("CARGO_PKG_NAME"), env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    if dump_command_reference {
        println!("{}", reference_json());
        return Ok(0);
    }
    if gdbstub_instructions {
        println!("{}", GDBSTUB_INSTRUCTIONS);
        return Ok(0);
    }

    if kd_instructions {
        println!("{}", KD_INSTRUCTIONS);
        return Ok(0);
    }

    let names_process = args.pid.is_some() || args.create.is_some();
    let backend = target_backend(&args);
    if backend != Backend::KdNet && args.kdnet_key.is_some() {
        return Err(Error::DebugInfo(
            "--kdnet-key is only valid with --backend kdnet".to_string(),
        ));
    }
    if backend != Backend::DbgSrv && names_process {
        return Err(Error::DebugInfo(
            "--pid and --create are only valid with --backend dbgsrv".to_string(),
        ));
    }
    if backend == Backend::DbgSrv {
        if args.pid.is_some() == args.create.is_some() {
            return Err(Error::DebugInfo(
                "--backend dbgsrv needs exactly one of --pid <pid> and --create <command>"
                    .to_string(),
            ));
        }
        if args.dump.is_some() {
            return Err(Error::DebugInfo(
                "--dump opens a crash dump, which the dbgsrv backend does not".to_string(),
            ));
        }
    }
    if !matches!(backend, Backend::Kd | Backend::KdNet) && args.memory_source.is_some() {
        return Err(Error::DebugInfo(
            "--memory-source is only valid with --backend kd or --backend kdnet".to_string(),
        ));
    }
    if let Some(seconds) = args.kd_handshake_timeout {
        if args.dump.is_some() || !matches!(backend, Backend::Kd | Backend::KdNet) {
            return Err(Error::DebugInfo(
                "--kd-handshake-timeout is only valid with --backend kd or --backend kdnet".into(),
            ));
        }
        handshake_timeout(seconds)?;
    }
    // A protocol server may start without a target and be pointed at one by
    // its client, which is where the KDNET key arrives instead.
    let may_defer_kdnet_key = match &command {
        #[cfg(feature = "mcp")]
        Some(Command::Mcp(_)) => true,
        #[cfg(feature = "dap")]
        Some(Command::Dap(_)) => true,
        _ => false,
    };
    if backend == Backend::KdNet && args.kdnet_key.is_none() && !may_defer_kdnet_key {
        return Err(Error::DebugInfo(
            "--backend kdnet requires --kdnet-key <w.x.y.z>".to_string(),
        ));
    }

    symbols::FORCE_DOWNLOADS
        .set(args.redownload_symbols)
        .map_err(|_| {
            Error::DebugInfo("symbol download flag was initialized before startup".into())
        })?;

    let pdb_servers = take(&mut args.pdb_server);
    let sympath_append = take(&mut args.sympath_append);
    let srcpath = take(&mut args.srcpath);
    symbols::NO_PDB_FROM_MEMORY
        .set(args.no_pdb_from_memory)
        .map_err(|_| {
            Error::DebugInfo("PDB-from-memory flag was initialized before startup".into())
        })?;
    if !pdb_servers.is_empty() {
        symbols::PDB_SERVERS.set(pdb_servers).map_err(|_| {
            Error::DebugInfo("PDB server list was initialized before startup".into())
        })?;
    }
    if !sympath_append.is_empty() {
        symbols::SYMPATH_APPEND.set(sympath_append).map_err(|_| {
            Error::DebugInfo("sympath-append list was initialized before startup".into())
        })?;
    }
    if !srcpath.is_empty() {
        symbols::SOURCE_PATHS
            .set(symbols::parse_source_paths(&srcpath))
            .map_err(|_| {
                Error::DebugInfo("source path list was initialized before startup".into())
            })?;
    }

    if args.dump.is_some() && args.connect.is_some() {
        return Err(Error::DebugInfo(
            "--dump opens a crash dump and does not use --connect".to_string(),
        ));
    }
    if backend == Backend::Memory && args.connect.is_some() {
        return Err(Error::DebugInfo(
            "memory backend does not use --connect".to_string(),
        ));
    }

    if let Some(command) = command {
        if !commands.is_empty() {
            return Err(Error::InvalidArgument(
                "-c and --batch run commands at the prompt, which a subcommand does not have"
                    .to_string(),
            ));
        }
        let result = match command {
            Command::Configure => configure::run_interactive(),
            Command::Status => configure::print_status(),
            #[cfg(feature = "mcp")]
            Command::Mcp(mcp_args) => {
                let spec = server_startup_spec(
                    "ntoseye-mcp",
                    "use the 'open' tool after launch",
                    &args,
                    backend,
                )?;
                let memory_source = args.memory_source.unwrap_or(KdMemorySource::Auto);
                mcp::run(spec, memory_source, mcp_args.http, mcp_args.unsafe_http)
                    .map_err(|e| Error::DebugInfo(e.to_string()))
            }
            #[cfg(feature = "dap")]
            Command::Dap(dap_args) => {
                let spec = server_startup_spec(
                    "ntoseye-dap",
                    "name the target in the client's launch/attach arguments",
                    &args,
                    backend,
                )?;
                let memory_source = args.memory_source.unwrap_or(KdMemorySource::Auto);
                dap::run(spec, memory_source, dap_args.port)
            }
            // The protocol has no attach request, so the command line names
            // the target, at the same default endpoint the REPL would use.
            #[cfg(feature = "gdbserver")]
            Command::Gdbserver(gdbserver_args) => {
                let spec = match args.dump.as_ref() {
                    Some(dump) => TargetSpec::Dump(dump.clone()),
                    None => live_spec(&args, backend),
                };
                gdbserver::run(spec, &gdbserver_args.listen)
            }
        };
        return result.map(|()| 0);
    }

    let spec = match args.dump.as_ref() {
        Some(dump) => TargetSpec::Dump(dump.clone()),
        None => live_spec(&args, backend),
    };
    // The line editor draws by moving the cursor, which a dumb terminal
    // does not do; a batch run reads no line.
    let plain_repl = plain_repl || batch || output::dumb_terminal();
    // Before the attach, which already indexes symbols behind a progress
    // bar that Tern draws natively, and before anything reads stdin.
    if !plain_repl {
        native::detect();
    }
    let mut ctx = open_session(&spec, &mut |line| {
        output::write_stderr_fmt(format_args!("{}\n", line.bright_black()));
    })?;
    let startup = Startup { commands, batch };
    let errors = diagnostics::errors_reported();
    let result = if plain_repl {
        start_plain_repl(&mut ctx, &startup)
    } else {
        start_repl(&mut ctx, &startup)
    };
    // The process ends with the REPL. The session still drops, so the
    // backend resumes and detaches as it must, but the symbol store is
    // millions of small allocations (every name of every loaded PDB), which
    // take a noticeable fraction of a second to free one by one and which
    // the operating system reclaims at exit anyway, so one reference to it
    // is leaked to keep it from being freed.
    std::mem::forget(std::sync::Arc::clone(&ctx.target.symbols));
    // A batch run fails when a command did; its errors are already shown.
    result.map(|()| i32::from(batch && diagnostics::errors_reported() != errors))
}

/// The backend the options name: `--backend`, else dbgsrv for a process to
/// attach to or start (only a process server debugs one), else KD.
fn target_backend(args: &TargetOptions) -> Backend {
    args.backend
        .unwrap_or(if args.pid.is_some() || args.create.is_some() {
            Backend::DbgSrv
        } else {
            Backend::Kd
        })
}

fn live_spec(args: &TargetOptions, backend: Backend) -> TargetSpec {
    if backend == Backend::DbgSrv {
        // Exactly one of --pid and --create was validated above.
        let target = DbgsrvTarget::from_options(args.pid, args.create.clone())
            .expect("dbgsrv target validated above");
        return TargetSpec::Dbgsrv {
            connect: args.connect.clone().unwrap_or_default(),
            target,
        };
    }
    TargetSpec::Live {
        backend,
        connect: args.connect.clone(),
        kdnet_key: args.kdnet_key.clone(),
        kd_handshake_timeout: args.kd_handshake_timeout,
        memory_source: args.memory_source.unwrap_or(KdMemorySource::Auto),
    }
}

/// The target a protocol server (MCP, DAP) attaches at startup: one pinned by
/// the command line, or `None` when the client is expected to name it in its
/// own attach request.
#[cfg(any(feature = "mcp", feature = "dap"))]
fn server_startup_spec(
    tool: &str,
    client_attach_hint: &str,
    args: &TargetOptions,
    backend: Backend,
) -> Result<Option<TargetSpec>> {
    if let Some(dump) = args.dump.clone() {
        return Ok(Some(TargetSpec::Dump(dump)));
    }
    // Naming a backend is the operator saying what to attach to, so it
    // attaches, at the same default endpoint the REPL would use. KDNET is the
    // exception: its key is not guessable. Without `--backend` the default is
    // KD, which must not grab a socket nobody asked about; `--pid` or
    // `--create` names a dbgsrv target, which is asked for.
    if args.connect.is_some()
        || (args.backend.is_some() && backend != Backend::KdNet)
        || (backend == Backend::KdNet && args.kdnet_key.is_some())
        || backend == Backend::DbgSrv
    {
        return Ok(Some(live_spec(args, backend)));
    }
    if args.kd_handshake_timeout.is_some() {
        return Err(Error::DebugInfo(
            "--kd-handshake-timeout requires a startup target; set the timeout in the client's attach request instead".into(),
        ));
    }
    if backend == Backend::KdNet {
        eprintln!(
            "{tool}: note: --backend kdnet needs --kdnet-key to auto-attach at startup; {client_attach_hint}"
        );
    } else {
        eprintln!(
            "{tool}: note: pass --connect {DEFAULT_KD_SOCKET} to auto-attach at startup, \
             or {client_attach_hint}",
            DEFAULT_KD_SOCKET = crate::DEFAULT_KD_SOCKET
        );
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    #[cfg(any(feature = "mcp", feature = "dap"))]
    use super::server_startup_spec;
    use super::{Cli, live_spec, parse_cli, target_backend};
    use crate::backend::kd::KdMemorySource;
    use crate::{Backend, TargetSpec};

    #[test]
    fn repeated_target_options_accumulate_across_subcommands() {
        let commands = [
            "configure",
            "status",
            #[cfg(feature = "mcp")]
            "mcp",
            #[cfg(feature = "dap")]
            "dap",
            #[cfg(feature = "gdbserver")]
            "gdbserver",
        ];
        let paths = ["symbols one", "status", "symbols-three"];
        for command in commands {
            for position in 0..=paths.len() {
                let mut args = vec!["ntoseye".to_string()];
                for index in 0..=paths.len() {
                    if index == position {
                        args.push(command.to_string());
                    }
                    if let Some(path) = paths.get(index) {
                        if index % 2 == 0 {
                            args.extend(["--sympath-append".to_string(), path.to_string()]);
                            args.extend(["--pdb-server".to_string(), path.to_string()]);
                            args.extend(["--srcpath".to_string(), path.to_string()]);
                        } else {
                            args.push(format!("--sympath-append={path}"));
                            args.push(format!("--pdb-server={path}"));
                            args.push(format!("--srcpath={path}"));
                        }
                    }
                }
                let cli = parse_cli(args.into_iter().map(Into::into)).unwrap();
                assert_eq!(
                    cli.target.sympath_append,
                    paths.map(std::path::PathBuf::from),
                    "{command} at position {position}",
                );
                assert_eq!(
                    cli.target.pdb_server, paths,
                    "{command} at position {position}",
                );
                assert_eq!(
                    cli.target.srcpath, paths,
                    "{command} at position {position}",
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn symbol_paths_preserve_non_utf8_paths_across_subcommands() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        use std::path::PathBuf;

        let first = OsString::from_vec(b"symbols-\xff".to_vec());
        let second = OsString::from_vec(b"symbols-\xfe".to_vec());
        let cli = parse_cli([
            "ntoseye".into(),
            "--sympath-append".into(),
            first.clone(),
            "status".into(),
            "--sympath-append".into(),
            second.clone(),
        ])
        .unwrap();
        assert_eq!(
            cli.target.sympath_append,
            [PathBuf::from(first), PathBuf::from(second)],
        );
    }

    #[test]
    fn kd_handshake_timeout_rejects_invalid_seconds() {
        for value in ["0", "-1", "1.5", "meow", "18446744073709551616"] {
            assert!(
                parse_cli(["ntoseye", "--kd-handshake-timeout", value].map(Into::into)).is_err()
            );
        }
    }

    #[cfg(any(feature = "mcp", feature = "dap"))]
    #[test]
    fn deferred_servers_reject_a_cli_handshake_timeout() {
        for command in [
            #[cfg(feature = "mcp")]
            "mcp",
            #[cfg(feature = "dap")]
            "dap",
        ] {
            for options in [vec![], vec!["--backend", "kdnet"]] {
                let cli = parse_cli(
                    ["ntoseye", command, "--kd-handshake-timeout", "20"]
                        .into_iter()
                        .chain(options)
                        .map(Into::into),
                )
                .unwrap();
                let error =
                    server_startup_spec(command, "", &cli.target, target_backend(&cli.target))
                        .unwrap_err();
                assert!(error.to_string().contains("requires a startup target"));
            }
        }
    }

    /// `--pid` or `--create` alone selects dbgsrv, an explicit `--backend`
    /// wins, and with neither the default stays KD. A server started with
    /// one opens that process instead of waiting for its client.
    #[cfg(feature = "mcp")]
    #[test]
    fn a_named_process_selects_the_dbgsrv_backend() {
        use crate::backend::dbgsrv::DbgsrvTarget;

        let backend = |args: &[&str]| {
            let cli = parse_cli(["ntoseye"].iter().chain(args).map(Into::into)).unwrap();
            target_backend(&cli.target)
        };
        assert_eq!(backend(&["--pid", "1234"]), Backend::DbgSrv);
        assert_eq!(backend(&["--create", "notepad.exe"]), Backend::DbgSrv);
        assert_eq!(backend(&["--backend", "kd", "--pid", "1234"]), Backend::Kd);
        assert_eq!(backend(&[]), Backend::Kd);

        let cli = parse_cli(
            [
                "ntoseye",
                "--pid",
                "1234",
                "--connect",
                "tcp:server=h,port=5005",
            ]
            .map(Into::into),
        )
        .unwrap();
        let spec = server_startup_spec("mcp", "", &cli.target, target_backend(&cli.target));
        assert!(
            matches!(
                spec,
                Ok(Some(TargetSpec::Dbgsrv {
                    target: DbgsrvTarget::Attach { pid: 1234 },
                    ..
                }))
            ),
            "{spec:?}"
        );
    }

    #[test]
    fn command_definition_is_valid() {
        Cli::command().debug_assert();
    }

    /// Target options name the target whichever side of a server subcommand
    /// they are on.
    #[cfg(feature = "gdbserver")]
    #[test]
    fn target_options_parse_before_and_after_the_subcommand() {
        let options = [
            "--backend",
            "kdnet",
            "--connect",
            "0.0.0.0:50000",
            "--kdnet-key",
            "1.2.3.4",
            "--memory-source",
            "kd",
            "--kd-handshake-timeout",
            "20",
            "--pdb-server",
            "https://symbols.example",
            "--force-download-symbols",
        ];
        let after = parse_cli(
            ["ntoseye", "gdbserver"]
                .into_iter()
                .chain(options)
                .map(Into::into),
        )
        .unwrap()
        .target;
        let before = parse_cli(
            ["ntoseye"]
                .into_iter()
                .chain(options)
                .chain(["gdbserver"])
                .map(Into::into),
        )
        .unwrap()
        .target;
        for target in [after, before] {
            assert_eq!(target.backend, Some(crate::Backend::KdNet));
            assert_eq!(target.connect.as_deref(), Some("0.0.0.0:50000"));
            assert_eq!(target.kdnet_key.as_deref(), Some("1.2.3.4"));
            assert_eq!(target.kd_handshake_timeout, Some(20));
            assert!(matches!(
                live_spec(&target, crate::Backend::KdNet),
                TargetSpec::Live {
                    kd_handshake_timeout: Some(20),
                    ..
                }
            ));
            assert_eq!(target.memory_source, Some(KdMemorySource::Kd));
            assert_eq!(target.pdb_server, ["https://symbols.example"]);
            assert!(target.redownload_symbols);
        }
    }
}
