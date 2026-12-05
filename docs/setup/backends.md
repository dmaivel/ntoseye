# Choosing a backend

`ntoseye` can connect to a live target in five ways, which you select with `--backend kd` (default), `--backend kdnet`, `--backend gdb`, `--backend dbgsrv`, or `--backend memory`. Crash-dump mode is a separate offline attach mode that you select with `--dump <file>`.

| Capability | `kd` (default) | `kdnet` | `gdb` | `dbgsrv` | `memory` | `--dump` |
| --- | --- | --- | --- | --- | --- | --- |
| Transport | Windows KD over a serial pipe (KDCOM) | Windows KD over encrypted UDP | Hypervisor GDB stub | DbgRpc process server (`dbgsrv -t tcp:port=...`) | Direct VM-process memory | Offline crash-dump file |
| Guest configuration | Kernel debugging enabled | Kernel network debugging enabled | None | A running `dbgsrv.exe` and a debuggable process | None | None |
| Host VM configuration | Serial socket | Reachable virtual NIC | Listening GDB stub | None | None | None |
| Execution control | Yes | Yes | Yes | Yes | No | No |
| Registers | Yes | Yes | Yes | Yes | No | Yes (crash context) |
| Memory reads | Yes | Yes | Yes | Yes | Yes | Yes |
| Kernel breakpoints | Yes | Yes | Yes | No | No | No |
| Usermode breakpoints | Yes | Yes | No | Yes | No | No |
| Hardware watchpoints | Yes | Yes | Yes | Yes (per thread) | No | No |
| Model-specific registers | Yes | Yes | No | No | No | No |
| Reboot / forced crash | Yes | Yes | No | No | No | No |
| Bugcheck stops | Reported by the target | Reported by the target | Trapped at `nt!KeBugCheckEx` | No | No | Read from the dump |
| [VTL1 inspection](../vbs/secure-kernel.md) (AMD64) | Host memory source only | Host memory source only | Yes | No | Yes | No |

## Debugging a user-mode process over a process server

`dbgsrv` attaches to one live user-mode process on a Windows machine instead
of a kernel, the way `cdb -premote` does. Start the process server on that
machine, then connect to it from any host ntoseye runs on:

```text
dbgsrv -t tcp:port=5005
ntoseye --backend dbgsrv --connect tcp:server=WINDOWS-HOST,port=5005 --pid 1234
```

To start the process under the debugger instead of attaching, replace
`--pid 1234` with `--create "notepad.exe"`. Either option selects the dbgsrv
backend, so `--backend dbgsrv` may be left out. The server is a 64-bit
`dbgsrv.exe`; AMD64 and ARM64 targets are supported over `tcp`
(`tcp:server=<host>,port=<port>`) and Windows named pipes
(`npipe:server=<host>,pipe=<name>`, or `npipe:pipe=<name>` for the local
machine), each with an optional `password=<secret>` (up to 12 UTF-16
characters, matching `dbgeng.dll`). The password is sent Base64-encoded, which
is cleartext, not encryption: anyone who can see the connection can read it.
A 32-bit (WOW64) process is supported on x64 Windows: `lm` lists its 32-bit
modules too, and `bp`, `t`, `p`, `k` and the disassembly work in its x86 code.
Hardware breakpoints (`ba`) are refused in such a process, since debug
registers set through an x86 thread's context never fire. WOW64 processes on
ARM64 Windows, a 32-bit (x86) process server, and the `ssl`, `spipe`, `1394`,
and `com` transports are refused with an explicit error.

Once attached, the session is the user-mode one a minidump session has — `lm`,
`~`, `r`, `bp`, `g`, `k`, `!peb`, `!teb`, `!dlls`, `!address` — with live
memory and live threads, while the kernel-only commands (`!process`, `!pcr`,
kernel `lm`) are refused because they need a kernel target. When the target
process exits, the REPL reports `process exited (0x...)`, DAP emits `exited`
and `terminated` events, and `ntoseye gdbserver` replies with `W<code>`.

On an ARM64 process, Windows reports a data watchpoint without the address that
was accessed, so a hit is attributed only while one data watchpoint is set;
with several set, the hit stops as a breakpoint exception at the instruction.

An x64 program on ARM64 Windows runs under emulation and is debugged as an
ARM64 process: breakpoints and steps in its x64 code work, and its x64 code
disassembles as x64, but registers keep their ARM64 names under the ARM64EC
mapping (`x0` holds `rcx`, `x1` holds `rdx`). Windows' own DLLs in such a
process are hybrids whose x64 callers enter the EC code, so break on the
`#`-prefixed function (`bp iphlpapi!#IcmpSendEcho2Ex`); the plain name is the
native ARM64 entry, which the program never runs. A hardware breakpoint needs
a 4-byte-aligned address, which x64 instructions often are not.

Quitting detaches from the process and leaves it running, including one that
`--create` started. This differs from `cdb`, whose `q` ends the process (its
`qd` detaches). An attach stops where `cdb` does, at the break-in thread's
breakpoint; `--create` stops at the process's creation, before the loader
maps its DLLs, so `bu` on a DLL that is not loaded yet fires once it is. If
the connection drops (or ntoseye is killed), the server detaches a process
ntoseye attached to, but ends one `--create` started. Several ntoseye sessions
can debug different processes behind one server; a second ntoseye on the same
machine that attaches to a process one already debugs fails at once.

The server checks which revision of its `IUserDebugServices` interface a client
speaks (`QueryInterface` with a code the interface generator derives) and
refuses a different one with `RPC_E_VERSION_MISMATCH`; ntoseye speaks the
revision `dbgeng.dll` 10.0.26100 implements (`IUserDebugServicesN`, code
654136), which is the one current `dbgsrv.exe` builds serve. Against a server
built from an older or newer interface it stops at that check with

```text
dbgsrv: the process server speaks a different IUserDebugServices revision than this build of
ntoseye: it refused revision 654136 with HRESULT 0x80010110. ...
```

Two operational notes, both measured against the SDK's own `dbgsrv.exe`:
`dbgsrv` must be allowed to open the process it debugs, and `cdb` from the same
SDK is the way to tell a server problem from a client one — if `cdb -premote
tcp:port=<port>,server=<host> -p <pid>` fails the same way, the server, not
ntoseye, is refusing the attach.

## Hypervisor setup

The host configuration depends on the hypervisor:

- [KVM/QEMU (including libvirt/virt-manager)](kvm-qemu.md)
- [VMware Workstation](vmware.md)
- [UTM (macOS, Apple Silicon)](utm.md)

## Supported live environments

You can debug any Windows 10/11 target that is reachable over the network with `kdnet` (see the [KDNET guide](kdnet.md)), and the `kdnet` backend has no hypervisor-specific parts. For the combinations in the table below, `ntoseye` also reads VM memory directly, configures the VM with `ntoseye configure`, and supplies the `gdb` and `memory` backends.

| Host OS | Hypervisor | Guest architecture | `kd` | `kdnet` | `gdb` | `memory` |
| --- | --- | --- | --- | --- | --- | --- |
| Linux | KVM/QEMU | AMD64 | Yes | Yes | Yes | Yes |
| Linux | VMware Workstation | AMD64 | Yes | Yes | Yes | Yes |
| macOS | UTM (QEMU/HVF) | ARM64 | Yes | Yes | Yes (see below) | Yes |
| Windows | QEMU | AMD64 | Yes | Yes | Yes | Yes |
| Windows | VMware Workstation | AMD64 | Yes | Yes | Yes | Yes |
| Windows | Hyper-V | AMD64 | Yes (COM pipe) | Yes | No | No |

We did not test these integrations with other hypervisors. Crash-dump analysis supports AMD64 and ARM64 dumps.

On Windows, the `kd` backend connects to a named pipe instead of a Unix socket (`--connect \\.\pipe\ntoseye-kd`, the default; a bare name is taken relative to `\\.\pipe\`), as QEMU's `-chardev pipe,id=kd,path=ntoseye-kd` creates, and the `memory` backend finds a running `qemu-system-*.exe` or `vmware-vmx.exe` by its process image. `ntoseye configure` has no hypervisor to edit there, so it prints the guest commands and the QEMU arguments instead: see the [KVM/QEMU guide](kvm-qemu.md#kd-over-a-named-pipe-windows-host).

Hyper-V has no GDB stub and no host-memory provider: use `kd` or `kdnet` with `--memory-source kd`. Hyper-V exposes a debug COM port as a named pipe that the debugger connects to (`Set-VMComPort -VMName <name> -Number 2 -Path \\.\pipe\<name>` in an elevated PowerShell, with `bcdedit /dbgsettings serial debugport:2 baudrate:115200` and `bcdedit /debug on` in the guest). Hyper-V destroys that pipe when the guest restarts and creates a new one under the same name; `ntoseye` re-opens it, so a live session survives a guest reboot. `kdnet` needs no Hyper-V-specific setup, and because there is no host memory source, VTL1 inspection is unavailable on Hyper-V.

On UTM, the `gdb` backend needs "Use Hypervisor" turned off, because QEMU versions before 10.1 abort the VM when a debugger enables guest debugging on HVF. If "Use Hypervisor" is on, `ntoseye` does not connect. If your QEMU version has the fix, set `NTOSEYE_GDB_ON_HVF=1` to override this check. The [UTM guide](utm.md) has the details. The other backends do not have this problem, because they do not ask the hypervisor for debug traps.

The initial KD/KDNET handshake times out after 8 seconds by default. For very slow guests, pass `--kd-handshake-timeout <seconds>` with a positive integer. It overrides `NTOSEYE_KD_TIMEOUT`, which still supplies the timeout when the option is omitted. This changes the initial handshake wait, not resume or other request timeouts.

## KDNET

The [KDNET guide](kdnet.md) has the guest, host, and hypervisor setup for the `kdnet` backend. In summary:

1. In the guest, run `kdnet.exe <host-ip> 50000`, which does all of the configuration and shows the key.
2. On the host, run `ntoseye --backend kdnet --kdnet-key <key>`.

## Memory sources

When possible, KD and KDNET read guest memory from the VM process on this host, and otherwise they read it through the target. To select the source, use `--memory-source auto|host|kd`. The [memory guide](../using/memory.md#where-reads-come-from) explains each source, writes, and paged-out memory.

## Memory introspection

The `memory` backend needs no debug transport configuration in the guest or in the VM:

```bash
ntoseye --backend memory
```

These functions are not available in this mode:

- execution control
- registers
- breakpoints
- bugcheck stops
- reload detection

`~N` and `~Ns` select processor N, so {command}`!idt`, {command}`!gdt`, {command}`!pcr`, and the other commands that read a processor's PRCB inspect that processor, as on a halted target. Its registers stay unavailable.

To see the backend's full feature matrix, run {command}`capabilities` in the REPL. Debug output is available, read from the kernel's DbgPrint buffer as with the `gdb` backend ([Debug output](../using/drivers.md#debug-output)).

You can still read threads. {command}`!thread`, {command}`!stacks`, {command}`!findstack`, {command}`!uniqstack`, and {command}`!process` with flag 4 walk the stack of each thread from the data that the thread saved on its kernel stack when it last stopped running. {command}`.thread` selects a thread the same way, and {command}`k`, {command}`.frame`, and {command}`r` of a selected frame then operate on that thread's stack. Each walk reads the stack again, as it is at that time.

A thread that is running on a processor at that moment has no stack to show, because its processor's registers are not available. The same is true on all backends while the target runs.

## Secure kernel (VTL1)

`.vtl 1` and {command}`!trustlets` need direct host memory, which these backends supply:

- the `memory` backend
- the `gdb` backend
- the `kd` and `kdnet` backends, while reads come from host memory

Only the `gdb` backend can stop, step, and break in VTL1. The [VBS overview](../vbs/index.md) shows what each backend supports in VTL1.
