# Python SDK

The `ntoseye` package gives standalone Python programs access to debugger inspection and run control. The native wheel is self-contained: it does not need a separate installation of `ntoseye`, and it installs the `ntoseye` command itself.

The package includes type stubs that are generated from the extension itself. Editor completion, type checkers, and docstrings describe the API.

## Install

```sh
pip install ntoseye
```

To build and install the extension from a checkout:

```sh
cd python
python3 -m venv .venv
. .venv/bin/activate
pip install maturin
maturin develop --release
```

## Attach and inspect

By default, `attach()` uses the `kd` backend. To use a different one, set `backend` to `kdnet`, `gdb`, `dbgsrv`, `memory`, or `dmp`, whichever applies to your target.

- `connect` gives the transport endpoint, or the dump path.
- The `kdnet` backend needs `key`.
- The `dbgsrv` backend debugs one live user-mode process through a DbgRpc process server: `connect` is `tcp:server=<host>,port=<port>` or `npipe:[server=<host>,]pipe=<name>` (with optional `,password=<secret>`), and exactly one of `process=<pid>` and `create="<command line>"` names what to debug. Its session is the user-mode one a minidump session is, with live memory and threads, and the kernel-only commands stay refused.
- The `memory` backend is passive and cannot stop or resume the guest. For run control, use `kd`, `gdb`, or `dbgsrv`.
- The `dmp` backend reads an offline dump.
- `kd_handshake_timeout` sets the initial KD/KDNET handshake wait in positive integer seconds, for example `ntoseye.attach("kd", kd_handshake_timeout=30)`. It is keyword-only and applies only to `kd` and `kdnet`. An explicit value overrides `NTOSEYE_KD_TIMEOUT`; `None` uses the environment variable or the 8-second default.

```python
import ntoseye

with ntoseye.attach(backend="kd") as dbg:
    proc = dbg.processes[1234]             # Process, keyed by PID
    print(proc.name, hex(proc.eprocess))
    print(proc.memory.read(proc.peb.addr, 16).hex() if proc.peb else "no PEB")
```

A live user-mode process, over a process server:

```python
with ntoseye.attach(
    backend="dbgsrv",
    connect="tcp:server=devbox,port=5005",
    process=4321,
) as dbg:
    print([m.name for m in dbg.modules])    # the process's own loader list
    print(hex(dbg.eval("@rip")), hex(dbg.eval("$tid")))
    print(dbg.command("~"))                 # the process's threads
```

On a live process, `dbg.memory`, `dbg.symbols`, `dbg.types`, and `dbg.modules` are the process's, and run control and breakpoints work as on a kernel target. An attach stops with a `Stop.Entry` at the break-in thread's breakpoint. A `create` stops with a `Stop.Entry` at the process's creation, before the loader maps its DLLs, and the next `run()` stops with a `Stop.Exception` at the loader's breakpoint. When the process ends, `run()` returns a `Stop.ProcessExited`. The SDK has no typed handles for the process's threads and registers: `dbg.user_dump` is `None`, and the kernel APIs (`dbg.processes`, `dbg.threads`, `dbg.cpus`) raise `NtoseyeError`. Read them with `dbg.eval("@rip")` and `dbg.eval("$tid")`, and with `dbg.command()` (`~`, `~3s`, `r`, `k`). A stop's `cpu`, `thread`, and `process` are `None`.

When the `with` block ends, or when you call `dbg.close()`, the debugger removes its breakpoints, resumes the guest, and ends the session, which releases the connection and the target's single-instance lock. You can then attach to the target again, but the old debugger and its handles raise `NtoseyeError` if you use them.
On a live process, closing detaches and leaves the process running, also one that `create` started.

A `Debugger` groups its API into namespaces instead of flat `inspect_*` methods.

| Namespace | Contents |
| --- | --- |
| `dbg.memory`, `dbg.physical` | Kernel virtual memory and guest-physical memory |
| `dbg.symbols`, `dbg.types`, `dbg.modules` | Kernel symbols, PDB types, and loaded modules |
| `dbg.processes`, `dbg.threads`, `dbg.cpus` | Processes, threads, and processors, each with a key |
| `dbg.breakpoints`, `dbg.exceptions` | Breakpoint handles and exception policies |
| `dbg.inspect`, `dbg.drivers` | System-wide reports and decoders, and driver objects |
| `dbg.secure_kernel` | The VBS secure kernel and its trustlets (VTL1). Read-only. |
| `dbg.hypervisor_partitions()` | The partitions and virtual processors of the Windows hypervisor. Read-only. |

`dbg.processes` is keyed by PID. If no process has that PID, `dbg.processes[pid]` raises `KeyError` and `.get(pid)` returns `None`. `dbg.processes.find(name)` returns a list of the processes whose image name matches exactly, ignoring case.

A process has views that use its own address space:

- `proc.memory`
- `proc.symbols`
- `proc.types`
- `proc.modules`
- `proc.threads`
- `proc.regions`
- `proc.heaps`

Use these views directly, without selecting or attaching to a global process.

`dbg.cpus` is the sequence of processors: `dbg.cpus[n]` is processor `n`, and `cpu.number` is its number. A `Cpu` decodes its processor's state: `pcr()`, `prcb()`, `irql()`, `idt()`, `gdt()`, and `cpuinfo()`. With `kd` or `kdnet`, `cpu.msr["IA32_LSTAR"]` reads a model-specific register and `cpu.apic()` the local APIC, as {command}`rdmsr` `/p` and {command}`!apic` do: KD runs these reads on the processor that reported the stop, so ntoseye switches the target to the processor you asked for and back. `dbg.inspect.interrupt_controllers()` returns the interrupt controllers and lines that {command}`!ioapic` shows, and `dbg.inspect.smbios()` the SMBIOS structures of {command}`!sysinfo` `smbios`, each with its fields by the specification's names.

Handles such as `Process`, `Module`, `Thread`, `Frame`, and struct cursors are stamped with the target generation. After a reboot (a `Stop.Reload` stop), discard the old handles and query them again, because an old handle raises `ntoseye.StaleHandleError` when you use it. Old handles stay hashable and printable, so a set or dict that holds them continues to work.

If your code caches raw addresses, use `dbg.generation` to detect a rebuild. `Breakpoint` handles are not stamped: breakpoints stay after a reboot, and ntoseye resolves symbolic breakpoints again in the new kernel.

### User-mode minidumps

The `dmp` backend also opens a Windows [user-mode minidump](../using/dumps.md#user-mode-minidumps) of one process. It has no kernel, so it has no `Process` or `Thread` objects, which stand for EPROCESS and ETHREAD. `dbg.user_dump` holds the process and threads the dump records instead, and is `None` on a kernel target:

```python
with ntoseye.attach("dmp", "powershell-exception.dmp") as dbg:
    dump = dbg.user_dump                                # None on a kernel target
    assert dump is not None
    print(dump.process.name, dump.process.pid)          # powershell.exe 4340
    for thread in dump.threads:                         # UserThread, keyed by TID
        print(hex(thread.tid), thread.name, thread.backtrace(limit=3)[0])
    exception = dump.exception                          # UserExceptionDetail or None
    if exception is not None:
        print(hex(exception.info.code), exception.symbol)  # 0xe0d7e5e1 kernelbase!RaiseException+0x8a
    frame = dump.exception_context()                    # the .ecxr registers, as a Frame
    report = dbg.inspect.triage()                       # what !analyze reports
    if report.failure_signature and report.culprit:
        print(report.failure_signature.bucket, report.culprit.subject.kind)
```

- `dump.process` has the PID, the image name, the PEB as an `ntdll!_PEB` cursor, and `memory`, `modules`, and `threads` views. `dbg.memory`, `dbg.symbols`, `dbg.types`, and `dbg.modules` are the process's too.
- `dump.threads[tid]` is a `UserThread`: its TID, name, TEB (an `ntdll!_TEB` cursor), captured `stack` (a `CapturedStack` with `start` and `size`), suspend count and priority, `times`, what the dump's thread-info stream records (start address, creation and exit times, CPU times, exit status, affinity; `None` without one), `registers`, `backtrace()`, and `last_error()`. `dump.current_thread` is the thread selected for inspection and `dump.exception_thread` the one that raised the exception.
- `dump.handles` lists the recorded handles, `dump.regions` the address-space regions with their use, and `dump.region(address)` the one holding an address; each is `None` when the dump does not record it. `dump.unloaded_modules` lists the modules the process had unloaded, and `dump.notes` what the parser dropped and why.
- `dump.process.decode_peb()` and a `UserThread`'s `decode_teb()` decode the PEB and TEB, as {command}`!peb` and {command}`!teb` do. `dbg.inspect.version().user_dump` and `dbg.inspect.time().user_dump` hold what {command}`vertarget` and {command}`.time` show. `dbg.inspect.triage()` returns the report of {command}`analyze`: `report.user` holds the exception, the process, and the faulting stack, and `report.culprit.subject` is a module, or, with `kind` `dynamic_code`, JIT-compiled code that no module holds.

Kernel APIs, such as `dbg.processes`, `dbg.threads`, `dbg.cpus`, `dbg.drivers`, and the kernel reports of `dbg.inspect`, raise `NtoseyeError` with `this needs a kernel target`. `dbg.physical` and address translation raise `NtoseyeError` too, because the dump has no physical memory or page tables. Run control, breakpoints, and writes are refused as in a kernel dump.

## Memory, symbols, and types

Each memory object uses one specific address space: `dbg.memory` is kernel virtual memory, `proc.memory` is the virtual memory of that process, and `dbg.physical` is physical memory without translation.

```python
kernel_fn = dbg.symbols["nt!KeBugCheckEx"]
proc_module = proc.modules["ntdll"]
print(hex(kernel_fn), proc_module.name, hex(proc_module.base))
print(dbg.memory.read(kernel_fn, 16).hex())
```

`dbg.symbols.import_image(path)` copies a PE file into the symbol cache under the key in its own header and returns its path there, as {command}`.fetchimage` `/f` does. Use it for an image that no symbol server has, such as the Windows hypervisor's `hvix64.exe`, whose stacks then unwind exactly ([VBS](../vbs/hypervisor-stops.md)).

To find a type, use `dbg.types[name]` or `proc.types[name]`. `Type.fields` maps names to `FieldInfo` layouts in offset order, and for an enum, `Type.values` maps member names to values. `.at(address)` makes a live cursor, and `.read()` returns a snapshot dictionary.

You can get the fields of a cursor as attributes. Pointer fields stay integer addresses, so to dereference a typed pointer, use `follow("Field")`. `address_of("Field")` gives the address of a field (C's `&cursor->Field`) for a watchpoint or a raw read.

`Type.walk(head, "Links")` follows an intrusive `_LIST_ENTRY` list and gives cursors to its records, and `cursor.walk("HeadField", "_RECORD", "Links")` does the same from a cursor.

```python
entry = proc.object                         # live _EPROCESS cursor
print(entry.Pcb.DirectoryTableBase)          # nested typed field access
links = entry["ActiveProcessLinks"]          # works even if a field name collides
params = proc.peb.follow("ProcessParameters") if proc.peb else None
if params is not None:
    print(params.CommandLine)
```

If the value of a PDB enum field is a defined member, the field returns a cached `IntEnum` member, and other values stay plain `int` values.

To read or assign a field with no risk of a name collision, use `cursor["Field"]`, because the usual `cursor.Field` form can find a cursor member first. A `Struct` cursor reads live data and stays tied to its original address space.

`memory.disassemble(address, count)` returns `DisasmRow` records. Besides the text (`asm`), each one has its `length`, its `mnemonic`, and its `operands` in order. A `DisasmOperand` has a `kind` (`register`, `memory`, `immediate`, `branch`, or `other`) and the fields for that kind: the register as written and the full register it is part of (`r8d` and `r8`), the base, index, scale, displacement, size, and segment of a memory operand, or the value of an immediate or a branch target. So code that follows instructions does not have to parse `asm`:

```python
for ins in dbg.memory.disassemble(kernel_fn, 8):
    for op in ins.operands:
        if op.kind == "memory" and op.base == "rsp":
            print(hex(ins.ip), ins.mnemonic, op.displacement, op.size)
```

## Secure kernel (VTL1)

:::{important}
VTL1 inspection is experimental. To see what it supports on which guests and hosts, read [VBS and the Windows hypervisor](../vbs/index.md).
:::

When VBS runs, `dbg.secure_kernel` is the secure kernel, which ntoseye finds in host memory the first time you use it. This works with the `memory` and `gdb` backends, and with `kd` or `kdnet` when they read host memory. If VBS does not run, or if the backend cannot get to VTL1 memory, `dbg.secure_kernel` raises `NtoseyeError`.

The `memory`, `symbols`, `types`, and `modules` views of the secure kernel use its system address space, in the same way that `proc.memory` uses the address space of a process. `trustlets` lists the processes of the secure kernel. Each trustlet has the same views, bound to its own address space, and its `process` attribute gives its NT side.

```python
sk = dbg.secure_kernel
head = sk.symbols["securekernel!SkpsProcessList"]
print(sk.memory.read_u64(head), [m.name for m in sk.modules])
for trustlet in sk.trustlets:                # LsaIso.exe, trustlet_id 1, ...
    print(trustlet.pid, trustlet.name, trustlet.trustlet_id, hex(trustlet.dtb))
```

These views are read-only, so writes raise `NtoseyeError`, as do operations that read the NT state about an address (`describe`, `page_in`, and `ptov`). A memory view does not have CPU registers, so `sk.eval("@rip")` always raises an error, even at a VTL1 stop.

Secure-kernel symbols resolve in these views and at live VTL1 stops, but not in NT address spaces. The public `securekernel.pdb` has no types, so to use an NT type, write the `nt!` prefix, for example `sk.types["nt!_LIST_ENTRY"]`. ntoseye does not list the user-mode modules of a trustlet.

### Breakpoints in secure-kernel code

With `backend="gdb"` on AMD64 QEMU/KVM, you can stop inside a loaded secure-kernel module with a hardware execution breakpoint, which does not change the code of the module.

```python
dbg.interrupt()
sk = dbg.secure_kernel
address = sk.symbols["securekernel!SkeSelectProcessAddressSpace"]
bp = dbg.breakpoints.add(address, hardware=True)
try:
    stop = dbg.run(timeout=10.0)
    if stop is not None and stop.hit(bp) and stop.cpu is not None:
        cpu = dbg.cpus[stop.cpu]
        print(stop.symbol, cpu.registers["rip"], cpu.registers["cr3"])
        print(dbg.command("k"))
finally:
    dbg.interrupt()
    bp.delete()
```

`dbg.cpus[stop.cpu].registers` shows the real stopped CPU. At a VTL1 stop it is read-only, and `stop.thread` and `stop.process` are `None` instead of the suspended NT thread and process. `run()` continues normally.

Hardware execution breakpoints support these options:

- Conditions
- `when=`
- Pass counts
- One-shot operation
- Processor filters

They share the hardware slots and resolve only once, and you must make them again after a reboot.

`step()`, `step_over()`, `step_out()`, `run(address=...)`, and `trace_calls()` work at VTL1 stops. In secure-kernel code, their temporary breakpoints are debug-register breakpoints in free slots, so these functions never patch the code.

ntoseye does not accept NT process and thread filters, software breakpoints, or data watches in secure modules. For more information, see [VTL1 limits](../vbs/secure-kernel.md#breakpoints-and-stepping-in-vtl1).

### Saved VTL state

Under VBS, idle vCPUs usually stop in the Windows hypervisor itself. For a vCPU that stopped there, `cpu.saved_vtl` lists the VTL states that the hypervisor saved for its virtual processor, VTL0 first, as the {command}`.vtlcxr` command does.

Each `SavedVtl` holds this data:

- The location where the VTL stopped: `rip`, `symbol`, and `rsp`.
- The control registers and the segment registers of the VTL.
- The last VM exit of the VTL: `exit_reason` and `exit_reason_name`, and its detail: `exit_qualification`, `exit_interruption_info`, and `exit_instruction_length`, as the Intel SDM defines them.
- `current`, which shows if this is the current VTL: the VTL that the hypervisor was entered from, or is about to enter.
- `host_rip` and `host_rsp`, the hypervisor's VM-exit entry point and the stack it runs on.
- `general_registers`, the guest's RAX to R15 at the last exit, a `dict` by register name (`saved.general_registers["rbx"]`), read where the hypervisor's entry code saved them. It is `None` except for the current VTL once the vCPU is past the entry code's stores, and when the entry code cannot be read. A vCPU that stopped on a breakpoint on `host_rip` has not saved them yet, and there they are its own registers. Experimental.
- `may_be_stale`, which is `True` when the vCPU is stopped on `host_rip` other than by a breakpoint there. KVM writes the eVMCS when it enters the hypervisor, and a stop from outside can fall between a VM exit and that entry, so the state may still describe the previous exit. The guest's general-purpose registers are then still in `cpu.registers`. A breakpoint on `host_rip` fires after the write, so its stop shows the current exit.
- `evmcs`, the physical address of the Enlightened VMCS that ntoseye read the state from.
- `hypercall`, for a `VMCALL` exit whose `general_registers` are known, the hypercall with its input decoded as {command}`!hvcall` shows it (a `DecodedHypercall`, below), else `None`.

The list needs the `hv-evmcs` enlightenment on the VM, and is empty without it or when the saved state fails validation. For more information, see [where NT left off under the hypervisor](../vbs/hypervisor-stops.md#where-nt-left-off-under-the-hypervisor).

Because ntoseye unwinds the NT thread on that vCPU from the saved VTL0 state, `backtrace()` walks the NT stack while `cpu.symbol` still gives a location in the hypervisor:

```python
for cpu in dbg.cpus:
    print(cpu.number, cpu.symbol)              # 0 hv+0x3a6bde
    for saved in cpu.saved_vtl:
        print("   ", saved.vtl, saved.symbol, saved.exit_reason_name)  # 0 nt!HalProcessorIdle+0xf HLT
    if cpu.thread:
        for frame in cpu.thread.backtrace(limit=5):
            print("   ", frame.symbol)              # nt!HalProcessorIdle+0xf, nt!PpmIdleDefaultExecute+0x2b, ...
```

`cpu.backtrace(limit=64, vtl=None)` walks the processor's own stack from its registers, whatever `.thread`, `.cxr` or `.frame` selected. On a vCPU halted in the hypervisor, these are the hypervisor's frames (`hv+0x3a6bde`, ...), as {command}`.cxr` and then {command}`k` show them, and they belong to no Windows thread. With `vtl`, the walk starts where that VTL left off, as the hypervisor saved it ({command}`.vtlcxr`): `vtl=0` walks the NT stack, and `vtl=1` the secure kernel's, whose symbols it loads first. A `vtl` needs the processor to be halted in the hypervisor, and raises `NtoseyeError` otherwise. Frames outside NT's address spaces have no locals.

```python
cpu = next(cpu for cpu in dbg.cpus if cpu.saved_vtl)
print([frame.symbol for frame in cpu.backtrace(limit=4)])         # ['hv+0x3a6bde', 'hv+0x218fbd', ...]
print([frame.symbol for frame in cpu.backtrace(limit=4, vtl=1)])  # ['hvcall!VtlReturn64+0xd', 'securekernel!SkpReturnFromNormalMode']
```

A processor that runs a guest partition's VP, such as WSL2's, enters the hypervisor for that VP's exits. `cpu.serving` is that VP, as the stop header's `serving` line names it, or `None` when the processor runs one of the root partition's VPs. A `ServedVp` has `partition_id`, `vp_index`, `vtl`, `rip` (where that VTL left off), `current` (whether the processor handles this VP's exit now, rather than having run it last), `exit_reason` and `exit_reason_name`, `general_registers`, and `hypercall`, each as in `SavedVtl`.

A `DecodedHypercall` has the hypercall input value (`input_value`, RCX), `code`, `name` (the TLFS name, or `None`), `fast`, `variable_header_size` (in qwords), `nested`, `rep_start` and `rep_count`, and `input_gpa` and `output_gpa` (`None` for a fast call). `fields` lists the fields of the input as the Hyper-V TLFS lays them out, each a `HypercallField` with `name`, `offset`, `size`, `value`, and `meaning` (a name for the value, such as `HV_PARTITION_ID_SELF`, `VPs 0-3`, or a register's TLFS name, or `None`). `elements` lists a rep call's input list, each a `HypercallElement` with its `index` and its `fields`. `decoded` is `False` for a call whose layout ntoseye does not know, whose `fields` are then raw qwords (`Input[0]`, ...), and `unavailable` says why some of the input is missing: an unreadable input page, or an XMM fast call's XMM registers when their saved values are not known. `summary` is the one-line form of the stop header ([VBS](../vbs/hypercalls.md#hypercall-breakpoints-and-decoding)).

```python
bp = dbg.breakpoints.add_hypercall("HvCallFlushVirtualAddressList")
stop = dbg.run(timeout=10.0)
bp.delete()
assert stop is not None and stop.cpu is not None, "no flush in 10 s"
cpu = dbg.cpus[stop.cpu]
served = cpu.serving
calls = [served.hypercall] if served and served.current else [s.hypercall for s in cpu.saved_vtl if s.current]
for call in filter(None, calls):
    print(call.summary)                         # hypercall 0x0003 HvCallFlushVirtualAddressList rep 0/2
    for field in call.fields:
        print("   ", field.name, hex(field.value), field.meaning)
    for element in call.elements:
        print("   ", element.index, [hex(field.value) for field in element.fields])
```

### Hypervisor partitions

`dbg.hypervisor_partitions()` lists the partitions of the Windows hypervisor, root first, as {command}`!hvpartitions` and {command}`!hvvps` do. Each call walks them again. Each partition has `address`, `id`, `parent_id` (`None` for the root partition), `privileges`, `privilege_names` (the TLFS names of the set privileges), and `virtual_processors`. Each VP has `index`, `address`, `processors` (an `HvProcessor` with the `number` and processor `block` of each processor whose current VP it is), `vtl` (the VTL that it runs or last ran in), and `vtls`, a `dict` from each VTL enabled on the VP to a `HypervisorVtl`. A `HypervisorVtl` has `level`, `context` (the hypervisor's context object), and, from the VTL's eVMCS, `vmcs` (its physical address), `ept_pointer`, `rip`, and `exit_reason`, which are `None` without `hv-evmcs` or for a VP that has not started. All of these have `to_dict()`.

`vtl.translate(gpa)` translates a guest physical address through the VTL's EPT, as {command}`!hvept` does. It returns an `EptMapping`, with `host_physical`, `page_size`, `read`, `write`, `execute`, `user_execute` (`None` without mode-based execute control), `memory_type`, and the `entries` of the walk, or `None` when no entry maps the address. `vtl.read(address, size, physical=False)` reads the memory of the VTL's guest, as {command}`!hvd` does: guest virtual memory through the VTL's page tables, or guest physical memory, both through its EPT. `vtl.translate_virtual(address)` returns the `(guest_physical, host_physical)` addresses of a guest virtual address, or `None`. `vtl.disassemble(address, count, physical=False)` disassembles the VTL's guest code from the same memory, as {command}`!hvu` does, into `DisasmRow` records like `memory.disassemble()`. It decodes 64-bit code when the VTL left off in IA-32e mode with a 64-bit code segment, else 32-bit code, and raises `NtoseyeError` for real-mode or 16-bit code. There are no symbols for a guest, so comments are addresses. The listing stops at the first unreadable page, so it can be shorter than `count`; it raises `NtoseyeError` when the first instruction is unreadable. `vtl.vmcs_fields()` reads the VTL's eVMCS as a `Record` whose fields are the TLFS field names (`fields.guest_rip`), as {command}`!hvvmcs` shows them. `vtl.msr_intercepts()` decodes which `RDMSR`s and `WRMSR`s of the VTL exit, as `!hvvmcs -msr` does: an `MsrIntercepts` with `every` (`True` when the controls use no MSR bitmap, so every access exits), the bitmap's physical address `bitmap`, the `read` and `write` ranges that exit (each an `MsrRange` with `first`, `last`, and the `names` of the architectural MSRs in it), and `read_without_exit` and `write_without_exit`, the MSRs ntoseye names that the VTL accesses without an exit. MSRs outside the bitmap's 0x0-0x1fff and 0xc0000000-0xc0001fff always exit. `vtl.io_intercepts()` does the same for I/O instructions, as `!hvvmcs -io` does: an `IoIntercepts` with `every` and the `ports` ranges that the I/O bitmaps intercept, which are empty when no I/O instruction exits. `dbg.hypercalls()` lists the hypervisor's hypercall table, as `!hvcalls -a` does: a `Hypercall` for each call code with `code`, `name` (the TLFS name, or `None`), `implemented`, `rep`, `variable_header`, the input and output sizes, and `handler`. `vp.ept_differences()` lists the ranges that VTL0's and VTL1's EPTs map differently, as {command}`!hveptdiff` does: an `EptDifference` with `start`, `end` (exclusive), and `vtl0` and `vtl1`, each VTL's access as text such as `"r-x"`, or `None` where that VTL maps nothing.

```python
root = dbg.hypervisor_partitions()[0]
for vp in root.virtual_processors:
    for vtl in vp.vtls.values():
        print(vp.index, vtl.level, hex(vtl.context), vtl.vmcs and hex(vtl.vmcs), vtl.ept_pointer and hex(vtl.ept_pointer))

gpa = dbg.memory.translate(dbg.symbols["nt!KeBugCheckEx"])
assert gpa is not None
for vtl in root.virtual_processors[0].vtls.values():
    print(vtl.level, vtl.translate(gpa))     # EptMapping(host_physical=..., read=True, write=False, execute=True, ...) in VTL0 under HVCI

guest = dbg.hypervisor_partitions()[1].virtual_processors[0]
vtl = guest.vtls[guest.vtl]
if vtl.rip is not None:
    for ins in vtl.disassemble(vtl.rip, 4):  # where the guest's VP left off
        print(hex(ins.ip), ins.asm)
```

This needs the `hv-evmcs` enlightenment or a vCPU that is stopped in the hypervisor, and an Intel host, and it raises `NtoseyeError` if ntoseye does not recognize the hypervisor build ([supported builds](../vbs/partitions.md#how-ntoseye-finds-them)). This feature is experimental.

`dbg.breakpoints.add_hypercall(call, partition=None, vp=None)` sets a breakpoint that stops on a hypercall, as {command}`!hvbp` does ([how](../using/breakpoints.md#hypercall-breakpoints)). `call` is a call code or a name (`"HvCallPostMessage"`, or `"HvCall0004"` for a code the TLFS does not name), `partition` a partition `id`, and `vp` a VP `index` in that partition. It also takes the keyword arguments of `add()` except `hardware`, `process`, and `thread`. ntoseye resumes past the hits of other callers and other codes before a `when=` callback runs, and a hit whose caller it cannot tell stops. A `condition=` sees the caller's registers and reads the caller's memory, as the condition of {command}`!hvbp` does, so `condition="$pqwo(rdx) == 0x102248000"` tests the first field of a slow call's input. `bp.hypercall` is the filter, a `HypercallFilter` with `code`, `name`, `partition`, and `vp`, or `None` for other breakpoints. It needs the `gdb` backend, and it raises `ValueError` for an unknown name, a `vp` without a `partition`, or a partition or VP that the hypervisor does not have. This feature is experimental.

```python
guest = next(p for p in dbg.hypervisor_partitions() if p.parent_id is not None)
bp = dbg.breakpoints.add_hypercall("HvCallSendSyntheticClusterIpi", guest.id)
stop = dbg.run(timeout=10.0)
if stop is not None and stop.hit(bp):
    print(stop.cpu, bp.hypercall)
```

A `when=` callback reads the caller through `dbg.cpus[stop.cpu].hypercall_caller()`, as `!hvcall` finds it: a `HypercallCaller` with the caller's `partition_id`, `root`, `vp_index` and `vtl`, its `registers` at the `VMCALL` (a `dict` of what a condition sees), the decoded `hypercall`, and `read(address, size, physical=False)`, which reads the caller's memory as a condition does. It works at any stop in the hypervisor, and is `None` on a vCPU that is not halted there or whose caller is unknown. This callback stops only for the flushes of one address space:

```python
def in_space(stop: ntoseye.Stop) -> bool:
    if stop.cpu is None:
        return True
    caller = dbg.cpus[stop.cpu].hypercall_caller()
    if caller is None or caller.hypercall is None or caller.hypercall.fast:
        return True
    space = caller.read(caller.registers["rdx"], 8, physical=True)
    return int.from_bytes(space, "little") == 0x102248000

dbg.breakpoints.add_hypercall("HvCallFlushVirtualAddressList", guest.id, when=in_space)
```

`dbg.breakpoints.add_exit(reason, partition=None, vp=None)` sets a breakpoint that stops on a VM exit, as {command}`!hvexit` does ([how](../using/breakpoints.md#vm-exit-breakpoints)). `reason` is a basic exit reason or its name (`"rdmsr"`, `"ept_violation"`), and the other arguments are those of `add_hypercall()`. `Breakpoint.vm_exit` gives what the breakpoint stops on, and `dbg.cpus[stop.cpu].hypercall_caller()` gives the caller at the stop, with its `registers` at the exit:

```python
bp = dbg.breakpoints.add_exit("rdmsr", partition=1)
stop = dbg.run(timeout=10.0)
caller = dbg.cpus[stop.cpu].hypercall_caller() if stop is not None and stop.cpu is not None else None
if caller is not None:
    print(caller.vp_index, hex(caller.registers["rcx"]))
bp.delete()
```

### Memory of a vCPU

`cpu.memory` reads through the page tables that the vCPU has loaded, whatever their owner. These page tables can be:

- The page tables of the kernel or of a process, as for `dbg.memory` or `proc.memory`.
- A VTL1 root, as for `sk.memory`.
- The address space of the hypervisor, where `hvix64` is mapped, for a vCPU that stopped in the Windows hypervisor.

It uses the root that is loaded when you read `cpu.memory`. A root outside NT and VTL1 is read-only, as VTL1 is: writes, `describe`, `page_in`, and `ptov` raise `NtoseyeError`, and `search` reports its matches as `foreign`.

```python
cpu = next(cpu for cpu in dbg.cpus if cpu.saved_vtl)
hv = cpu.memory                                 # the hypervisor's address space
if cpu.rip is not None:
    print(hex(hv.dtb), hv.translate(cpu.rip))
    print(hv.disassemble(cpu.rip, 4))
```

## Run control and breakpoints

`run(timeout=None)` resumes the target and waits, and `wait(timeout=None)` waits without resuming it. Both return a `Stop` when ntoseye sees a stop, or `None` when the timeout expires. Timeouts are in seconds, and `None` waits with no time limit, so `run(timeout=0)` resumes the target without waiting.

`run(address=addr)` runs to a temporary breakpoint at an address or a symbol, as {command}`g` with an address does, and `run(disposition="handled")` or `"not_handled"` resumes past an exception stop as {command}`gh` and {command}`gn` do. `interrupt()` breaks in and returns a `Stop`.

### Steps

`step()`, `step_over()`, `step_out()`, and `run(address=...)` give synchronous run control:

- `step(until="call")` steps to the next call instruction, and the values `"ret"` and `"branch"` step to the next instruction of that type.
- `step(until=addr)` and `step_over(until=addr)` single-step to an address instead of running there, into or over calls.

A step-until walk executes the current instruction before it looks for a match, as {command}`pc` and {command}`pt` do, so a second call moves on from a match instead of returning at once.

`step_over()` across a call and `step_out()` stop only when the stepping thread returns, so if that thread waits, the step waits as long.

A step-until walk (`until=`) also follows the thread that it started in, and so does `trace_calls()`. If an interrupt switches that thread out during a step, the walk waits until the thread executes that instruction at the same call depth, on any vCPU. If the thread exits first, the walk fails with an error that says so, and `trace_calls()` ends as `failed`.

These functions have a `timeout=` argument in seconds. When the timeout expires, the function interrupts the target at its current location and returns that stop, a `Stop.Interrupt`. A `Stop.Step` from a walk means it got where it was going. Under VBS, an interrupted vCPU can be in the Windows hypervisor, where steps are refused until the target resumes.

`trace_calls()` records the call tree until the current function returns, the same as {command}`wt`. Because it follows its thread too, a trace can wait a long time on a busy guest when other threads keep reaching an instruction before the traced one. `trace_calls(timeout=...)` ends it as `interrupted` when the time runs out, with the target halted where the trace got to and the tree it recorded so far.

### Stops

While the target is stopped, its stop stays current until the target moves again. `dbg.stop`, `wait()`, and `interrupt()` all return this stop, and reading it does not consume it.

A `Stop` is a record of why the target stopped, taken at the stop. Every stop has `rip`, `symbol`, `cpu`, `thread`, `process`, `inspection_process`, `vtl`, and `partition`. Each kind of stop is a subclass of `Stop` that adds its own part, which is never `None` there:

| Class | Part | Stops on |
| --- | --- | --- |
| `Stop.Breakpoint` | `breakpoint`, a `BreakpointHit` | a breakpoint or a watchpoint |
| `Stop.Exception` | `exception`, an `ExceptionStop` | a Windows exception |
| `Stop.ModuleLoad`, `Stop.ModuleUnload` | `module`, a `ModuleInfo` | a module filter set to `break` |
| `Stop.Bugcheck` | `bugcheck`, a `BugcheckInfo`, or `None` when the transport did not decode it | a bugcheck |
| `Stop.Reload` | `reload`, a `ReloadStop` | the target rebooted, or ntoseye found its kernel again |
| `Stop.ProcessExited` | `exit_code` | a live user-mode process (`dbgsrv`) ended |
| `Stop.Step` | | a completed step, or `run(address=...)` reaching its address |
| `Stop.Interrupt` | | a break-in, or a timed-out step |
| `Stop.Entry` | | nothing since the debugger attached |

`isinstance()` and `match` tell them apart, and narrow the type, so a type checker knows that `stop.breakpoint` exists after `case Stop.Breakpoint()`. `stop.kind` names the class in snake case (`"breakpoint"`, `"module_load"`, ...).

`stop.hit(bp)` tells whether breakpoint `bp` stopped the target, also for a one-shot breakpoint that the hit deleted. A crash dump that you open with `backend="dmp"` is stopped at its bugcheck, so its `dbg.stop` is a `Stop.Bugcheck`. For the analysis that {command}`!analyze` makes of it, call `dbg.inspect.bugcheck()`.

The parts are records, not live handles. The collections take them as keys: `dbg.threads[stop.thread]`, `dbg.processes[stop.process]`, and `dbg.modules[stop.module]`. `stop.cpu` is the number of the processor that stopped, so `dbg.cpus[stop.cpu]` is its `Cpu`; it is `None` on a user-mode minidump, which has no processors.

```python
from ntoseye import Stop

bp = dbg.breakpoints.add("nt!NtCreateFile")
match dbg.run(timeout=10.0):
    case None:
        print("still running")
    case Stop.Breakpoint(breakpoint=hit) as stop if stop.hit(bp):
        print("hit", hit.symbol, stop.thread)
        if stop.thread is not None:
            print(dbg.threads[stop.thread].backtrace(limit=4))
    case Stop.Exception(exception=raised):
        print("exception", hex(raised.code))
    case stop:
        print("stopped:", stop.kind)
```

### Exceptions and module loads

`dbg.exceptions.set(code, mode=...)` sets an exception policy, for example for `"av"` or `0xC0000005`, as the REPL's {command}`sx` commands do, and returns it. `dbg.exceptions.set_module_event(event, module, mode=...)` sets a module filter: `event` is `"ld"` for loads or `"ud"` for unloads, and `module` a module name, or `None` for every module. `dbg.exceptions.module_events` lists the module filters, each with its `event`.

With a `"break"` load filter, the load of a matching kernel module stops the target with a `Stop.ModuleLoad`, whose `module` is the loaded module's `ModuleInfo`; `dbg.modules[stop.module]` gives its `Module`. The stop occurs before the module's `DriverEntry` runs, and the deferred breakpoints in the module are already armed. A `"break"` unload filter stops with a `Stop.ModuleUnload` after the driver's unload routine has run, while the module is still listed.

```python
dbg.exceptions.set_module_event("ld", "mydriver", mode="break")
stop = dbg.run()
if isinstance(stop, Stop.ModuleLoad):
    print(stop.module.name, hex(stop.module.base))
    dbg.breakpoints.add("mydriver!MyDispatchCreate")
```

### Breakpoint handles and conditions

`dbg.breakpoints` is a live collection that you can iterate over, keyed by breakpoint ID. `dbg.breakpoints.watch(...)` returns a `Breakpoint` too, whose `watch_access` and `watch_length` say what it watches. A one-shot breakpoint leaves the collection once it fires: its handle's `valid` is `False` and `delete()` does nothing. A breakpoint handle owns its state: to change it, set `bp.enabled`, `bp.condition`, or `bp.pass_count`, and to remove the breakpoint, call `bp.delete()`.

`add()` accepts a debugger-expression condition with `condition=` or a Python predicate with `when=`:

```python
bp = dbg.breakpoints.add(
    "nt!NtCreateFile",
    when=lambda stop: stop.process is not None and stop.process.pid == 1234,
)
```

A `when` callback runs on the thread that waits in `run()`, `wait()`, `step()`, `step_over()`, or `step_out()`, and receives the `Stop`.

- If the callback returns false, ntoseye resumes past the hit. For a step, the step continues.
- If the callback raises an exception, ntoseye returns the hit and puts the error in `stop.breakpoint.condition_error`.

The callback must not resume or step the target, or add or delete breakpoints, and ntoseye raises an error if it does. If the breakpoint hits when no call waits, the target stays stopped until a later wait.

`command()` keeps the REPL behavior and does not call `when` predicates, so a hit during a command that resumes the target stops the target there.

The `condition=` argument is a debugger expression, not a Python callback. A breakpoint can have a `condition=` or a `when` callback but not both, so assigning to `bp.condition` while a `when` callback is attached raises `ValueError`.

### Threads and Ctrl+C

The session runs on its own thread, and you can use a `Debugger` from any Python thread. The session thread runs the calls one at a time, and calls that wait (`run()`, `wait()`, and a `command()` that resumes the target) release the GIL so that other threads continue to run.

Ctrl+C (`KeyboardInterrupt`) stops a wait, a step, or a trace early, and the call raises `KeyboardInterrupt`. After an interrupted `run()` or `wait()`, the target continues to run until you call `interrupt()`. During a `command()` that resumes the target, Ctrl+C breaks in as in the REPL, and the call then raises `KeyboardInterrupt` with the target stopped.

Between calls, the session thread continues to service the guest. It immediately resumes hits in the wrong process and hits where the `condition=` is false, so the guest does not stay frozen until your next call.

## Commands, errors, and build identity

`dbg.command(line, timeout=None)` runs a REPL command and returns its text output. The REPL state, including aliases, the radix, and `$vars`, stays between calls. If a command resumes the target, `timeout` is the time limit for the stop, which is then available as `dbg.stop`.

For structured results, use the typed SDK methods, for example `dbg.inspect.triage()` instead of parsing the output of `dbg.command("!analyze -v")`.

All SDK exceptions derive from `ntoseye.NtoseyeError`:

- `MemoryAccessError` reports a guest range that is not readable, or only partly readable.
- `TargetRunningError` means that the operation needs a stopped target.
- `SymbolNotFoundError` also derives from `LookupError`.
- `StaleHandleError` identifies a handle from before a reboot.

The SDK raises `ValueError` before it touches the target when an argument is not one of its fixed choices, for example `backend="windbg"` or `until="calls"`, or when a combination of arguments is not valid, for example `backend="kdnet"` without `key`.

Decoded results, for example `dbg.inspect.pci()`, `thread.inspect()`, a `FieldInfo`, a `Symbol`, or a `MemoryRegionInfo`, are records with one typed property for each field, so an editor can complete the property names and a type checker finds a misspelled name. [Results](../reference/sdk/index.md#results) lists each property.

A result always has every field of its class. If a field does not apply, its value is `None`, or empty or false where the documentation of the field says so. A field with a fixed set of values is typed as a `Literal` of its snake-case names (`"nonpaged"`, `"kernel_module"`), so a type checker catches a misspelled value.

Records are values, like frozen dataclasses: two records are equal when they are of the same class and their fields are equal, an unchanging record is hashable, and `match` takes their fields positionally in declaration order or by keyword (`case ModuleInfo(name="nt")`). They are not mappings, so read a field as an attribute; `to_dict()` returns the fields as plain nested `dict`s, for JSON or to iterate over them. A record whose kinds carry different fields, such as `Stop`, has a nested subclass for each kind, as `Stop.Breakpoint` above.

A handle (a process, a thread, a module, a CPU, a driver, a breakpoint, and the others) has its record's fields as properties too, and the record itself as `info`; `to_dict()` is `info`'s. Two handles are equal when they name the same object, and a collection takes the handle's record as a key: `dbg.threads[stop.thread]`. Iterating over a collection walks a fresh list.

Where an argument is a kernel address, a handle of the object at that address works too: `dbg.memory.read(proc, 16)` reads the `EPROCESS`, and `dbg.types["nt!_ETHREAD"].at(thread)` is a cursor on a thread's `ETHREAD`. A process or thread stands for its `EPROCESS` or `ETHREAD`, a module for its base, a driver or device for its object, and a heap for its address. The handle must come from the same debugger.

Options are keyword-only: the subject of a method (an address, a name, a record) is positional, and its modes and flags are named, as in `dbg.inspect.pool_usage(sort="paged")` or `dbg.step(until="call")`.

`ntoseye.build` is the commit stamp in the compiled extension: `<commit>`, `<commit>-dirty`, or `unknown`. After you rebuild, compare this value if a long-lived Python interpreter might still have an older native module loaded.

## REPL custom commands

Scripts can also add commands to the REPL that use the same API through a borrowed `Debugger`. For more information, see [custom REPL commands](commands.md).
