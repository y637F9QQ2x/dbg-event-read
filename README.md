# dbg-event-read

Reads arbitrary memory from a target process through the CPU register state saved at each breakpoint. A reader loop inside the target loads memory into registers and executes `INT3`; the kernel saves the registers on its stack and the debugger reads them with `NtGetContextThread`, producing zero `READVM_REMOTE` ETW-TI events for the entire data transfer.

## Primitive Chain

This BOF chains two undocumented kernel behaviors in the Windows debug subsystem:

1. **Register state saved at the breakpoint, read with `NtGetContextThread`.**
   When a thread hits an `INT3` breakpoint, the kernel saves the register state on the kernel stack: the volatile registers in a `KTRAP_FRAME` and the non-volatile registers in a `KEXCEPTION_FRAME`. `DbgkForwardException` builds a `DBGKM_APIMSG` that carries only the exception record and delivers it through the debug port; the message holds no register values. The register values remain in the saved kernel state, and the debugger reads them with `NtGetContextThread`, which assembles all 14 general-purpose registers and XMM0-XMM15 into a `CONTEXT`. This path does NOT go through `MmCopyVirtualMemory` or `NtReadVirtualMemory`, so no `READVM_REMOTE` event fires.

2. **Silent resume via NtDebugContinue.**
   When `NtDebugContinue` is called with `DBG_CONTINUE` after `EXCEPTION_BREAKPOINT`, the kernel resumes the excepting thread at the instruction following `INT3` without issuing any `NtSetContextThread` call. No `EtwTiLogSetContextThread` event fires.

**Combined operation:** A small position-independent reader loop is placed into the target process via a shared section (local RW view for writing, remote RX view for execution - strict W^X). Each loop iteration loads 368 bytes from the target address into registers (14 GPRs x 8 bytes = 112 bytes, plus 16 XMM registers x 16 bytes = 256 bytes), then executes `INT3`. The debugger (this BOF) receives the breakpoint event via `NtWaitForDebugEvent`, reads the saved registers with `NtGetContextThread`, extracts 368 bytes from the register fields, calls `NtDebugContinue` to resume, and repeats until all requested data has been retrieved.

The entire data flow from source address to operator output generates zero `READVM_REMOTE` or `WRITEVM_REMOTE` ETW-TI events.

## Usage

### Arguments

| # | Type | Description |
|---|------|-------------|
| 1 | int | Target PID |
| 2 | int | Source address, low 32 bits |
| 3 | int | Source address, high 32 bits |
| 4 | int | Number of bytes to read (maximum 16 MB) |

The 64-bit source address is split into two 32-bit integers (low, high) for maximum loader compatibility.

### Cobalt Strike

```
beacon> inline-execute /path/to/dbg_event_read.x64.o 1234 0xDEAD0000 0x00007FF6 4096
```

Argument packing (Aggressor):

```
$args = bof_pack($bid, "iiii", $pid, $addr_lo, $addr_hi, $byte_count);
beacon_inline_execute($bid, $bof_data, "go", $args);
```

### COFFLoader64

```
COFFLoader64.exe go dbg_event_read.x64.o <pid> <addr_lo> <addr_hi> <byte_count>
```

### cli4bofs

```
cli4bofs exec dbg_event_read.x64.o <pid> <addr_lo> <addr_hi> <byte_count>
```

### No-argument guard

Running with no arguments on either loader exits cleanly with error code 0 and prints `no args`. No crash, no access violation.

## OPSEC Profile

### Syscall discipline

- All NT API calls dispatched via **indirect syscalls** (Hell's Hall SSN resolution + `syscall;ret` gadget within ntdll).
- **Return address spoofing** via naked x64 trampoline (`spoof.h`). The spoofed return address points to a legitimate `ret` gadget within ntdll.
- Module and export resolution via PEB walk + DJB2 hash. **Zero plaintext API name or DLL name strings** in the COFF object.
- No DFR symbols (`NTDLL$...`, `KERNEL32$...`, `KERNELBASE$...`) in the COFF symbol/relocation tables.
- COFF stripped with `objcopy --strip-unneeded`.
- External symbols limited to: `BeaconPrintf`, `BeaconOutput`, `BeaconDataParse`, `BeaconDataInt`.

### ETW-TI kernel events generated

| Event | Triggered | Triggering operation | Notes |
|-------|-----------|---------------------|-------|
| `READVM_REMOTE` | **No** | N/A | The data transfer reads the register state the kernel saved on its stack at the breakpoint, through `NtGetContextThread`. It makes no `NtReadVirtualMemory` call and never reaches `MmCopyVirtualMemory`, so the `READVM_REMOTE` logger is not reached. |
| `WRITEVM_REMOTE` | **No** | N/A | Shellcode is written to a local shared section view (RW), not to remote process memory. |
| `PROTECTEXECVM` | **No** | N/A | No `NtProtectVirtualMemory` calls. The shared section is mapped directly as RX in the remote process. |
| `SetContextThread` | **No** | N/A | `NtDebugContinue(DBG_CONTINUE)` resumes the thread without calling `NtSetContextThread`. |
| `QueueApcThread` | **No** | N/A | The BOF makes no `NtQueueApcThread` call. `NtGetContextThread` runs a kernel-internal APC in the reader thread, which is not this event. |
| `MapViewRemote` | **Yes** | `NtMapViewOfSection` into target process | Fires when the shared section is mapped as RX into the remote process. Lower monitoring priority than the five events above, but still recorded. |
| Thread creation | **No** | `NtCreateThreadEx` in target process | ETW-TI has no thread-creation event. The reader thread is observed through `PsSetCreateThreadNotifyRoutine` callbacks and Sysmon Event ID 8, not through ETW-TI. |

### Minifilter IRPs generated

None. This BOF performs no file I/O. All operations are in-memory (shared sections, debug port messages, register state).

### Kernel callbacks triggered

| Callback | Triggered | Notes |
|----------|-----------|-------|
| `ObRegisterCallbacks` | **Yes** | Fires at `NtOpenProcess` (handle creation with mask 0x0C0A) and at `NtCreateThreadEx` (thread handle creation). EDR kernel callbacks inspect the access mask at handle creation time. |
| `PsSetCreateThreadNotifyRoutine` | **Yes** | Fires when `NtCreateThreadEx` creates the reader thread in the target process. |
| `PsSetCreateProcessNotifyRoutine` | No | No process creation. |
| `PsSetLoadImageNotifyRoutine` | No | No image loading. The shared section is not an image section. |
| `CmRegisterCallbackEx` | No | No registry operations. |

### Handle access masks

| Handle | Access mask | Hold duration |
|--------|-------------|---------------|
| Target process | `PROCESS_SUSPEND_RESUME \| PROCESS_CREATE_THREAD \| PROCESS_VM_OPERATION \| PROCESS_QUERY_INFORMATION` (0x0C0A) | Held for the entire operation (debug attach through data collection). Closed in cleanup. |
| Debug object | `DEBUG_ALL_ACCESS` (0x001F) | Created at start, held through data collection. `KillOnExit` set to FALSE before close. |
| Shared section | `SECTION_ALL_ACCESS` (0x000F001F) | Created for shellcode delivery. Closed after both views are mapped. |
| Reader thread | `THREAD_ALL_ACCESS` (0x001FFFFF) | Returned by `NtCreateThreadEx`. Used for `NtGetContextThread` calls during data collection. Terminated and closed in cleanup. |

Note: `THREAD_ALL_ACCESS` is a broad mask. It is the default return from `NtCreateThreadEx`, not explicitly opened with this mask. `NtGetContextThread` requires `THREAD_GET_CONTEXT` (0x0008), which is included. The broad mask may trigger `ObRegisterCallbacks` rules that flag non-minimal thread access.

### User-mode hook status

| Layer | Status |
|-------|--------|
| User-mode ntdll hooks | Avoided via indirect syscalls (Hell's Hall + `syscall;ret` gadget within ntdll). |
| Return address validation | Spoofed via `spoof.h` trampoline. Return address on the stack points within ntdll. |
| Kernel ETW-TI | Not suppressed. By design, this BOF minimizes the number and type of kernel events rather than attempting suppression. The key property is the absence of `READVM_REMOTE` during data transfer. |
| Kernel ETW call stack collection | Not affected by user-mode spoofing. Kernel-side stack capture (Elastic Security Labs) sees the true caller. |

### Sigma rule / detection logic mappings

| Rule / Detection logic | Applicability | Notes |
|------------------------|---------------|-------|
| Sysmon Event ID 8 (CreateRemoteThread) | **Applicable** | `NtCreateThreadEx` creates a thread in the target process. Start address points to a shared section (MEM_MAPPED), not standard module code. |
| Debug API usage monitoring | **Applicable** | `NtCreateDebugObject`, `NtDebugActiveProcess`, `NtWaitForDebugEvent` are uncommon outside debuggers. Sequences of debug API calls from non-debugger processes are high-signal. |
| Cross-process handle with `PROCESS_CREATE_THREAD` | **Applicable** | The process handle includes `PROCESS_CREATE_THREAD` (0x0002). Rules monitoring this access right will match. |
| `NtReadVirtualMemory` / `ReadProcessMemory` monitoring | **Not applicable** | The data transfer does not use these APIs. Rules keyed specifically on VM read syscalls will not match. |
| Unbacked executable memory (MEM_MAPPED + RX) | **Applicable** | The shared section in the target is `MEM_MAPPED + PAGE_EXECUTE_READ`. Memory scanners that flag non-image executable mappings will detect this. |
| Thread start address outside known modules | **Applicable** | The reader thread's start address points to the shared section mapping, not to any loaded module. Start address validation rules will flag this. |
| BOF heap residue | **Applicable** | The BOF code itself runs on the beacon's heap (`MEM_PRIVATE + PAGE_EXECUTE_READ`). This is a structural property of all BOFs and is detected by tools such as Moneta and vmemscan. |
| Rapid debug event sequences | **No known rule** | No public Sigma rule monitors the pattern of repeated `NtWaitForDebugEvent` / `NtDebugContinue` cycles with `EXCEPTION_BREAKPOINT`. This may change as the technique becomes documented. |

### Memory residue

- API function pointer table (`g_api`) is zeroed after use.
- All 14 syscall entries (`SC_ENTRY` structs) are zeroed after use.
- No plaintext strings in the COFF `.rdata` section (all resolution by DJB2 hash).
- DFR symbols stripped from the COFF object.
- `cli4bofs` EAX zeroing via `volatile int g_init` pattern.

## Compatibility

- **OS**: Windows 10 1809+ and Windows 11. Tested on Windows 11 Build 29716. The debug subsystem APIs (`NtCreateDebugObject`, `NtWaitForDebugEvent`, `NtDebugContinue`) are stable across these builds.
- **Architecture**: x64 only. The BOF prints `x64 only` and exits cleanly on x86.
- **Loaders**: Tested on TrustedSec COFFLoader64 and cli4bofs. Both produce exit code 0 with no arguments (null-args guard).
- **Stripped size**: 8371 bytes.

## Build

Requires MinGW-w64 (x86_64-w64-mingw32-gcc).

```
make            # Build dbg_event_read.x64.o
make verify     # Check for CRT helpers, DFR symbols, sensitive strings
make clean      # Remove build artifacts
```

The Makefile applies `objcopy --strip-unneeded` automatically.

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
