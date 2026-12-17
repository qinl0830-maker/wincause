//! On-disk layout constants for Windows x64 kernel crash dumps.
//!
//! Every constant states where it comes from and whether it has been checked
//! against real dumps. Status legend:
//!
//! * **PUBLIC** – identical in several independent public definitions
//!   (`wdbgexts.h`/`ntiodump.h` lineage as reproduced by ReactOS, the
//!   `kdmp-parser` project's `structs.h` with its per-field offset comments,
//!   Volatility's crash-dump layer). Treated as reliable.
//! * **UNVERIFIED** – taken from a single public source or inferred; the parser
//!   validates these at runtime and degrades to warnings when the check fails.
//!   They must be confirmed on real Windows 10/11 minidumps
//!   (see `docs/VERIFY_ON_WINDOWS.md`).

// ---------------------------------------------------------------------------
// DUMP_HEADER64 (PUBLIC). Total size 0x2000.
// ---------------------------------------------------------------------------

pub const HEADER64_SIZE: usize = 0x2000;

/// `Signature`: the multi-char constant 'EGAP' stored little-endian = bytes "PAGE".
pub const SIGNATURE: &[u8; 4] = b"PAGE";
/// `ValidDump` for 64-bit dumps: bytes "DU64".
pub const VALID_DUMP64: &[u8; 4] = b"DU64";
/// `ValidDump` for 32-bit dumps: bytes "DUMP" (not supported here).
pub const VALID_DUMP32: &[u8; 4] = b"DUMP";
/// User-mode minidump magic, to give a helpful error.
pub const USER_MINIDUMP_MAGIC: &[u8; 4] = b"MDMP";

pub const OFF_MAJOR_VERSION: usize = 0x008; // 0xF = free build, 0xC = checked
pub const OFF_MINOR_VERSION: usize = 0x00C; // OS build number, e.g. 22631
pub const OFF_DIRECTORY_TABLE_BASE: usize = 0x010;
pub const OFF_PFN_DATABASE: usize = 0x018;
pub const OFF_PS_LOADED_MODULE_LIST: usize = 0x020;
pub const OFF_PS_ACTIVE_PROCESS_HEAD: usize = 0x028;
pub const OFF_MACHINE_IMAGE_TYPE: usize = 0x030; // 0x8664 AMD64, 0xAA64 ARM64
pub const OFF_NUMBER_PROCESSORS: usize = 0x034;
pub const OFF_BUGCHECK_CODE: usize = 0x038;
pub const OFF_BUGCHECK_PARAMS: usize = 0x040; // 4 x u64
pub const OFF_VERSION_USER: usize = 0x060; // char[32]
pub const LEN_VERSION_USER: usize = 32;
pub const OFF_KD_DEBUGGER_DATA_BLOCK: usize = 0x080;
pub const OFF_PHYSICAL_MEMORY_BLOCK: usize = 0x088; // 700-byte buffer
pub const OFF_CONTEXT_RECORD: usize = 0x348; // 3000-byte buffer
pub const OFF_EXCEPTION_RECORD: usize = 0xF00; // EXCEPTION_RECORD64, 0x98 bytes
pub const OFF_DUMP_TYPE: usize = 0xF98;
pub const OFF_REQUIRED_DUMP_SPACE: usize = 0xFA0;
pub const OFF_SYSTEM_TIME: usize = 0xFA8; // FILETIME (100 ns since 1601-01-01 UTC)
pub const OFF_COMMENT: usize = 0xFB0; // char[128]
pub const LEN_COMMENT: usize = 128;
pub const OFF_SYSTEM_UPTIME: usize = 0x1030; // 100 ns units
pub const OFF_MINIDUMP_FIELDS: usize = 0x1038;
pub const OFF_SECONDARY_DATA_STATE: usize = 0x103C;
pub const OFF_PRODUCT_TYPE: usize = 0x1040;
pub const OFF_SUITE_MASK: usize = 0x1044;
pub const OFF_WRITER_STATUS: usize = 0x1048;
pub const OFF_KD_SECONDARY_VERSION: usize = 0x104D;

pub const MACHINE_AMD64: u32 = 0x8664;
pub const MACHINE_ARM64: u32 = 0xAA64;

// EXCEPTION_RECORD64 (PUBLIC): Code u32 @0, Flags u32 @4, Record u64 @8,
// Address u64 @0x10, NumberParameters u32 @0x18, Information[15] u64 @0x20.
pub const EXC_CODE: usize = 0x00;
pub const EXC_ADDRESS: usize = 0x10;

// x64 CONTEXT (PUBLIC, winnt.h): Rsp @0x98, Rip @0xF8. Size 0x4D0.
pub const CTX_RSP: usize = 0x98;
pub const CTX_RIP: usize = 0xF8;

// ---------------------------------------------------------------------------
// DumpType values (PUBLIC, kdmp-parser `DumpType_t`; 4 = triage/"mini" is the
// value kdmp-parser leaves commented out, matching the small memory dump).
// ---------------------------------------------------------------------------
pub const DUMP_TYPE_FULL: u32 = 0x1;
pub const DUMP_TYPE_KERNEL: u32 = 0x2;
pub const DUMP_TYPE_TRIAGE: u32 = 0x4;
pub const DUMP_TYPE_BITMAP: u32 = 0x5;
pub const DUMP_TYPE_KERNEL_MEMORY: u32 = 0x8;
pub const DUMP_TYPE_KERNEL_AND_USER: u32 = 0x9;
pub const DUMP_TYPE_COMPLETE: u32 = 0xA;

pub fn dump_type_name(t: u32) -> &'static str {
    match t {
        DUMP_TYPE_FULL => "full",
        DUMP_TYPE_KERNEL => "kernel (summary)",
        DUMP_TYPE_TRIAGE => "small memory dump (triage)",
        DUMP_TYPE_BITMAP => "bitmap",
        DUMP_TYPE_KERNEL_MEMORY => "kernel memory (bitmap)",
        DUMP_TYPE_KERNEL_AND_USER => "kernel + user memory (bitmap)",
        DUMP_TYPE_COMPLETE => "complete memory (bitmap)",
        _ => "unknown",
    }
}

// ---------------------------------------------------------------------------
// TRIAGE_DUMP64 (UNVERIFIED as a whole on Windows 11 – field order from the
// `ntiodump.h` lineage). All *Offset fields are absolute file offsets.
// ---------------------------------------------------------------------------

/// UNVERIFIED: the triage header is expected right after DUMP_HEADER64.
pub const TRIAGE_HEADER_OFFSET: usize = HEADER64_SIZE;

pub const T_SERVICE_PACK_BUILD: usize = 0x00;
pub const T_SIZE_OF_DUMP: usize = 0x04;
pub const T_VALID_OFFSET: usize = 0x08;
pub const T_CONTEXT_OFFSET: usize = 0x0C;
pub const T_EXCEPTION_OFFSET: usize = 0x10;
pub const T_MM_OFFSET: usize = 0x14;
pub const T_UNLOADED_DRIVERS_OFFSET: usize = 0x18;
pub const T_PRCB_OFFSET: usize = 0x1C;
pub const T_PROCESS_OFFSET: usize = 0x20;
pub const T_THREAD_OFFSET: usize = 0x24;
pub const T_CALL_STACK_OFFSET: usize = 0x28;
pub const T_SIZE_OF_CALL_STACK: usize = 0x2C;
pub const T_DRIVER_LIST_OFFSET: usize = 0x30;
pub const T_DRIVER_COUNT: usize = 0x34;
pub const T_STRING_POOL_OFFSET: usize = 0x38;
pub const T_STRING_POOL_SIZE: usize = 0x3C;
pub const T_BROKEN_DRIVER_OFFSET: usize = 0x40;
pub const T_TRIAGE_OPTIONS: usize = 0x44;
pub const T_TOP_OF_STACK: usize = 0x48;
/// Minimum bytes we read for the triage header.
pub const TRIAGE_HEADER_MIN: usize = 0x50;

/// UNVERIFIED: `TRIAGE_DUMP_VALID` is the multi-char constant 'DGRT' (u32 0x44475254,
/// bytes "TRGD" on disk). The parser also accepts the byte-reversed spelling and
/// records which one matched.
pub const TRIAGE_VALID_U32: u32 = 0x4447_5254;

/// `DUMP_DRIVER_ENTRY64` = { u32 DriverNameOffset; [pad to 8]; KLDR_DATA_TABLE_ENTRY LdrEntry }.
pub const DRV_NAME_OFFSET: usize = 0x00;
pub const DRV_LDR_ENTRY: usize = 0x08;
/// `KLDR_DATA_TABLE_ENTRY` x64 (PUBLIC through Vergilius, stable since Win 7):
/// DllBase @0x30, SizeOfImage @0x40.
pub const LDR_DLL_BASE: usize = 0x30;
pub const LDR_SIZE_OF_IMAGE: usize = 0x40;
/// UNVERIFIED: on Windows 10/11 x64 Vergilius lists `SizeOfImageNotRounded` @0x98 and
/// `TimeDateStamp` @0x9C with a total size of 0xA0, giving a driver-entry stride of 0xA8.
/// The timestamp is only read when the self-validated stride equals this value.
pub const LDR_SIZE_NOT_ROUNDED_W10: usize = 0x98;
pub const LDR_TIMESTAMP_W10: usize = 0x9C;
pub const DRIVER_ENTRY_STRIDE_W10: usize = 0xA8;

/// Candidate strides tried (in order) when the computed one does not validate.
pub const DRIVER_ENTRY_STRIDE_CANDIDATES: &[usize] = &[
    0xA8, 0xA0, 0xB0, 0xB8, 0xC0, 0x98, 0x90, 0x88, 0xC8, 0xD0, 0xD8, 0xE0,
];

/// `DUMP_UNLOADED_DRIVERS64` (UNVERIFIED): UNICODE_STRING64 Name (16 bytes),
/// WCHAR DriverName[12] (24 bytes), u64 StartAddress, u64 EndAddress = 56 bytes,
/// preceded by a u32 count (array start at +4 or +8; both tried and validated).
pub const UNLOADED_ENTRY_SIZE: usize = 56;
pub const UNLOADED_NAME_LEN_FIELD: usize = 0x00; // USHORT Length in bytes
pub const UNLOADED_NAME_INLINE: usize = 0x10;
pub const UNLOADED_NAME_INLINE_CHARS: usize = 12;
pub const UNLOADED_START: usize = 0x28;
pub const UNLOADED_END: usize = 0x30;

/// Lowest canonical kernel-mode address on x64.
pub const KERNEL_SPACE_START: u64 = 0xFFFF_8000_0000_0000;
