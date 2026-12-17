//! Bug check code table (names and documented parameter meanings from the public
//! "Bug Check Code Reference" on Microsoft Learn).

/// A documented parameter that holds a code address which can be mapped to a module.
#[derive(Debug, Clone, Copy)]
pub struct AddressParam {
    /// 1-based parameter index.
    pub index: usize,
    pub meaning: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct BugCheckInfo {
    pub code: u32,
    pub name: &'static str,
    pub address_params: &'static [AddressParam],
}

const fn ap(index: usize, meaning: &'static str) -> AddressParam {
    AddressParam { index, meaning }
}

static TABLE: &[BugCheckInfo] = &[
    BugCheckInfo {
        code: 0x0A,
        name: "IRQL_NOT_LESS_OR_EQUAL",
        address_params: &[ap(4, "address that referenced memory")],
    },
    BugCheckInfo {
        code: 0x19,
        name: "BAD_POOL_HEADER",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x1A,
        name: "MEMORY_MANAGEMENT",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x1E,
        name: "KMODE_EXCEPTION_NOT_HANDLED",
        address_params: &[ap(2, "address where the exception occurred")],
    },
    BugCheckInfo {
        code: 0x24,
        name: "NTFS_FILE_SYSTEM",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x3B,
        name: "SYSTEM_SERVICE_EXCEPTION",
        address_params: &[ap(
            2,
            "address of the instruction that caused the exception",
        )],
    },
    BugCheckInfo {
        code: 0x50,
        name: "PAGE_FAULT_IN_NONPAGED_AREA",
        address_params: &[ap(3, "address that referenced memory (if known)")],
    },
    BugCheckInfo {
        code: 0x7A,
        name: "KERNEL_DATA_INPAGE_ERROR",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x7B,
        name: "INACCESSIBLE_BOOT_DEVICE",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x7E,
        name: "SYSTEM_THREAD_EXCEPTION_NOT_HANDLED",
        address_params: &[ap(2, "address where the exception occurred")],
    },
    BugCheckInfo {
        code: 0x7F,
        name: "UNEXPECTED_KERNEL_MODE_TRAP",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x9F,
        name: "DRIVER_POWER_STATE_FAILURE",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0xA0,
        name: "INTERNAL_POWER_ERROR",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0xA5,
        name: "ACPI_BIOS_ERROR",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0xBE,
        name: "ATTEMPTED_WRITE_TO_READONLY_MEMORY",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0xC2,
        name: "BAD_POOL_CALLER",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0xC4,
        name: "DRIVER_VERIFIER_DETECTED_VIOLATION",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0xC5,
        name: "DRIVER_CORRUPTED_EXPOOL",
        address_params: &[ap(4, "address that referenced memory")],
    },
    BugCheckInfo {
        code: 0xD1,
        name: "DRIVER_IRQL_NOT_LESS_OR_EQUAL",
        address_params: &[ap(4, "address that referenced memory")],
    },
    BugCheckInfo {
        code: 0xEF,
        name: "CRITICAL_PROCESS_DIED",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0xF7,
        name: "DRIVER_OVERRAN_STACK_BUFFER",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0xFC,
        name: "ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x101,
        name: "CLOCK_WATCHDOG_TIMEOUT",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x109,
        name: "CRITICAL_STRUCTURE_CORRUPTION",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x10E,
        name: "VIDEO_MEMORY_MANAGEMENT_INTERNAL",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x113,
        name: "VIDEO_DXGKRNL_FATAL_ERROR",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x116,
        name: "VIDEO_TDR_FAILURE",
        address_params: &[ap(2, "pointer into the responsible device driver module")],
    },
    BugCheckInfo {
        code: 0x117,
        name: "VIDEO_TDR_TIMEOUT_DETECTED",
        address_params: &[ap(2, "pointer into the responsible device driver module")],
    },
    BugCheckInfo {
        code: 0x119,
        name: "VIDEO_SCHEDULER_INTERNAL_ERROR",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x124,
        name: "WHEA_UNCORRECTABLE_ERROR",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x133,
        name: "DPC_WATCHDOG_VIOLATION",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x139,
        name: "KERNEL_SECURITY_CHECK_FAILURE",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x13A,
        name: "KERNEL_MODE_HEAP_CORRUPTION",
        address_params: &[],
    },
    BugCheckInfo {
        code: 0x141,
        name: "VIDEO_ENGINE_TIMEOUT_DETECTED",
        address_params: &[ap(2, "pointer into the responsible device driver module")],
    },
    BugCheckInfo {
        code: 0x154,
        name: "UNEXPECTED_STORE_EXCEPTION",
        address_params: &[],
    },
];

/// Strip the `0x10000000` flag used by the `_M` variants (e.g. 0x1000007E → 0x7E).
pub fn normalize(code: u32) -> u32 {
    if code & 0xF000_0000 == 0x1000_0000 {
        code & 0x0FFF_FFFF
    } else {
        code
    }
}

/// True for Microsoft-documented live kernel dump codes that do NOT trigger a blue screen
/// reboot (`0x117 VIDEO_TDR_TIMEOUT_DETECTED` and `0x141 VIDEO_ENGINE_TIMEOUT_DETECTED`).
pub fn is_live_dump_code(code: u32) -> bool {
    matches!(normalize(code), 0x117 | 0x141)
}

pub fn lookup(code: u32) -> Option<&'static BugCheckInfo> {
    let c = normalize(code);
    TABLE.iter().find(|i| i.code == c)
}

pub fn name(code: u32) -> Option<&'static str> {
    lookup(code).map(|i| i.name)
}

/// `0x0000009F (DRIVER_POWER_STATE_FAILURE)` style label.
pub fn label(code: u32) -> String {
    match name(code) {
        Some(n) => format!("0x{code:08X} ({n})"),
        None => format!("0x{code:08X}"),
    }
}
