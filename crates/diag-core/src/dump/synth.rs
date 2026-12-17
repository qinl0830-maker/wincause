//! Synthetic kernel minidump builder for tests and demos.
//!
//! It writes bytes at the offsets declared in [`super::layout`]. It therefore
//! proves that the parser is internally consistent and robust to corruption,
//! NOT that the offsets match real Windows dumps — that is what the real-machine
//! checklist in `docs/VERIFY_ON_WINDOWS.md` is for.

use super::layout as L;

#[derive(Debug, Clone)]
pub struct SynthDriver {
    pub name: String,
    pub base: u64,
    pub size: u32,
    pub timestamp: u32,
}

#[derive(Debug, Clone)]
pub struct SynthDump {
    pub build: u32,
    pub processors: u32,
    pub bugcheck_code: u32,
    pub params: [u64; 4],
    pub dump_type: u32,
    pub filetime: u64,
    pub context_rip: u64,
    pub exception_address: u64,
    pub drivers: Vec<SynthDriver>,
    pub unloaded: Vec<(String, u64, u64)>,
    pub stack: Vec<u64>,
    pub write_valid_signature: bool,
    pub driver_stride: usize,
    pub total_size: usize,
}

impl Default for SynthDump {
    fn default() -> Self {
        SynthDump {
            build: 22631,
            processors: 8,
            bugcheck_code: 0xD1,
            params: [0, 2, 0, 0],
            dump_type: L::DUMP_TYPE_TRIAGE,
            // 2026-12-15T02:13:40Z
            filetime: super::utc_to_filetime(
                chrono::DateTime::from_timestamp(1_797_300_820, 0).unwrap(),
            ),
            context_rip: 0,
            exception_address: 0,
            drivers: Vec::new(),
            unloaded: Vec::new(),
            stack: Vec::new(),
            write_valid_signature: true,
            driver_stride: L::DRIVER_ENTRY_STRIDE_W10,
            total_size: 0x40000, // 256 KiB, like a real small memory dump
        }
    }
}

fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}
fn put16(b: &mut [u8], o: usize, v: u16) {
    b[o..o + 2].copy_from_slice(&v.to_le_bytes());
}

impl SynthDump {
    /// A typical NVIDIA-style driver set used by several tests.
    pub fn with_typical_drivers(mut self) -> Self {
        let k = 0xFFFF_F800_0000_0000u64;
        self.drivers = vec![
            SynthDriver {
                name: "ntoskrnl.exe".into(),
                base: k + 0x0020_0000,
                size: 0x0104_6000,
                timestamp: 0x9B5E_3C11,
            },
            SynthDriver {
                name: "hal.dll".into(),
                base: k + 0x0010_0000,
                size: 0x0006_0000,
                timestamp: 0x1D2A_33F0,
            },
            SynthDriver {
                name: "dxgkrnl.sys".into(),
                base: k + 0x0500_0000,
                size: 0x0048_0000,
                timestamp: 0x6E45_A1B2,
            },
            SynthDriver {
                name: "nvlddmkm.sys".into(),
                base: k + 0x0800_0000,
                size: 0x0300_0000,
                timestamp: 1_765_000_000,
            },
            SynthDriver {
                name: "rtwlane.sys".into(),
                base: k + 0x0C00_0000,
                size: 0x0080_0000,
                timestamp: 1_700_000_000,
            },
        ];
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let mut b = vec![0u8; self.total_size.max(0x8000)];
        // ---- DUMP_HEADER64
        b[0..4].copy_from_slice(L::SIGNATURE);
        b[4..8].copy_from_slice(L::VALID_DUMP64);
        put32(&mut b, L::OFF_MAJOR_VERSION, 0xF);
        put32(&mut b, L::OFF_MINOR_VERSION, self.build);
        put64(&mut b, L::OFF_DIRECTORY_TABLE_BASE, 0x1AD000);
        put64(&mut b, L::OFF_PS_LOADED_MODULE_LIST, 0xFFFF_F800_0122_A2A0);
        put32(&mut b, L::OFF_MACHINE_IMAGE_TYPE, L::MACHINE_AMD64);
        put32(&mut b, L::OFF_NUMBER_PROCESSORS, self.processors);
        put32(&mut b, L::OFF_BUGCHECK_CODE, self.bugcheck_code);
        for (i, p) in self.params.iter().enumerate() {
            put64(&mut b, L::OFF_BUGCHECK_PARAMS + i * 8, *p);
        }
        put64(&mut b, L::OFF_KD_DEBUGGER_DATA_BLOCK, 0xFFFF_F800_0100_0000);
        put64(&mut b, L::OFF_CONTEXT_RECORD + L::CTX_RIP, self.context_rip);
        put64(
            &mut b,
            L::OFF_EXCEPTION_RECORD + L::EXC_ADDRESS,
            self.exception_address,
        );
        put32(&mut b, L::OFF_DUMP_TYPE, self.dump_type);
        let len = b.len() as u64;
        put64(&mut b, L::OFF_REQUIRED_DUMP_SPACE, len);
        put64(&mut b, L::OFF_SYSTEM_TIME, self.filetime);
        put64(&mut b, L::OFF_SYSTEM_UPTIME, 3_600 * 10_000_000);
        put32(&mut b, L::OFF_PRODUCT_TYPE, 1);

        if self.dump_type != L::DUMP_TYPE_TRIAGE {
            return b;
        }
        // ---- TRIAGE_DUMP64 at 0x2000; data regions laid out after it
        let t = L::TRIAGE_HEADER_OFFSET;
        let stack_off = 0x3000usize;
        let list_off = 0x4000usize;
        let pool_off = list_off + self.drivers.len() * self.driver_stride;
        // string pool
        let mut pool = Vec::new();
        let mut name_offsets = Vec::new();
        for d in &self.drivers {
            name_offsets.push(pool_off + pool.len());
            let units: Vec<u16> = d.name.encode_utf16().collect();
            pool.extend_from_slice(&(units.len() as u32).to_le_bytes());
            for u in &units {
                pool.extend_from_slice(&u.to_le_bytes());
            }
            pool.extend_from_slice(&[0, 0]);
            while pool.len() % 8 != 0 {
                pool.push(0);
            }
        }
        let unloaded_off = pool_off + pool.len() + 0x100;
        let total = b.len();
        put32(&mut b, t + L::T_SERVICE_PACK_BUILD, 0);
        put32(&mut b, t + L::T_SIZE_OF_DUMP, total as u32);
        put32(&mut b, t + L::T_VALID_OFFSET, (total - 4) as u32);
        put32(&mut b, t + L::T_CONTEXT_OFFSET, 0x2400);
        put32(
            &mut b,
            t + L::T_UNLOADED_DRIVERS_OFFSET,
            if self.unloaded.is_empty() {
                0
            } else {
                unloaded_off as u32
            },
        );
        put32(
            &mut b,
            t + L::T_CALL_STACK_OFFSET,
            if self.stack.is_empty() {
                0
            } else {
                stack_off as u32
            },
        );
        put32(
            &mut b,
            t + L::T_SIZE_OF_CALL_STACK,
            (self.stack.len() * 8) as u32,
        );
        put32(&mut b, t + L::T_DRIVER_LIST_OFFSET, list_off as u32);
        put32(&mut b, t + L::T_DRIVER_COUNT, self.drivers.len() as u32);
        put32(&mut b, t + L::T_STRING_POOL_OFFSET, pool_off as u32);
        put32(&mut b, t + L::T_STRING_POOL_SIZE, pool.len() as u32);
        put64(&mut b, t + L::T_TOP_OF_STACK, 0xFFFF_D000_1234_0000);

        for (i, v) in self.stack.iter().enumerate() {
            put64(&mut b, stack_off + i * 8, *v);
        }
        for (i, d) in self.drivers.iter().enumerate() {
            let e = list_off + i * self.driver_stride;
            let ldr = e + L::DRV_LDR_ENTRY;
            put32(&mut b, e + L::DRV_NAME_OFFSET, name_offsets[i] as u32);
            put64(&mut b, ldr + L::LDR_DLL_BASE, d.base);
            put32(&mut b, ldr + L::LDR_SIZE_OF_IMAGE, d.size);
            if self.driver_stride == L::DRIVER_ENTRY_STRIDE_W10 {
                put32(&mut b, ldr + L::LDR_SIZE_NOT_ROUNDED_W10, d.size - 0x200);
                put32(&mut b, ldr + L::LDR_TIMESTAMP_W10, d.timestamp);
            }
        }
        b[pool_off..pool_off + pool.len()].copy_from_slice(&pool);

        if !self.unloaded.is_empty() {
            put32(&mut b, unloaded_off, self.unloaded.len() as u32);
            for (i, (name, start, end)) in self.unloaded.iter().enumerate() {
                let e = unloaded_off + 8 + i * L::UNLOADED_ENTRY_SIZE;
                let units: Vec<u16> = name.encode_utf16().collect();
                put16(&mut b, e, (units.len() * 2) as u16);
                put16(&mut b, e + 2, (units.len() * 2) as u16);
                for (j, u) in units.iter().take(L::UNLOADED_NAME_INLINE_CHARS).enumerate() {
                    put16(&mut b, e + L::UNLOADED_NAME_INLINE + j * 2, *u);
                }
                put64(&mut b, e + L::UNLOADED_START, *start);
                put64(&mut b, e + L::UNLOADED_END, *end);
            }
        }
        if self.write_valid_signature {
            put32(&mut b, total - 4, L::TRIAGE_VALID_U32);
        }
        b
    }
}
