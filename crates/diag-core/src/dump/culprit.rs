//! Offline culprit ranking: maps addresses from the dump to loaded/unloaded
//! driver ranges and scores the matches. Every candidate states *why* it was
//! picked so a reader can judge it.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::bugcheck;
use super::KernelDump;
use crate::model::{Confidence, EvidenceTier};

/// Modules shipped with Windows that offline tools often blame because they sit
/// on every crash stack (KeBugCheckEx lives in ntoskrnl; dxgkrnl brokers every
/// GPU timeout). They are listed but never ranked as the likely culprit offline.
const MICROSOFT_CORE: &[&str] = &[
    "ntoskrnl.exe",
    "ntkrnlmp.exe",
    "ntkrla57.exe",
    "ntkrnlpa.exe",
    "hal.dll",
    "kdcom.dll",
    "kdnet.dll",
    "ci.dll",
    "clfs.sys",
    "tm.sys",
    "pshed.dll",
    "mcupdate_genuineintel.dll",
    "mcupdate_authenticamd.dll",
    "werkernel.sys",
    "cng.sys",
    "ksecdd.sys",
    "ksecpkg.sys",
    "fltmgr.sys",
    "ntfs.sys",
    "refs.sys",
    "fastfat.sys",
    "tcpip.sys",
    "ndis.sys",
    "netio.sys",
    "afd.sys",
    "http.sys",
    "storport.sys",
    "stornvme.sys",
    "storahci.sys",
    "classpnp.sys",
    "disk.sys",
    "partmgr.sys",
    "volmgr.sys",
    "volmgrx.sys",
    "volsnap.sys",
    "mountmgr.sys",
    "acpi.sys",
    "pci.sys",
    "wdf01000.sys",
    "wdfldr.sys",
    "dxgkrnl.sys",
    "dxgmms1.sys",
    "dxgmms2.sys",
    "watchdog.sys",
    "win32k.sys",
    "win32kbase.sys",
    "win32kfull.sys",
    "cdd.dll",
    "basicdisplay.sys",
    "basicrender.sys",
    "usbxhci.sys",
    "ucx01000.sys",
    "usbhub3.sys",
    "usbport.sys",
    "usbccgp.sys",
    "hidclass.sys",
    "hidusb.sys",
    "hidparse.sys",
    "kbdhid.sys",
    "mouhid.sys",
    "mshidkmdf.sys",
    "kbdclass.sys",
    "mouclass.sys",
    "i8042prt.sys",
    "portcls.sys",
    "ks.sys",
    "ksthunk.sys",
    "hdaudbus.sys",
    "hdaudio.sys",
    "wfplwfs.sys",
    "fwpkclnt.sys",
    "msrpc.sys",
    "wdfilter.sys",
    "wdnisdrv.sys",
    "fvevol.sys",
    "iorate.sys",
    "intelppm.sys",
    "amdppm.sys",
    "processr.sys",
    "pdc.sys",
    "dam.sys",
    "bam.sys",
    "cldflt.sys",
    "bindflt.sys",
    "wcifs.sys",
    "fileinfo.sys",
    "wof.sys",
    "luafv.sys",
    "wdiwifi.sys",
    "nwifi.sys",
    "vwififlt.sys",
    "vwifibus.sys",
    "bthport.sys",
    "bthusb.sys",
    "netadaptercx.sys",
    "hvix64.exe",
    "hvax64.exe",
    "vmswitch.sys",
    "vfpext.sys",
    "clipsp.sys",
    "win32kns.sys",
    "usbaudio.sys",
    "usbaudio2.sys",
    "usbstor.sys",
    "uaspstor.sys",
    "ehstorclass.sys",
    "rdbss.sys",
    "mrxsmb.sys",
    "mrxsmb20.sys",
    "srv2.sys",
    "srvnet.sys",
    "mup.sys",
    "spaceport.sys",
    "acpiex.sys",
    "compositebus.sys",
    "umbus.sys",
    "swenum.sys",
    "vdrvroot.sys",
    "wpprecorder.sys",
    "tdx.sys",
    "nsiproxy.sys",
    "npfs.sys",
    "msfs.sys",
];

pub fn is_microsoft_core(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    MICROSOFT_CORE.contains(&n.as_str())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CandidateSource {
    /// A bug check parameter documented as a code address falls inside the module.
    BugcheckParameter { index: usize },
    /// The address falls inside an *unloaded* driver's old range.
    UnloadedDriverRange { index: usize },
    /// Exception address from the header's EXCEPTION_RECORD64.
    ExceptionAddress,
    /// RIP from the saved context (usually KeBugCheckEx in ntoskrnl).
    ContextInstructionPointer,
    /// Values in the saved stack region that fall inside the module.
    StackScan { hits: u32 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CulpritCandidate {
    pub module: String,
    pub sources: Vec<CandidateSource>,
    pub detail: Vec<String>,
    pub confidence: Confidence,
    pub tier: EvidenceTier,
    pub microsoft_core: bool,
    pub recently_changed: bool,
    pub score: u32,
}

struct Acc {
    sources: Vec<CandidateSource>,
    detail: Vec<String>,
    score: u32,
    confidence: Confidence,
    tier: EvidenceTier,
    core: bool,
}

#[allow(clippy::too_many_arguments)]
fn add(
    map: &mut BTreeMap<String, Acc>,
    module: &str,
    core: bool,
    src: CandidateSource,
    detail: String,
    score: u32,
    conf: Confidence,
    tier: EvidenceTier,
) {
    let e = map.entry(module.to_string()).or_insert(Acc {
        sources: Vec::new(),
        detail: Vec::new(),
        score: 0,
        confidence: Confidence::Low,
        tier,
        core,
    });
    e.sources.push(src);
    e.detail.push(detail);
    e.score += score;
    if conf > e.confidence {
        e.confidence = conf;
        e.tier = tier;
    }
}

/// Rank candidate modules. Offline confidence never exceeds `Medium`.
pub fn rank(dump: &KernelDump, recently_changed: &[String]) -> Vec<CulpritCandidate> {
    let mut map: BTreeMap<String, Acc> = BTreeMap::new();
    let h = &dump.header;
    let find = |addr: u64| dump.drivers.iter().find(|d| d.contains(addr));
    let find_unloaded = |addr: u64| {
        dump.unloaded
            .iter()
            .find(|u| addr >= u.start.0 && addr < u.end.0)
    };

    // 1. Documented address parameters.
    if let Some(info) = bugcheck::lookup(h.bugcheck_code) {
        for p in info.address_params {
            let addr = h.bugcheck_params[p.index - 1].0;
            if let Some(d) = find(addr) {
                let core = d.microsoft_core;
                add(
                    &mut map,
                    &d.name,
                    core,
                    CandidateSource::BugcheckParameter { index: p.index },
                    format!(
                        "Parameter {} ({}) = 0x{addr:x} lies inside {}",
                        p.index, p.meaning, d.name
                    ),
                    if core { 15 } else { 100 },
                    if core {
                        Confidence::Low
                    } else {
                        Confidence::Medium
                    },
                    EvidenceTier::OfflineQuickCheck,
                );
            } else if let Some(u) = find_unloaded(addr) {
                let core = is_microsoft_core(&u.name);
                add(
                    &mut map,
                    &u.name,
                    core,
                    CandidateSource::UnloadedDriverRange { index: p.index },
                    format!(
                        "Parameter {} = 0x{addr:x} lies in the old range of unloaded driver {}",
                        p.index, u.name
                    ),
                    if core { 15 } else { 80 },
                    if core {
                        Confidence::Low
                    } else {
                        Confidence::Medium
                    },
                    EvidenceTier::OfflineQuickCheck,
                );
            }
        }
    }

    // 2. Exception address.
    let ea = h.exception_address.0;
    if ea != 0 {
        if let Some(d) = find(ea) {
            let core = d.microsoft_core;
            add(
                &mut map,
                &d.name,
                core,
                CandidateSource::ExceptionAddress,
                format!("Exception address 0x{ea:x} lies inside {}", d.name),
                if core { 5 } else { 50 },
                Confidence::Low,
                EvidenceTier::OfflineQuickCheck,
            );
        }
    }

    // 3. Context RIP — normally KeBugCheckEx in ntoskrnl; informative only.
    if let Some(rip) = h.context_rip {
        if let Some(d) = find(rip.0) {
            let core = d.microsoft_core;
            add(
                &mut map,
                &d.name,
                core,
                CandidateSource::ContextInstructionPointer,
                format!(
                    "Saved context RIP 0x{:x} lies inside {}{}",
                    rip.0,
                    d.name,
                    if core {
                        " (expected: the bug check routine itself)"
                    } else {
                        ""
                    }
                ),
                if core { 1 } else { 40 },
                Confidence::Low,
                EvidenceTier::OfflineQuickCheck,
            );
        }
    }

    // 4. Raw stack scan (deduplicate identical raw values so one repeated pointer
    // cannot artificially multiply hits or score).
    let unique_stack: BTreeSet<u64> = dump.stack_values.iter().copied().collect();
    let mut hits: BTreeMap<&str, (u32, bool)> = BTreeMap::new();
    for v in unique_stack {
        if let Some(d) = find(v) {
            let e = hits.entry(d.name.as_str()).or_insert((0, d.microsoft_core));
            e.0 += 1;
        }
    }
    for (name, (n, core)) in hits {
        add(&mut map, name, core, CandidateSource::StackScan { hits: n },
            format!("{n} distinct value(s) in the saved stack region point into {name} (raw scan, not an unwound stack)"),
            if core { 0 } else { 10 + 5 * n.min(8) }, Confidence::Low, EvidenceTier::StackScanHeuristic);
    }

    // 5. Assemble, boost recently changed drivers using EXACT normalized binary basename
    // matching (never substring matching like `audio` -> `audiofilter`, and never `.inf`
    // guessing without device evidence) (I3).
    let normalize_binary_stem = |raw: &str| -> Option<String> {
        let base = raw
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(raw)
            .trim()
            .to_ascii_lowercase();
        if base.is_empty() || base.ends_with(".inf") {
            return None;
        }
        let stem = base
            .strip_suffix(".sys")
            .or_else(|| base.strip_suffix(".dll"))
            .or_else(|| base.strip_suffix(".exe"))
            .unwrap_or(&base)
            .to_string();
        (!stem.is_empty()).then_some(stem)
    };
    let changed: BTreeSet<String> = recently_changed
        .iter()
        .filter_map(|s| normalize_binary_stem(s))
        .collect();
    let mut out: Vec<CulpritCandidate> = map
        .into_iter()
        .map(|(module, acc)| {
            let stem = normalize_binary_stem(&module);
            let recently_changed = !acc.core
                && stem
                    .as_deref()
                    .map(|st| changed.contains(st))
                    .unwrap_or(false);
            let mut confidence = acc.confidence;
            let mut score = acc.score;
            if recently_changed {
                score += 40;
                // Pure raw stack scans always stay Low confidence even when recently changed (I3).
                if acc.tier != EvidenceTier::StackScanHeuristic {
                    confidence = confidence.raise();
                }
            }
            // Offline cap.
            if confidence > Confidence::Medium {
                confidence = Confidence::Medium;
            }
            if acc.core || acc.tier == EvidenceTier::StackScanHeuristic {
                confidence = Confidence::Low;
            }
            CulpritCandidate {
                module,
                sources: acc.sources,
                detail: acc.detail,
                confidence,
                tier: acc.tier,
                microsoft_core: acc.core,
                recently_changed,
                score,
            }
        })
        .collect();
    out.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.module.cmp(&b.module)));
    out
}
