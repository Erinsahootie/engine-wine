//! PE preflight: MZ + PE signature + COFF machine check.
//! Accepted: amd64 (native Wine) and i386 (Wine WoW64 / wine32).
//! ARM64 and everything else is rejected — Wine translates APIs, not
//! CPUs, so a foreign-ISA PE would need a CPU translator this engine
//! does not have. Pure byte parsing — no Wine needed.

use std::fmt;
use std::path::Path;

pub const MACHINE_AMD64: u16 = 0x8664;
pub const MACHINE_I386: u16 = 0x014c;
pub const MACHINE_ARM64: u16 = 0xaa64;

/// Guest architectures this engine accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    Amd64,
    /// 32-bit x86 PE, run through Wine's WoW64 layer (needs wine32).
    I386,
}

impl Arch {
    /// Guardian-crate arch spelling (`amd64`, not spec `x86_64`).
    pub fn name(self) -> &'static str {
        match self {
            Arch::Amd64 => "amd64",
            Arch::I386 => "i386",
        }
    }
    /// AI-SPEC \u{00a7}4 descriptor arch spelling.
    pub fn spec_name(self) -> &'static str {
        match self {
            Arch::Amd64 => "x86_64",
            Arch::I386 => "i386",
        }
    }
    /// Descriptor bits: PE32+ amd64 = 64, PE32 i386 = 32.
    pub fn bits(self) -> u32 {
        match self {
            Arch::Amd64 => 64,
            Arch::I386 => 32,
        }
    }
    /// i386 guests run via WoW64 inside a win64 prefix.
    pub fn is_wow64(self) -> bool {
        matches!(self, Arch::I386)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeInfo {
    pub machine: u16,
    pub machine_name: &'static str,
    pub is_amd64: bool,
    pub is_i386: bool,
    pub is_dll: bool,
    pub sections: u16,
    pub characteristics: u16,
    /// Optional-header magic: 0x20b = PE32+, 0x10b = PE32, 0x107 = ROM.
    pub optional_magic: Option<u16>,
    pub subsystem: Option<u16>,
}

impl PeInfo {
    pub fn to_json(&self) -> String {
        let magic = match self.optional_magic {
            Some(m) => format!("\"0x{m:03x}\""),
            None => "null".into(),
        };
        let subsystem = match self.subsystem {
            Some(s) => s.to_string(),
            None => "null".into(),
        };
        format!(
            "{{\"format\":\"pe\",\"guardian_format\":\"pe\",\"arch\":{},\"guardian_arch\":{},\"bits\":{},\"route\":{},\"reason\":{},\"machine\":\"0x{:04x}\",\"machine_name\":{},\"is_amd64\":{},\"is_i386\":{},\"wow64\":{},\"accepted\":{},\"is_dll\":{},\"sections\":{},\"characteristics\":\"0x{:04x}\",\"optional_magic\":{},\"subsystem\":{}}}",
            crate::json::string(self.spec_arch()),
            crate::json::string(self.machine_name),
            self.bits(),
            crate::json::string(self.route()),
            crate::json::string(self.reason()),
            self.machine,
            crate::json::string(self.machine_name),
            self.is_amd64,
            self.is_i386,
            self.is_i386,
            self.accepted(),
            self.is_dll,
            self.sections,
            self.characteristics,
            magic,
            subsystem,
        )
    }

    /// Accepted arch, if any: amd64 or i386 (WoW64). ARM64 -> None.
    pub fn arch(&self) -> Option<Arch> {
        match self.machine {
            MACHINE_AMD64 => Some(Arch::Amd64),
            MACHINE_I386 => Some(Arch::I386),
            _ => None,
        }
    }

    pub fn accepted(&self) -> bool {
        self.arch().is_some()
    }

    /// AI-SPEC \u{00a7}4 route for this PE, matching the router:
    /// amd64/i386 (WoW64) -> `wine`, known foreign arch ->
    /// `vm-later` (denied now; `qemu` is a later engine, never
    /// approvable here), no arch named -> `deny`.
    pub fn route(&self) -> &'static str {
        match self.machine {
            MACHINE_AMD64 | MACHINE_I386 => "wine",
            0 => "deny",
            _ => "vm-later",
        }
    }

    /// AI-SPEC \u{00a7}4 reason code paired with [`PeInfo::route`].
    pub fn reason(&self) -> &'static str {
        match self.route() {
            "wine" => "windows-pe",
            "deny" => "unsupported-arch",
            _ => "wrong-arch",
        }
    }

    /// Spec descriptor arch for any machine value (`aarch64` is the
    /// spec spelling of guardian/engine `arm64`).
    pub fn spec_arch(&self) -> &'static str {
        match self.machine {
            MACHINE_AMD64 => "x86_64",
            MACHINE_I386 => "i386",
            MACHINE_ARM64 => "aarch64",
            0x01c0 | 0x01c4 => "arm",
            0 => "none",
            _ => "other",
        }
    }

    /// Spec descriptor bits for any machine value (0 = unknown).
    pub fn bits(&self) -> u32 {
        match self.machine {
            MACHINE_AMD64 | MACHINE_ARM64 | 0x0200 => 64,
            MACHINE_I386 | 0x01c0 | 0x01c4 | 0x01f0 => 32,
            _ => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeError {
    TooSmall { len: usize },
    BadMz,
    BadPeOffset { offset: u32, len: usize },
    BadPeSignature,
    TruncatedCoff,
    UnsupportedMachine { machine: u16, name: &'static str },
    Io(String),
}

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeError::TooSmall { len } => write!(f, "file too small for a DOS header ({len} bytes)"),
            PeError::BadMz => write!(f, "missing MZ DOS signature — not a PE executable"),
            PeError::BadPeOffset { offset, len } => {
                write!(
                    f,
                    "PE header offset {offset} out of bounds (file {len} bytes)"
                )
            }
            PeError::BadPeSignature => {
                write!(f, "missing PE\\0\\0 signature — not a PE executable")
            }
            PeError::TruncatedCoff => write!(f, "truncated COFF header"),
            PeError::UnsupportedMachine { machine, name } => write!(
                f,
                "unsupported machine 0x{machine:04x} ({name}); engine-wine accepts amd64 and i386 (WoW64) PE only"
            ),
            PeError::Io(e) => write!(f, "read failed: {e}"),
        }
    }
}
impl std::error::Error for PeError {}

pub fn machine_name(machine: u16) -> &'static str {
    match machine {
        MACHINE_AMD64 => "amd64",
        MACHINE_I386 => "i386",
        MACHINE_ARM64 => "arm64",
        0x01c0 => "arm",
        0x01f0 => "powerpc",
        0x0200 => "ia64",
        _ => "unknown",
    }
}

fn u16le(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32le(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parse headers without the amd64 gate (reporting / diagnostics).
pub fn parse(bytes: &[u8]) -> Result<PeInfo, PeError> {
    // DOS header: MZ at 0, e_lfanew (u32) at 0x3c.
    if bytes.len() < 0x40 {
        return Err(PeError::TooSmall { len: bytes.len() });
    }
    if &bytes[0..2] != b"MZ" {
        return Err(PeError::BadMz);
    }
    let pe_off = u32le(bytes, 0x3c).unwrap() as usize;
    // PE signature (4) + COFF header (20) must fit.
    if pe_off.checked_add(24).is_none_or(|end| end > bytes.len()) {
        // Distinguish a wild offset from a merely truncated COFF.
        if pe_off + 4 > bytes.len() {
            return Err(PeError::BadPeOffset {
                offset: pe_off as u32,
                len: bytes.len(),
            });
        }
        return Err(PeError::TruncatedCoff);
    }
    if &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err(PeError::BadPeSignature);
    }
    let coff = pe_off + 4;
    let machine = u16le(bytes, coff).unwrap();
    let sections = u16le(bytes, coff + 2).unwrap();
    let opt_size = u16le(bytes, coff + 16).unwrap() as usize;
    let characteristics = u16le(bytes, coff + 18).unwrap();
    let opt = coff + 20;
    let (optional_magic, subsystem) = if opt_size >= 2 {
        // Subsystem is at optional-header offset 68 for both PE32 and PE32+.
        let sub = if opt_size >= 70 {
            u16le(bytes, opt + 68)
        } else {
            None
        };
        (u16le(bytes, opt), sub)
    } else {
        (None, None)
    };
    Ok(PeInfo {
        machine,
        machine_name: machine_name(machine),
        is_amd64: machine == MACHINE_AMD64,
        is_i386: machine == MACHINE_I386,
        is_dll: characteristics & 0x2000 != 0,
        sections,
        characteristics,
        optional_magic,
        subsystem,
    })
}

/// Full preflight: parse + require amd64 or i386 (WoW64).
/// ARM64 / anything else is `UnsupportedMachine`.
pub fn preflight_bytes(bytes: &[u8]) -> Result<PeInfo, PeError> {
    let info = parse(bytes)?;
    if !info.accepted() {
        return Err(PeError::UnsupportedMachine {
            machine: info.machine,
            name: info.machine_name,
        });
    }
    Ok(info)
}

pub fn preflight_file(path: &Path) -> Result<PeInfo, PeError> {
    // Headers live in the first pages; cap the read so a huge .exe is cheap.
    // e_lfanew can legally point further, so fall back to a full read only
    // when the capped read says the offset is beyond what we fetched.
    use std::io::Read;
    let mut f = std::fs::File::open(path).map_err(|e| PeError::Io(e.to_string()))?;
    let mut buf = Vec::with_capacity(64 * 1024);
    f.by_ref()
        .take(1024 * 1024)
        .read_to_end(&mut buf)
        .map_err(|e| PeError::Io(e.to_string()))?;
    match preflight_bytes(&buf) {
        Err(PeError::BadPeOffset { .. }) if buf.len() == 1024 * 1024 => {
            let all = std::fs::read(path).map_err(|e| PeError::Io(e.to_string()))?;
            preflight_bytes(&all)
        }
        other => other,
    }
}

/// Synthetic PE builder for tests (also handy for callers' fixtures).
pub fn synthetic_pe(machine: u16) -> Vec<u8> {
    let pe_off = 0x80usize;
    let mut b = vec![0u8; pe_off + 4 + 20 + 240];
    b[0..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
    b[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
    let coff = pe_off + 4;
    b[coff..coff + 2].copy_from_slice(&machine.to_le_bytes());
    b[coff + 2..coff + 4].copy_from_slice(&3u16.to_le_bytes()); // sections
    b[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes()); // opt size
    b[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes()); // executable|large-address
    let opt = coff + 20;
    let magic: u16 = if machine == MACHINE_I386 {
        0x10b
    } else {
        0x20b
    };
    b[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
    b[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // subsystem: console
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amd64_ok() {
        let info = preflight_bytes(&synthetic_pe(MACHINE_AMD64)).unwrap();
        assert!(info.is_amd64);
        assert_eq!(info.machine_name, "amd64");
        assert_eq!(info.sections, 3);
        assert_eq!(info.optional_magic, Some(0x20b));
        assert_eq!(info.subsystem, Some(3));
        assert!(!info.is_dll);
        assert!(info.to_json().contains("\"is_amd64\":true"));
    }

    #[test]
    fn i386_accepted_via_wow64() {
        let info = preflight_bytes(&synthetic_pe(MACHINE_I386)).unwrap();
        assert!(info.is_i386 && !info.is_amd64 && info.accepted());
        assert_eq!(info.arch(), Some(Arch::I386));
        assert!(info.arch().unwrap().is_wow64());
        assert_eq!(info.optional_magic, Some(0x10b)); // PE32
        let j = info.to_json();
        assert!(j.contains("\"is_i386\":true"), "{j}");
        assert!(j.contains("\"wow64\":true"), "{j}");
        assert!(j.contains("\"accepted\":true"), "{j}");
        assert_eq!(
            preflight_bytes(&synthetic_pe(MACHINE_AMD64))
                .unwrap()
                .arch(),
            Some(Arch::Amd64)
        );
    }

    #[test]
    fn arm64_and_others_rejected_but_parseable() {
        for m in [MACHINE_ARM64, 0x01c0, 0x0200, 0x9999] {
            let info = parse(&synthetic_pe(m)).unwrap();
            assert_eq!(info.machine, m);
            assert!(!info.accepted());
            assert_eq!(info.arch(), None);
            let err = preflight_bytes(&synthetic_pe(m)).unwrap_err();
            assert!(
                matches!(err, PeError::UnsupportedMachine { machine, .. } if machine == m),
                "{err}"
            );
            assert!(err.to_string().contains("amd64 and i386"), "{err}");
        }
    }

    #[test]
    fn bad_inputs() {
        assert!(matches!(parse(&[]), Err(PeError::TooSmall { .. })));
        assert!(matches!(parse(&[0u8; 128]), Err(PeError::BadMz)));
        let mut b = synthetic_pe(MACHINE_AMD64);
        b[0x80..0x84].copy_from_slice(b"PX\0\0");
        assert_eq!(parse(&b), Err(PeError::BadPeSignature));
        let mut b = synthetic_pe(MACHINE_AMD64);
        b[0x3c..0x40].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
        assert!(matches!(parse(&b), Err(PeError::BadPeOffset { .. })));
        // Truncated right after the signature: COFF does not fit.
        let b = synthetic_pe(MACHINE_AMD64)[..0x80 + 10].to_vec();
        assert_eq!(parse(&b), Err(PeError::TruncatedCoff));
    }

    #[test]
    fn dll_flag() {
        let mut b = synthetic_pe(MACHINE_AMD64);
        let coff = 0x80 + 4;
        b[coff + 18..coff + 20].copy_from_slice(&0x2022u16.to_le_bytes());
        assert!(parse(&b).unwrap().is_dll);
    }
}
