//! Bounded recognition of container families and archive representations.
use crate::{ContainerProbeError, ContainerProbeErrorCode};
use serde::Serialize;
#[cfg(target_os = "macos")]
use sha2::{Digest, Sha256};
use std::{
    fmt,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
};

/// A request for byte-derived recognition of one regular file.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentRecognitionRequest {
    path: PathBuf,
}
impl ContentRecognitionRequest {
    /// Creates a request without keys or host runtime requirements.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}
/// Positive top-level structural families, independently of filename conventions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RecognizedFamily {
    /// PFS0 package framing.
    Pfs0,
    /// Validated gamecard header, HFS0 hierarchy, and declared card geometry.
    Xci,
    /// Readable supported NCA3 archive header.
    Nca,
    /// NCZ sections and encoded stream framing.
    Ncz,
}
/// Compression representation proof; absence of proof never establishes an uncompressed variant.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CompressionVariant {
    /// Independently validated NCZ representation.
    Ncz,
    /// No compression representation established.
    NotEstablished,
}
/// Eligibility for consideration by future whole-container package/card-image operations.
/// The complete top-level evidence mapping is:
/// - PFS0 framing alone: `NotEstablished`.
/// - Positively established standalone NCA or NCZ: `Ineligible`.
/// - Validated PFS0 containing independently validated NCZ: `Eligible`.
/// - Validated XCI header and required HFS0 hierarchy, with the RomArea page
///   inside the capacity its RomSize code declares and no later than the
///   declared valid-data end: `Eligible`, including XCZ with independently
///   validated nested NCZ.
/// - Unknown, insufficient, or conflicting evidence: `NotEstablished`.
///
/// Embedded NCA/NCZ never makes its enclosing container ineligible. This scalar
/// grants no execution authorization, implemented-operation readiness, keys,
/// prerequisites, Verification, authenticity, or decoded-content correctness.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuralEligibility {
    /// Validated package/card container.
    Eligible,
    /// Positively established standalone content archive.
    Ineligible,
    /// Insufficient uncontested structural evidence.
    NotEstablished,
}
/// Observation of validated PFS0 member names, never ticket validity or NSX identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketNameObservation {
    /// At least one name has a case-insensitive .tik suffix.
    Present,
    /// No such name was observed in validated PFS0 metadata.
    NotObserved,
    /// No validated PFS0 metadata applies.
    NotApplicable,
}
/// Separate filename observation; it never changes structural conclusions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtensionObservation {
    /// Compatible with established evidence.
    Compatible,
    /// Contradicted by established evidence.
    Mismatch,
    /// A supported convention whose precise identity remains unproven.
    NotEstablished,
    /// Not a known content filename convention.
    Unrecognized,
}
/// Typed recognition disposition. Multiple independent top-level claims fail closed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RecognitionOutcome {
    /// Exactly one family established.
    Recognized {
        /// Positive family.
        family: RecognizedFamily,
        /// Independently proven compression representation.
        compression_variant: CompressionVariant,
    },
    /// No supported positive evidence.
    Unknown,
    /// Multiple conflicting positive families.
    Ambiguous {
        /// Families in deterministic probe order.
        families: Vec<RecognizedFamily>,
    },
}
/// Sanitized recognition facts without payload, cryptographic material, or paths.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ContentRecognitionResult {
    /// Byte-derived conclusion independent of the supplied filename.
    pub recognition: RecognitionOutcome,
    /// Future whole-container package/card consideration only; never execution authorization.
    pub package_structure_eligibility: StructuralEligibility,
    /// Filename metadata observation only; never establishes NSX or eligibility.
    pub ticket_name_observation: TicketNameObservation,
    /// Separate extension observation.
    pub extension_observation: ExtensionObservation,
}
/// Stable sanitized operational, malformed-input, and resource failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ContentRecognitionErrorCode {
    /// Input could not be read.
    InputUnavailable,
    /// Declared framing extends beyond its enclosing span.
    TruncatedInput,
    /// Structural relationships are inconsistent.
    MalformedInput,
    /// A supported structural profile is unavailable.
    UnsupportedStructure,
    /// Cumulative parsing ceiling exceeded.
    LimitExceeded,
    /// Bounded allocation failed.
    ResourceLimitExceeded,
}
impl ContentRecognitionErrorCode {
    /// Stable wire spelling.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InputUnavailable => "input_unavailable",
            Self::TruncatedInput => "truncated_input",
            Self::MalformedInput => "malformed_input",
            Self::UnsupportedStructure => "unsupported_structure",
            Self::LimitExceeded => "limit_exceeded",
            Self::ResourceLimitExceeded => "resource_limit_exceeded",
        }
    }
}
/// An error retaining no input bytes or OS diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContentRecognitionError {
    code: ContentRecognitionErrorCode,
}
impl ContentRecognitionError {
    /// Returns the stable error category.
    pub const fn code(self) -> ContentRecognitionErrorCode {
        self.code
    }
}
impl fmt::Display for ContentRecognitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code.as_str())
    }
}
impl std::error::Error for ContentRecognitionError {}
type Result<T> = std::result::Result<T, ContentRecognitionError>;
fn err(code: ContentRecognitionErrorCode) -> ContentRecognitionError {
    ContentRecognitionError { code }
}

fn map_nca_header_error(error: crate::nca::HeaderError) -> ContentRecognitionError {
    use crate::nca::HeaderError;
    err(match error {
        HeaderError::UnsupportedFormat | HeaderError::MalformedInput => {
            ContentRecognitionErrorCode::MalformedInput
        }
        HeaderError::TruncatedInput => ContentRecognitionErrorCode::TruncatedInput,
        HeaderError::InputUnavailable => ContentRecognitionErrorCode::MalformedInput,
        HeaderError::AllocationFailed => ContentRecognitionErrorCode::ResourceLimitExceeded,
    })
}
use ContentRecognitionErrorCode::{
    LimitExceeded, MalformedInput, TruncatedInput, UnsupportedStructure,
};
pub(crate) fn from_probe_error(e: ContainerProbeError) -> ContentRecognitionError {
    err(match e.code() {
        ContainerProbeErrorCode::InputUnavailable => ContentRecognitionErrorCode::InputUnavailable,
        ContainerProbeErrorCode::TruncatedInput => TruncatedInput,
        ContainerProbeErrorCode::LimitExceeded | ContainerProbeErrorCode::NameTooLong => {
            LimitExceeded
        }
        ContainerProbeErrorCode::ResourceLimitExceeded => {
            ContentRecognitionErrorCode::ResourceLimitExceeded
        }
        _ => MalformedInput,
    })
}
const META_LIMIT: u64 = 16 * 1024 * 1024;
const READ_LIMIT: u64 = 256 * 1024 * 1024;
const ENTRY_LIMIT: u64 = 65_536;
/// Cumulative structural work-unit ceiling of 1,000,000 units for compressed
/// layouts.
///
/// Each NCZ section descriptor, NCZBLOCK block-size descriptor, Zstandard
/// frame, and Zstandard block header costs one unit, and the counter is
/// shared by every nested parse of one input. Only parser work is capped;
/// the metadata, read, entry, and name byte ceilings are unchanged. The
/// ceiling binds because every counted item also charges the metadata budget
/// at three bytes at minimum, so that budget alone admits at most about
/// 5.6 million units and this limit sits below it.
const WORK_LIMIT: u64 = 1_000_000;
/// File offset of the root partition header in the supported gamecard profile.
/// A card image starts at the physical 0x1000 layout origin, so the documented
/// physical root at 0x10000 lands at file offset 0xF000.
const ROOT_PLACEMENT: u64 = 0xF000;
/// Root partition names understood by the supported gamecard profile.
const ROOT_NAMES: [&str; 4] = ["update", "normal", "logo", "secure"];
/// Root partitions every supported gamecard carries.
const REQUIRED_NAMES: [&str; 3] = ["update", "normal", "secure"];
#[derive(Default)]
struct Budget {
    metadata: u64,
    reads: u64,
    entries: u64,
    names: u64,
    work: u64,
}
fn charge(value: &mut u64, n: u64, limit: u64) -> Result<()> {
    *value = value.checked_add(n).ok_or(err(LimitExceeded))?;
    if *value > limit {
        return Err(err(LimitExceeded));
    }
    Ok(())
}
struct Parser<'a, R> {
    reader: &'a mut R,
    budget: Budget,
}

/// Only the card parser knows which empty-table encoding a partition may use.
#[derive(Clone, Copy, Eq, PartialEq)]
enum EmptyTablePolicy {
    Strict,
    VersionZeroNormal,
    UpstreamXcz,
}

impl EmptyTablePolicy {
    fn partition(self, version: u8, name: &str) -> Self {
        match self {
            Self::UpstreamXcz => Self::UpstreamXcz,
            Self::Strict if version == 0 && name == "normal" => Self::VersionZeroNormal,
            _ => Self::Strict,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
enum CardLayout {
    Ordinary { padded_normal: Option<u64> },
    Compressed,
}

/// One validated HFS0 member table.
struct Members {
    /// Calculated header size in bytes before any writer alignment padding.
    header_size: u64,
    /// Data span of each member in table order.
    spans: Vec<(u64, u64)>,
    /// Name of each member in table order.
    names: Vec<String>,
    #[cfg(target_os = "macos")]
    /// Stored prefix-hash fields for each member in table order.
    hashes: Vec<HfsHashFields>,
}

impl Members {
    /// A canonical empty table has a 16-byte header even in a 512-byte partition.
    fn has_padded_empty_table(&self) -> bool {
        self.spans.is_empty() && self.header_size == 0x200
    }
}

#[cfg(target_os = "macos")]
struct HfsHashFields {
    hashed_size: u32,
    reserved: [u8; 8],
    digest: [u8; 32],
}

/// A secure-partition member selected for the bounded XCI-to-NSP profile.
#[cfg(target_os = "macos")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct XciSecureMember {
    pub(crate) name: String,
    pub(crate) offset: u64,
    pub(crate) length: u64,
}

/// Structurally validated direct members of one XCI secure partition.
#[cfg(target_os = "macos")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct XciConversionSource {
    pub(crate) secure_members: Vec<XciSecureMember>,
    pub(crate) secure_partition_offset: u64,
    pub(crate) secure_partition_length: u64,
    pub(crate) has_logo_partition: bool,
    pub(crate) root_hfs0_header_size: u64,
    pub(crate) root_hfs0_table_size: u64,
    pub(crate) root_entries: Vec<XciConversionEntry>,
    pub(crate) secure_hfs0_table_size: u64,
    pub(crate) secure_entries: Vec<XciConversionEntry>,
    pub(crate) all_hfs_entry_hashes_absent: bool,
    pub(crate) root_hash_status: XciRootHashStatus,
}

/// Raw offsets, sizes, and declared digest fields for one conversion HFS0 entry.
#[cfg(target_os = "macos")]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct XciConversionEntry {
    pub(crate) name: String,
    pub(crate) offset: u64,
    pub(crate) length: u64,
    pub(crate) hashed_size: u32,
    pub(crate) reserved_offset: [u8; 8],
    pub(crate) digest: [u8; 32],
}

/// Describes the card-header root digest check applied to a conversion input.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum XciRootHashStatus {
    /// Ordinary XCI conversion does not verify this field.
    NotChecked,
    /// The digest matches the declared root HFS0 header region.
    Verified,
    /// The copied digest is stale and every HFS0 entry hash is exactly absent.
    StaleUnverified,
}
fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(err(MalformedInput))
}
fn u32le(b: &[u8]) -> u64 {
    u32::from_le_bytes(b.try_into().expect("fixed field")) as u64
}
fn u64le(b: &[u8]) -> u64 {
    u64::from_le_bytes(b.try_into().expect("fixed field"))
}
/// Declared card capacity, in 0x200-byte pages, for the documented RomSize
/// codes: 0xFA 1 GiB, 0xF8 2 GiB, 0xF0 4 GiB, 0xE0 8 GiB, 0xE1 16 GiB, and
/// 0xE2 32 GiB. Returns `None` for a code that does not name a supported
/// card size.
pub(crate) fn rom_size_pages(code: u64) -> Option<u64> {
    Some(match code {
        0xFA => 1 << 21,
        0xF8 => 1 << 22,
        0xF0 => 1 << 23,
        0xE0 => 1 << 24,
        0xE1 => 1 << 25,
        0xE2 => 1 << 26,
        _ => return None,
    })
}
impl<R: Read + Seek> Parser<'_, R> {
    fn read(&mut self, pos: u64, end: u64, n: usize) -> Result<Vec<u8>> {
        if add(pos, n as u64)? > end {
            return Err(err(TruncatedInput));
        }
        charge(&mut self.budget.metadata, n as u64, META_LIMIT)?;
        charge(&mut self.budget.reads, n as u64, READ_LIMIT)?;
        let mut b = Vec::new();
        b.try_reserve_exact(n)
            .map_err(|_| err(ContentRecognitionErrorCode::ResourceLimitExceeded))?;
        b.resize(n, 0);
        self.reader
            .seek(SeekFrom::Start(pos))
            .map_err(|_| err(ContentRecognitionErrorCode::InputUnavailable))?;
        self.reader.read_exact(&mut b).map_err(|e| {
            err(if e.kind() == std::io::ErrorKind::UnexpectedEof {
                TruncatedInput
            } else {
                ContentRecognitionErrorCode::InputUnavailable
            })
        })?;
        Ok(b)
    }
    fn marker(&mut self, start: u64, end: u64, offset: u64, magic: &[u8]) -> Result<bool> {
        let pos = add(start, offset)?;
        if add(pos, magic.len() as u64)? > end {
            return Ok(false);
        }
        Ok(self.read(pos, end, magic.len())? == magic)
    }
    fn members(&mut self, n: u64) -> Result<()> {
        charge(&mut self.budget.entries, n, ENTRY_LIMIT)
    }
    /// Validates a table, names, hash-target spans, and immediate-parent bounds.
    /// Returns the calculated header size, and each member's span and name in
    /// table order.
    fn hfs(&mut self, start: u64, end: u64, policy: EmptyTablePolicy) -> Result<Members> {
        let h = self.read(start, end, 16)?;
        if &h[..4] != b"HFS0" || h[12..].iter().any(|b| *b != 0) {
            return Err(err(MalformedInput));
        }
        let count = u32le(&h[4..8]);
        self.members(count)?;
        let names = u32le(&h[8..12]);
        let valid_names = match (count, names) {
            (0, 0) => true,
            (0, 1) => policy == EmptyTablePolicy::UpstreamXcz,
            (0, 496) => {
                policy == EmptyTablePolicy::VersionZeroNormal
                    && start.is_multiple_of(0x200)
                    && end.checked_sub(start) == Some(0x200)
            }
            (0, _) | (_, 0) => false,
            _ => names <= META_LIMIT,
        };
        if !valid_names {
            return Err(err(MalformedInput));
        }
        let table = count.checked_mul(64).ok_or(err(MalformedInput))?;
        let size = add(add(16, table)?, names)?;
        let data = add(start, size)?;
        let b = self.read(
            add(start, 16)?,
            end,
            usize::try_from(add(table, names)?).map_err(|_| err(LimitExceeded))?,
        )?;
        let strings = &b[table as usize..];
        if (count == 0 && strings.iter().any(|&byte| byte != 0))
            || (!strings.is_empty()
                && (strings.last() != Some(&0) || std::str::from_utf8(strings).is_err()))
        {
            return Err(err(MalformedInput));
        }
        let mut spans = Vec::new();
        let mut names_out = Vec::new();
        #[cfg(target_os = "macos")]
        let mut hashes = Vec::new();
        spans
            .try_reserve_exact(count as usize)
            .map_err(|_| err(ContentRecognitionErrorCode::ResourceLimitExceeded))?;
        names_out
            .try_reserve_exact(count as usize)
            .map_err(|_| err(ContentRecognitionErrorCode::ResourceLimitExceeded))?;
        #[cfg(target_os = "macos")]
        hashes
            .try_reserve_exact(count as usize)
            .map_err(|_| err(ContentRecognitionErrorCode::ResourceLimitExceeded))?;
        let mut previous = 0;
        for r in b[..table as usize].as_chunks::<64>().0.iter() {
            let off = u64le(&r[..8]);
            let len = u64le(&r[8..16]);
            let name = u32le(&r[16..20]) as usize;
            let hashed = u32le(&r[20..24]);
            let legacy_reserved_offset = u64le(&r[24..32]);
            #[cfg(target_os = "macos")]
            let reserved: [u8; 8] = r[24..32].try_into().expect("fixed HFS0 field");
            if add(legacy_reserved_offset, hashed)? > len || off < previous {
                return Err(err(MalformedInput));
            }
            let tail = strings.get(name..).ok_or(err(MalformedInput))?;
            if name > 0 && strings[name - 1] != 0 {
                return Err(err(MalformedInput));
            }
            let length = tail
                .iter()
                .position(|b| *b == 0)
                .ok_or(err(MalformedInput))?;
            if length == 0 || length > 4096 {
                return Err(err(MalformedInput));
            }
            charge(&mut self.budget.names, length as u64, META_LIMIT)?;
            let mut member_name = String::new();
            member_name
                .try_reserve_exact(length)
                .map_err(|_| err(ContentRecognitionErrorCode::ResourceLimitExceeded))?;
            member_name
                .push_str(std::str::from_utf8(&tail[..length]).map_err(|_| err(MalformedInput))?);
            names_out.push(member_name);
            previous = add(off, len)?;
            let s = add(data, off)?;
            let e = add(s, len)?;
            if e > end {
                return Err(err(TruncatedInput));
            }
            spans.push((s, e));
            #[cfg(target_os = "macos")]
            hashes.push(HfsHashFields {
                hashed_size: u32::try_from(hashed).map_err(|_| err(MalformedInput))?,
                reserved,
                digest: r[32..64].try_into().expect("fixed HFS0 field"),
            });
        }
        Ok(Members {
            header_size: size,
            spans,
            names: names_out,
            #[cfg(target_os = "macos")]
            hashes,
        })
    }
    /// Validates the supported gamecard image profile.
    ///
    /// The root partition must sit at its documented placement, use only the
    /// known root names once each, keep the update, normal, and secure
    /// partitions, and bound one nested HFS0 per entry. An ordinary card must
    /// also relate the RomArea page address to the secure partition placement.
    /// Compressed cards reuse the source card header, so a validated NCZ member
    /// permits a copied address that differs from the rebuilt secure partition.
    /// A copied address must still reach the documented root placement, start
    /// inside the capacity declared by its documented RomSize code and no
    /// later than the declared valid-data end, and keep that valid-data end
    /// within the same capacity.
    fn xci(&mut self, end: u64, policy: EmptyTablePolicy) -> Result<CardLayout> {
        let h = self.read(0, end, 0x200)?;
        let page = u32le(&h[0x104..0x108]);
        let root = u64le(&h[0x130..0x138]);
        let declared = u64le(&h[0x138..0x140]);
        if root != ROOT_PLACEMENT {
            return Err(err(UnsupportedStructure));
        }
        if declared < 16 || add(root, declared)? > end {
            return Err(err(MalformedInput));
        }
        let members = self.hfs(root, end, policy)?;
        if members.header_size > declared || members.spans.is_empty() {
            return Err(err(MalformedInput));
        }
        if members.names.len() > ROOT_NAMES.len() {
            return Err(err(UnsupportedStructure));
        }
        let mut seen = Vec::new();
        for name in &members.names {
            if !ROOT_NAMES.contains(&name.as_str()) || seen.contains(&name.as_str()) {
                return Err(err(UnsupportedStructure));
            }
            seen.push(name.as_str());
        }
        if !REQUIRED_NAMES.iter().all(|name| seen.contains(name)) {
            return Err(err(UnsupportedStructure));
        }
        let mut compressed = false;
        let mut padded_normal = None;
        let mut secure_start = 0;
        for (name, &(start, stop)) in members.names.iter().zip(&members.spans) {
            if start < add(root, declared)? || !start.is_multiple_of(0x200) {
                return Err(err(MalformedInput));
            }
            if name == "secure" {
                secure_start = start;
            }
            let partition = self.hfs(start, stop, policy.partition(h[0x10e], name))?;
            if partition.has_padded_empty_table() {
                padded_normal = Some(start);
            }
            for (begin, finish) in partition.spans {
                let ncz = self.ncz(begin, finish)?;
                compressed |= ncz;
                if !ncz {
                    self.optional_nca(begin, finish)?;
                }
            }
        }
        // Ordinary XCI pages count from byte zero of the serialized file.
        if compressed {
            // A compressed leaf can precede or follow the normal partition.
            if padded_normal.is_some() {
                return Err(err(MalformedInput));
            }
            let minimum_page = (ROOT_PLACEMENT + 0x1000) / 0x200;
            if page < minimum_page {
                return Err(err(UnsupportedStructure));
            }
            // The copied address must also fit the geometry the card header
            // declares: a documented RomSize capacity, a ROM area that starts
            // inside that capacity and no later than the valid-data end, and a
            // valid-data end the card can represent.
            let capacity = rom_size_pages(u64::from(h[0x10D])).ok_or(err(UnsupportedStructure))?;
            let valid_end = u32le(&h[0x118..0x11c]);
            if page >= capacity || valid_end > capacity || page > valid_end {
                return Err(err(UnsupportedStructure));
            }
            return Ok(CardLayout::Compressed);
        }
        if page != secure_start / 0x200 {
            return Err(err(UnsupportedStructure));
        }
        Ok(CardLayout::Ordinary { padded_normal })
    }

    #[cfg(target_os = "macos")]
    fn xci_for_trimming(&mut self, length: u64) -> Result<u64> {
        let header = self.read(0, length, 0x200)?;
        if &header[0x100..0x104] != b"HEAD"
            || u32le(&header[0x108..0x10c]) != u64::from(u32::MAX)
            || header[0x10e] != 0
            || header[0x10f] & !0x1f != 0
            || header[0x11c..0x120].iter().any(|byte| *byte != 0)
        {
            return Err(err(UnsupportedStructure));
        }

        let capacity_pages =
            rom_size_pages(u64::from(header[0x10d])).ok_or(err(UnsupportedStructure))?;
        let valid_data_end_page = u32le(&header[0x118..0x11c]);
        let capacity_bytes = capacity_pages
            .checked_mul(0x200)
            .ok_or(err(MalformedInput))?;
        if valid_data_end_page >= capacity_pages {
            return Err(err(UnsupportedStructure));
        }
        let endpoint = valid_data_end_page
            .checked_add(1)
            .and_then(|pages| pages.checked_mul(0x200))
            .ok_or(err(MalformedInput))?;
        if endpoint > capacity_bytes || endpoint > length {
            return Err(err(UnsupportedStructure));
        }

        let rom_area_start_page = u32le(&header[0x104..0x108]);
        if rom_area_start_page >= capacity_pages || rom_area_start_page > valid_data_end_page {
            return Err(err(UnsupportedStructure));
        }

        let root = u64le(&header[0x130..0x138]);
        let declared_root_header_length = u64le(&header[0x138..0x140]);
        if root != ROOT_PLACEMENT || declared_root_header_length < 16 {
            return Err(err(UnsupportedStructure));
        }
        let root_header_end = add(root, declared_root_header_length)?;
        if root_header_end > endpoint {
            return Err(err(MalformedInput));
        }

        let root_members = self.hfs(root, endpoint, EmptyTablePolicy::Strict)?;
        if root_members.header_size > declared_root_header_length
            || root_members.spans.is_empty()
            || root_members.names.len() > ROOT_NAMES.len()
        {
            return Err(err(MalformedInput));
        }
        self.verify_hfs_hashes(&root_members)?;
        let declared_root_digest: [u8; 32] = header[0x140..0x160]
            .try_into()
            .expect("fixed XCI root digest field");
        if self.hash_prefix(root, endpoint, declared_root_header_length)? != declared_root_digest {
            return Err(err(MalformedInput));
        }

        let mut seen = Vec::new();
        for name in &root_members.names {
            if !ROOT_NAMES.contains(&name.as_str()) || seen.contains(&name.as_str()) {
                return Err(err(UnsupportedStructure));
            }
            seen.push(name.as_str());
        }
        if !REQUIRED_NAMES.iter().all(|name| seen.contains(name)) {
            return Err(err(UnsupportedStructure));
        }

        let mut required_end = root_header_end;
        let mut secure_start = None;
        for (name, &(start, stop)) in root_members.names.iter().zip(&root_members.spans) {
            if start < root_header_end || !start.is_multiple_of(0x200) {
                return Err(err(MalformedInput));
            }
            if name == "secure" {
                secure_start = Some(start);
            }
            required_end = required_end.max(stop);
            let partition = self.hfs(start, stop, EmptyTablePolicy::Strict.partition(0, name))?;
            self.verify_hfs_hashes(&partition)?;
            required_end = required_end.max(add(start, partition.header_size)?);
            for &(member_start, finish) in &partition.spans {
                if self.marker(member_start, finish, 0x4000, b"NCZSECTN")? {
                    return Err(err(UnsupportedStructure));
                }
                required_end = required_end.max(finish);
            }
        }
        let secure_start = secure_start.ok_or(err(UnsupportedStructure))?;
        if secure_start % 0x200 != 0 || rom_area_start_page != secure_start / 0x200 {
            return Err(err(UnsupportedStructure));
        }
        if required_end != endpoint {
            return Err(err(MalformedInput));
        }
        Ok(endpoint)
    }

    #[cfg(target_os = "macos")]
    fn conversion_source_with_hash_policy(
        &mut self,
        end: u64,
        layout: CardLayout,
    ) -> Result<XciConversionSource> {
        let (policy, expected_normal) = match layout {
            CardLayout::Ordinary { padded_normal } => (EmptyTablePolicy::Strict, padded_normal),
            CardLayout::Compressed => (EmptyTablePolicy::UpstreamXcz, None),
        };
        let allow_absent_hashes = layout == CardLayout::Compressed;
        let header = self.read(0, end, 0x200)?;
        let root = u64le(&header[0x130..0x138]);
        let root_header_size = u64le(&header[0x138..0x140]);
        let root_members = self.hfs(root, end, policy)?;
        let root_entries = Self::conversion_hfs_entries(&root_members)?;
        let mut all_hfs_entry_hashes_absent = allow_absent_hashes;
        if allow_absent_hashes {
            self.verify_hfs_hashes_with_policy(
                &root_members,
                true,
                &mut all_hfs_entry_hashes_absent,
            )?;
        } else {
            self.verify_hfs_hashes(&root_members)?;
        }

        let mut secure_members = Vec::new();
        let mut update_seen = false;
        let mut normal_seen = false;
        let mut padded_normal = None;
        let mut secure_seen = false;
        let mut logo_seen = false;
        let mut secure_partition_offset = 0;
        let mut secure_partition_length = 0;
        let mut secure_hfs0_table_size = 0;
        let mut secure_entries = Vec::new();
        for (name, &(start, stop)) in root_members.names.iter().zip(&root_members.spans) {
            let partition_policy = match policy.partition(header[0x10e], name) {
                EmptyTablePolicy::VersionZeroNormal if expected_normal != Some(start) => {
                    EmptyTablePolicy::Strict
                }
                other => other,
            };
            let partition = self.hfs(start, stop, partition_policy)?;
            if allow_absent_hashes {
                self.verify_hfs_hashes_with_policy(
                    &partition,
                    true,
                    &mut all_hfs_entry_hashes_absent,
                )?;
            } else {
                self.verify_hfs_hashes(&partition)?;
            }
            match name.as_str() {
                "update" => {
                    if update_seen || !partition.spans.is_empty() {
                        return Err(err(UnsupportedStructure));
                    }
                    update_seen = true;
                }
                "normal" => {
                    if normal_seen || !partition.spans.is_empty() {
                        return Err(err(UnsupportedStructure));
                    }
                    normal_seen = true;
                    if partition.has_padded_empty_table() {
                        padded_normal = Some(start);
                    }
                }
                "logo" => {
                    if logo_seen || !partition.spans.is_empty() {
                        return Err(err(UnsupportedStructure));
                    }
                    logo_seen = true;
                }
                "secure" => {
                    if secure_seen {
                        return Err(err(UnsupportedStructure));
                    }
                    secure_seen = true;
                    secure_partition_offset = start;
                    secure_partition_length = stop.checked_sub(start).ok_or(err(MalformedInput))?;
                    secure_hfs0_table_size = partition.header_size;
                    secure_entries = Self::conversion_hfs_entries(&partition)?;
                    if !matches!(partition.spans.len(), 2 | 3) {
                        return Err(err(UnsupportedStructure));
                    }
                    secure_members
                        .try_reserve_exact(partition.spans.len())
                        .map_err(|_| err(ContentRecognitionErrorCode::ResourceLimitExceeded))?;
                    for (&(member_start, member_end), member_name) in
                        partition.spans.iter().zip(&partition.names)
                    {
                        let length = member_end
                            .checked_sub(member_start)
                            .ok_or(err(MalformedInput))?;
                        secure_members.push(XciSecureMember {
                            name: member_name.clone(),
                            offset: member_start,
                            length,
                        });
                    }
                }
                _ => return Err(err(UnsupportedStructure)),
            }
        }
        // Both passes must observe the same encoding at the same location.
        if padded_normal != expected_normal {
            return Err(err(MalformedInput));
        }
        if !update_seen || !normal_seen || !secure_seen || !matches!(secure_members.len(), 2 | 3) {
            return Err(err(UnsupportedStructure));
        }
        let root_hash_status = if allow_absent_hashes {
            let root_end = add(root, root_header_size)?;
            let calculated = self.hash_prefix(root, root_end, root_header_size)?;
            let declared: [u8; 32] = header[0x140..0x160]
                .try_into()
                .expect("fixed XCI root hash field");
            if calculated == declared {
                XciRootHashStatus::Verified
            } else if all_hfs_entry_hashes_absent {
                XciRootHashStatus::StaleUnverified
            } else {
                return Err(err(MalformedInput));
            }
        } else {
            XciRootHashStatus::NotChecked
        };
        Ok(XciConversionSource {
            secure_members,
            secure_partition_offset,
            secure_partition_length,
            has_logo_partition: logo_seen,
            root_hfs0_header_size: root_header_size,
            root_hfs0_table_size: root_members.header_size,
            root_entries,
            secure_hfs0_table_size,
            secure_entries,
            all_hfs_entry_hashes_absent,
            root_hash_status,
        })
    }

    #[cfg(target_os = "macos")]
    fn conversion_hfs_entries(members: &Members) -> Result<Vec<XciConversionEntry>> {
        if members.spans.len() != members.names.len() || members.hashes.len() != members.names.len()
        {
            return Err(err(MalformedInput));
        }
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(members.names.len())
            .map_err(|_| err(ContentRecognitionErrorCode::ResourceLimitExceeded))?;
        for ((name, &(start, end)), hash) in members
            .names
            .iter()
            .zip(&members.spans)
            .zip(&members.hashes)
        {
            entries.push(XciConversionEntry {
                name: name.clone(),
                offset: start,
                length: end.checked_sub(start).ok_or(err(MalformedInput))?,
                hashed_size: hash.hashed_size,
                reserved_offset: hash.reserved,
                digest: hash.digest,
            });
        }
        Ok(entries)
    }

    #[cfg(target_os = "macos")]
    fn verify_hfs_hashes(&mut self, members: &Members) -> Result<()> {
        let mut all_absent = false;
        self.verify_hfs_hashes_with_policy(members, false, &mut all_absent)
    }

    #[cfg(target_os = "macos")]
    fn verify_hfs_hashes_with_policy(
        &mut self,
        members: &Members,
        allow_absent: bool,
        all_absent: &mut bool,
    ) -> Result<()> {
        if members.spans.len() != members.hashes.len() {
            return Err(err(MalformedInput));
        }
        for (&(start, end), fields) in members.spans.iter().zip(&members.hashes) {
            let member_length = end.checked_sub(start).ok_or(err(MalformedInput))?;
            let hashed_size = u64::from(fields.hashed_size);
            if fields.reserved.iter().any(|byte| *byte != 0) {
                return Err(err(MalformedInput));
            }
            if hashed_size == 0 {
                if allow_absent && fields.digest == [0; 32] {
                    continue;
                }
                return Err(err(MalformedInput));
            }
            *all_absent = false;
            if hashed_size > member_length {
                return Err(err(MalformedInput));
            }
            if self.hash_prefix(start, end, hashed_size)? != fields.digest {
                return Err(err(MalformedInput));
            }
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    fn hash_prefix(&mut self, start: u64, end: u64, length: u64) -> Result<[u8; 32]> {
        if add(start, length)? > end {
            return Err(err(TruncatedInput));
        }
        charge(&mut self.budget.reads, length, READ_LIMIT)?;
        self.reader
            .seek(SeekFrom::Start(start))
            .map_err(|_| err(ContentRecognitionErrorCode::InputUnavailable))?;
        let mut hasher = Sha256::new();
        let mut buffer = [0_u8; 64 * 1024];
        let mut remaining = length;
        while remaining > 0 {
            let count = usize::try_from(remaining.min(buffer.len() as u64))
                .map_err(|_| err(LimitExceeded))?;
            self.reader
                .read_exact(&mut buffer[..count])
                .map_err(|error| {
                    err(if error.kind() == std::io::ErrorKind::UnexpectedEof {
                        TruncatedInput
                    } else {
                        ContentRecognitionErrorCode::InputUnavailable
                    })
                })?;
            hasher.update(&buffer[..count]);
            remaining -= count as u64;
        }
        Ok(hasher.finalize().into())
    }

    /// Validates NCZ layout without reading key/counter fields or decoding encoded payload.
    fn ncz(&mut self, start: u64, end: u64) -> Result<bool> {
        if !self.marker(start, end, 0x4000, b"NCZSECTN")? {
            return Ok(false);
        }
        let count = u64le(&self.read(add(start, 0x4008)?, end, 8)?);
        if count == 0 {
            return Err(err(MalformedInput));
        }
        self.members(count)?;
        let table = count.checked_mul(64).ok_or(err(MalformedInput))?;
        let mut pos = add(start, 0x4010)?;
        let data = add(pos, table)?;
        if data > end {
            return Err(err(TruncatedInput));
        }
        // Charge opaque key/counter slots as metadata, but never read or retain them.
        charge(
            &mut self.budget.metadata,
            count.checked_mul(32).ok_or(err(LimitExceeded))?,
            META_LIMIT,
        )?;
        let mut prior = None;
        for _ in 0..count {
            charge(&mut self.budget.work, 1, WORK_LIMIT)?;
            let r = self.read(pos, end, 32)?;
            let off = u64le(&r[..8]);
            let size = u64le(&r[8..16]);
            let crypto = u64le(&r[16..24]);
            if size == 0 || !matches!(crypto, 1 | 3 | 4) || r[24..].iter().any(|b| *b != 0) {
                return Err(err(MalformedInput));
            }
            if let Some(p) = prior
                && off != p
            {
                return Err(err(UnsupportedStructure));
            }
            prior = Some(add(off, size)?);
            pos = add(pos, 64)?;
        }
        let decoded = prior
            .ok_or(err(MalformedInput))?
            .checked_sub(0x4000)
            .filter(|n| *n > 0)
            .ok_or(err(MalformedInput))?;
        if self.marker(data, end, 0, b"NCZBLOCK")? {
            let h = self.read(data, end, 24)?;
            if h[8..11] != [2, 1, 0] || !(14..=32).contains(&h[11]) {
                return Err(err(MalformedInput));
            }
            let block = 1u64 << h[11];
            let count = u32le(&h[12..16]);
            let size = u64le(&h[16..24]);
            if size != decoded || count != size.div_ceil(block) {
                return Err(err(MalformedInput));
            }
            self.members(count)?;
            let list_start = add(data, 24)?;
            let list_bytes = count.checked_mul(4).ok_or(err(LimitExceeded))?;
            let mut cursor = add(list_start, list_bytes)?;
            if cursor > end {
                return Err(err(TruncatedInput));
            }
            for i in 0..count {
                charge(&mut self.budget.work, 1, WORK_LIMIT)?;
                let len = u32le(&self.read(add(list_start, i * 4)?, end, 4)?);
                let expected = (size - i * block).min(block);
                if len == 0 || len > expected {
                    return Err(err(MalformedInput));
                }
                let next = add(cursor, len)?;
                if next > end {
                    return Err(err(TruncatedInput));
                }
                if len < expected {
                    self.frames(cursor, next, Some(expected))?;
                }
                cursor = next;
            }
            if cursor != end {
                return Err(err(MalformedInput));
            }
        } else {
            self.frames(data, end, Some(decoded))?;
        }
        Ok(true)
    }
    /// Walks Zstandard headers and encoded block spans; checksums are bounded, not verified.
    fn frames(&mut self, mut pos: u64, end: u64, expected: Option<u64>) -> Result<()> {
        let mut total = 0u64;
        let mut known = true;
        let mut frames = 0;
        while pos < end {
            frames += 1;
            charge(&mut self.budget.work, 1, WORK_LIMIT)?;
            let h = self.read(pos, end, 5)?;
            pos = add(pos, 5)?;
            if h[..4] != [0x28, 0xb5, 0x2f, 0xfd] || h[4] & 0x18 != 0 {
                return Err(err(MalformedInput));
            }
            let d = h[4];
            let single = d & 0x20 != 0;
            let checksum = d & 4 != 0;
            let window = if !single {
                let w = self.read(pos, end, 1)?[0];
                pos = add(pos, 1)?;
                let base = 1u64 << (10 + (w >> 3));
                base + (base / 8) * u64::from(w & 7)
            } else {
                u64::MAX
            };
            let dictionary = [0, 1, 2, 4][(d & 3) as usize];
            if dictionary > 0 {
                let id = self.read(pos, end, dictionary)?;
                pos = add(pos, dictionary as u64)?;
                if id.iter().any(|b| *b != 0) {
                    return Err(err(UnsupportedStructure));
                }
            }
            let fcs = match d >> 6 {
                0 => usize::from(single),
                1 => 2,
                2 => 4,
                _ => 8,
            };
            let declared = if fcs > 0 {
                let b = self.read(pos, end, fcs)?;
                pos = add(pos, fcs as u64)?;
                let mut v = 0u64;
                for (i, b) in b.iter().enumerate() {
                    v |= u64::from(*b) << (i * 8);
                }
                if fcs == 2 {
                    v += 256;
                }
                Some(v)
            } else {
                None
            };
            let max_block = window
                .min(declared.filter(|_| single).unwrap_or(u64::MAX))
                .min(128 * 1024);
            let mut plain = 0u64;
            let mut all_plain = true;
            loop {
                charge(&mut self.budget.work, 1, WORK_LIMIT)?;
                let b = self.read(pos, end, 3)?;
                pos = add(pos, 3)?;
                let v = u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2]) << 16);
                let kind = (v >> 1) & 3;
                let len = u64::from(v >> 3);
                if kind == 3 || len > max_block {
                    return Err(err(MalformedInput));
                }
                if kind == 2 {
                    all_plain = false;
                    if len == 0 {
                        return Err(err(MalformedInput));
                    }
                } else {
                    plain = add(plain, len)?;
                }
                pos = add(pos, if kind == 1 { 1 } else { len })?;
                if pos > end {
                    return Err(err(TruncatedInput));
                }
                if v & 1 != 0 {
                    break;
                }
            }
            if checksum {
                self.read(pos, end, 4)?;
                pos = add(pos, 4)?;
            }
            if all_plain && declared.is_some_and(|n| n != plain) {
                return Err(err(MalformedInput));
            }
            if let Some(n) = declared {
                total = add(total, n)?;
            } else if all_plain {
                total = add(total, plain)?;
            } else {
                known = false;
            }
        }
        if frames == 0 || (known && expected.is_some_and(|n| n != total)) {
            return Err(err(MalformedInput));
        }
        Ok(())
    }
    /// Supports readable NCA3 headers with ordinary, nonextended FS semantics.
    fn nca(&mut self, start: u64, end: u64) -> Result<bool> {
        if !self.marker(start, end, 0x200, b"NCA3")? {
            return Ok(false);
        }
        let h = self.read(start, end, 0xc00)?;
        let block: [u8; crate::nca::HEADER_SIZE] =
            h.as_slice().try_into().map_err(|_| err(MalformedInput))?;
        let header =
            crate::nca::parse_header_block(&block, end - start).map_err(map_nca_header_error)?;
        for partition in &header.partitions {
            let i = usize::from(partition.index);
            let fs = &h[0x400 + i * 0x200..0x600 + i * 0x200];
            // Extended patch/sparse/compression/metadata-hash layouts need separate qualification.
            if fs[5] != 0
                || fs[0x100..0x140].iter().any(|b| *b != 0)
                || fs[0x148..0x200].iter().any(|b| *b != 0)
                || fs[4] > 3
            {
                return Err(err(UnsupportedStructure));
            }
            // Atmosphere names byte 2 FsType and byte 3 HashType. Older
            // hactool names these partition_type and fs_type respectively.
            if fs[2] != 1 || fs[3] != 2 {
                return Err(err(UnsupportedStructure));
            }
            let block = u32le(&fs[0x28..0x2c]);
            let layers = u32le(&fs[0x2c..0x30]);
            if !block.is_power_of_two() || block < 32 || !(2..=5).contains(&layers) {
                return Err(err(MalformedInput));
            }
            let mut last = 0;
            let mut previous_size = None;
            for layer in 0..layers as usize {
                let field = 0x30 + layer * 16;
                let offset = u64le(&fs[field..field + 8]);
                let length = u64le(&fs[field + 8..field + 16]);
                if offset > i64::MAX as u64
                    || length == 0
                    || length > i64::MAX as u64
                    || offset < last
                    || add(offset, length)? > partition.size
                {
                    return Err(err(MalformedInput));
                }
                if let Some(parent_size) = previous_size
                    && length
                        .div_ceil(block)
                        .checked_mul(32)
                        .is_none_or(|n| n > parent_size)
                {
                    return Err(err(MalformedInput));
                }
                previous_size = Some(length);
                last = add(offset, length)?;
            }
            if fs[0x30 + layers as usize * 16..0x100]
                .iter()
                .any(|b| *b != 0)
            {
                return Err(err(MalformedInput));
            }
        }
        Ok(true)
    }
    /// Parses an optional nested NCA member.
    ///
    /// Truncated, malformed, or unsupported optional NCA bytes leave an
    /// independently proven container intact. Input and budget failures remain
    /// typed errors.
    fn optional_nca(&mut self, start: u64, end: u64) -> Result<()> {
        match self.nca(start, end) {
            Ok(_) => Ok(()),
            Err(error)
                if matches!(
                    error.code(),
                    MalformedInput | TruncatedInput | UnsupportedStructure
                ) =>
            {
                Ok(())
            }
            Err(error) => Err(error),
        }
    }
}

/// Validates the strict ordinary version-zero XCI profile used by trimming.
/// The returned endpoint is the exclusive byte offset derived from the
/// authenticated valid-data-end page. Parsing and hash reads share the normal
/// recognition budgets.
#[cfg(target_os = "macos")]
pub(crate) fn inspect_xci_for_trimming<R: Read + Seek>(reader: &mut R, length: u64) -> Result<u64> {
    let mut parser = Parser {
        reader,
        budget: Budget::default(),
    };
    parser.xci_for_trimming(length)
}
/// Extracts direct secure-partition members from a Slice A XCI image.
///
/// The image must carry the `HEAD` marker at offset `0x100`. Conversion also
/// checks HFS0 prefix hashes and reserved fields, rejects unsupported
/// partition payloads, and refuses compressed card members.
#[cfg(target_os = "macos")]
pub(crate) fn inspect_xci_for_conversion<R: Read + Seek>(
    reader: &mut R,
    length: u64,
) -> Result<XciConversionSource> {
    let layout = {
        let mut parser = Parser {
            reader,
            budget: Budget::default(),
        };
        if !parser.marker(0, length, 0x100, b"HEAD")? {
            return Err(err(UnsupportedStructure));
        }
        parser.xci(length, EmptyTablePolicy::Strict)?
    };
    if layout == CardLayout::Compressed {
        return Err(err(UnsupportedStructure));
    }
    let mut parser = Parser {
        reader,
        budget: Budget::default(),
    };
    parser.conversion_source_with_hash_policy(length, layout)
}

/// Qualifies an XCZ source for the bounded XCZ-to-XCI profile.
///
/// XCZ inputs may represent an absent HFS0 entry digest only when both the
/// declared hashed size and digest are zero. Any present digest is checked over
/// its declared bounded prefix. A copied card-header root digest may be stale
/// only when every HFS0 entry digest is absent; that state is reported without
/// treating the root digest as verified. Ordinary XCI conversion continues to
/// use the stricter `inspect_xci_for_conversion` path.
#[cfg(target_os = "macos")]
pub(crate) fn inspect_xcz_for_conversion<R: Read + Seek>(
    reader: &mut R,
    length: u64,
) -> Result<XciConversionSource> {
    let layout = {
        let mut parser = Parser {
            reader,
            budget: Budget::default(),
        };
        if !parser.marker(0, length, 0x100, b"HEAD")? {
            return Err(err(UnsupportedStructure));
        }
        parser.xci(length, EmptyTablePolicy::UpstreamXcz)?
    };
    if layout != CardLayout::Compressed {
        return Err(err(UnsupportedStructure));
    }
    let mut parser = Parser {
        reader,
        budget: Budget::default(),
    };
    parser.conversion_source_with_hash_policy(length, layout)
}

pub(crate) fn recognize<R: Read + Seek>(
    reader: &mut R,
    size: u64,
    path: &Path,
) -> Result<ContentRecognitionResult> {
    let mut p = Parser {
        reader,
        budget: Budget::default(),
    };
    let mut claims = Vec::new();
    let mut ticket = TicketNameObservation::NotApplicable;
    if p.marker(0, size, 0, b"PFS0")? {
        // The existing probe is unchanged; account its tables before invoking it.
        let h = p.read(0, size, 16)?;
        let count = u32le(&h[4..8]);
        p.members(count)?;
        let metadata = add(
            count.checked_mul(24).ok_or(err(LimitExceeded))?,
            u32le(&h[8..12]),
        )?;
        charge(&mut p.budget.metadata, metadata, META_LIMIT)?;
        charge(&mut p.budget.reads, add(metadata, 16)?, READ_LIMIT)?;
        let result = crate::pfs0::probe(p.reader, size).map_err(from_probe_error)?;
        ticket = TicketNameObservation::NotObserved;
        let mut compressed = false;
        for e in result.entries {
            charge(&mut p.budget.names, e.name.len() as u64, META_LIMIT)?;
            if e.name.to_ascii_lowercase().ends_with(".tik") {
                ticket = TicketNameObservation::Present;
            }
            let end = add(e.file_offset, e.size)?;
            let ncz = p.ncz(e.file_offset, end)?;
            compressed |= ncz;
            if !ncz {
                p.optional_nca(e.file_offset, end)?;
            }
        }
        claims.push((RecognizedFamily::Pfs0, compressed));
    }
    if p.marker(0, size, 0x100, b"HEAD")? {
        let compressed = p.xci(size, EmptyTablePolicy::Strict)? == CardLayout::Compressed;
        claims.push((RecognizedFamily::Xci, compressed));
    }
    let ncz = p.ncz(0, size)?;
    if ncz {
        claims.push((RecognizedFamily::Ncz, true));
    }
    // NCZ preserves the original NCA header. Its archive size describes the
    // reconstructed image, not this representation's physical span, so it
    // cannot establish an independent standalone NCA claim.
    if !ncz && p.nca(0, size)? {
        claims.push((RecognizedFamily::Nca, false));
    }
    let (recognition, eligibility) = match claims.as_slice() {
        [] => (
            RecognitionOutcome::Unknown,
            StructuralEligibility::NotEstablished,
        ),
        [(family, compressed)] => (
            RecognitionOutcome::Recognized {
                family: *family,
                compression_variant: if *compressed {
                    CompressionVariant::Ncz
                } else {
                    CompressionVariant::NotEstablished
                },
            },
            match family {
                RecognizedFamily::Nca | RecognizedFamily::Ncz => StructuralEligibility::Ineligible,
                RecognizedFamily::Pfs0 if !compressed => StructuralEligibility::NotEstablished,
                _ => StructuralEligibility::Eligible,
            },
        ),
        _ => (
            RecognitionOutcome::Ambiguous {
                families: claims.iter().map(|c| c.0).collect(),
            },
            StructuralEligibility::NotEstablished,
        ),
    };
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(str::to_ascii_lowercase);
    let extension_observation = match ext.as_deref() {
        Some("nsp" | "nsz" | "nsx" | "xci" | "xcz" | "nca" | "ncz") => match &recognition {
            RecognitionOutcome::Recognized {
                family,
                compression_variant,
            } => {
                let ext = ext.as_deref().unwrap_or("");
                let compatible = matches!(
                    (family, ext),
                    (RecognizedFamily::Pfs0, "nsp" | "nsz" | "nsx")
                        | (RecognizedFamily::Xci, "xci" | "xcz")
                        | (RecognizedFamily::Nca, "nca")
                        | (RecognizedFamily::Ncz, "ncz")
                );
                if !compatible
                    || (*compression_variant == CompressionVariant::Ncz
                        && matches!(ext, "nsp" | "xci"))
                {
                    ExtensionObservation::Mismatch
                } else if ext == "nsx"
                    || (*compression_variant == CompressionVariant::NotEstablished
                        && matches!(ext, "nsp" | "nsz" | "xci" | "xcz"))
                {
                    ExtensionObservation::NotEstablished
                } else {
                    ExtensionObservation::Compatible
                }
            }
            _ => ExtensionObservation::NotEstablished,
        },
        _ => ExtensionObservation::Unrecognized,
    };
    Ok(ContentRecognitionResult {
        recognition,
        package_structure_eligibility: eligibility,
        ticket_name_observation: ticket,
        extension_observation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    #[cfg(target_os = "macos")]
    use std::io::Write;

    #[cfg(target_os = "macos")]
    struct CountingReader<R> {
        inner: R,
        bytes_read: u64,
    }

    #[cfg(target_os = "macos")]
    impl<R> CountingReader<R> {
        fn new(inner: R) -> Self {
            Self {
                inner,
                bytes_read: 0,
            }
        }
    }

    #[cfg(target_os = "macos")]
    impl<R: std::io::Read> std::io::Read for CountingReader<R> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let count = self.inner.read(buffer)?;
            self.bytes_read = self
                .bytes_read
                .checked_add(u64::try_from(count).expect("read count fits u64"))
                .expect("counted read total fits u64");
            Ok(count)
        }
    }

    #[cfg(target_os = "macos")]
    impl<R: std::io::Seek> std::io::Seek for CountingReader<R> {
        fn seek(&mut self, position: std::io::SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(position)
        }
    }

    #[test]
    fn nca_allocation_failure_maps_to_a_recognition_resource_limit() {
        assert_eq!(
            map_nca_header_error(crate::nca::HeaderError::AllocationFailed).code(),
            ContentRecognitionErrorCode::ResourceLimitExceeded
        );
    }

    fn parse(b: Vec<u8>, name: &str) -> Result<ContentRecognitionResult> {
        recognize(&mut Cursor::new(&b), b.len() as u64, Path::new(name))
    }
    fn ncz(block: bool) -> Vec<u8> {
        let mut b = vec![0; 0x4000];
        b.extend_from_slice(b"NCZSECTN");
        b.extend_from_slice(&1u64.to_le_bytes());
        for v in [0x4000u64, 16, 1, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&[0; 32]);
        if block {
            b.extend_from_slice(b"NCZBLOCK");
            b.extend_from_slice(&[2, 1, 0, 14]);
            b.extend_from_slice(&1u32.to_le_bytes());
            b.extend_from_slice(&16u64.to_le_bytes());
            b.extend_from_slice(&16u32.to_le_bytes());
            b.extend_from_slice(&[0; 16]);
        } else {
            b.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x20, 16, 0x81, 0, 0]);
            b.extend_from_slice(&[0; 16]);
        }
        b
    }
    /// Two concatenated single-segment frames whose declared content fills
    /// both raw blocks.
    fn ncz_two_frames() -> Vec<u8> {
        let mut b = vec![0; 0x4000];
        b.extend_from_slice(b"NCZSECTN");
        b.extend_from_slice(&1u64.to_le_bytes());
        for v in [0x4000u64, 32, 1, 0] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b.extend_from_slice(&[0; 32]);
        for _ in 0..2 {
            b.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0x20, 16, 0x81, 0, 0]);
            b.extend_from_slice(&[0; 16]);
        }
        b
    }
    fn package(member: &[u8], name: &str) -> Vec<u8> {
        let mut b = b"PFS0".to_vec();
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&((name.len() + 1) as u32).to_le_bytes());
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(&0u64.to_le_bytes());
        b.extend_from_slice(&(member.len() as u64).to_le_bytes());
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(name.as_bytes());
        b.push(0);
        b.extend_from_slice(member);
        b
    }
    /// Builds one HFS0 image whose members are placed in order after the
    /// header, with the name table zero-padded so the header ends on a 0x200
    /// boundary. Returns the image and its aligned header size.
    fn hfs_image(members: &[(&str, &[u8])]) -> (Vec<u8>, u64) {
        let mut table = Vec::new();
        let mut strings = Vec::new();
        let mut data = Vec::new();
        let mut offset = 0u64;
        for (name, member) in members {
            table.extend_from_slice(&offset.to_le_bytes());
            table.extend_from_slice(&(member.len() as u64).to_le_bytes());
            table.extend_from_slice(&(strings.len() as u32).to_le_bytes());
            table.extend_from_slice(&0u32.to_le_bytes());
            table.extend_from_slice(&0u64.to_le_bytes());
            table.extend_from_slice(&[0; 32]);
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            data.extend_from_slice(member);
            offset += member.len() as u64;
        }
        let mut header_size = 16 + table.len() + strings.len();
        while header_size % 0x200 != 0 {
            strings.push(0);
            header_size += 1;
        }
        let mut b = b"HFS0".to_vec();
        b.extend_from_slice(&(members.len() as u32).to_le_bytes());
        b.extend_from_slice(&(strings.len() as u32).to_le_bytes());
        b.extend_from_slice(&[0; 4]);
        b.extend_from_slice(&table);
        b.extend_from_slice(&strings);
        b.extend_from_slice(&data);
        (b, header_size as u64)
    }

    /// Builds the standard supported card image: update, normal, and secure
    /// partitions inside the documented root placement, each carrying one copy
    /// of the provided member bytes with a consistent RomArea page address.
    fn xci(member: &[u8]) -> Vec<u8> {
        card(
            &[("update", member), ("normal", member), ("secure", member)],
            0xF000,
            None,
        )
    }

    #[cfg(target_os = "macos")]
    fn xcz() -> Vec<u8> {
        let mut empty_partition = b"HFS0\0\0\0\0\0\0\0\0\0\0\0\0".to_vec();
        empty_partition[8..12].copy_from_slice(&1_u32.to_le_bytes());
        empty_partition.push(0);
        empty_partition.resize(0x200, 0);
        let meta = nca();
        let program = ncz(false);
        let (mut secure, _) = hfs_image(&[("meta.nca", &meta), ("program.ncz", &program)]);
        while secure.len() % 0x200 != 0 {
            secure.push(0);
        }
        let (root_image, header_size) = hfs_image(&[
            ("update", empty_partition.as_slice()),
            ("normal", empty_partition.as_slice()),
            ("secure", secure.as_slice()),
        ]);
        let root_offset = 0xF000_usize;
        let secure_start = root_offset + header_size as usize + 2 * empty_partition.len();
        let mut bytes = vec![0; root_offset];
        bytes[0x100..0x104].copy_from_slice(b"HEAD");
        bytes[0x10D] = 0xFA;
        bytes[0x118..0x11C].copy_from_slice(&0x20_0000_u32.to_le_bytes());
        bytes[0x104..0x108]
            .copy_from_slice(&(((secure_start + 0x1000) / 0x200) as u32).to_le_bytes());
        bytes[0x130..0x138].copy_from_slice(&(root_offset as u64).to_le_bytes());
        bytes[0x138..0x140].copy_from_slice(&header_size.to_le_bytes());
        bytes.extend_from_slice(&root_image);
        bytes
    }

    #[cfg(target_os = "macos")]
    fn set_xci_root_hash(bytes: &mut [u8]) {
        let root = usize::try_from(u64le(&bytes[0x130..0x138])).expect("test root offset");
        let size = usize::try_from(u64le(&bytes[0x138..0x140])).expect("test header size");
        let digest = Sha256::digest(&bytes[root..root + size]);
        bytes[0x140..0x160].copy_from_slice(&digest);
    }

    #[cfg(target_os = "macos")]
    fn inspect_xcz(bytes: &[u8]) -> Result<XciConversionSource> {
        inspect_xcz_for_conversion(&mut Cursor::new(bytes), bytes.len() as u64)
    }

    /// Builds one partition image: a single member inside a 0x200-padded HFS0
    /// so the following partition starts stay aligned.
    fn partition(member: &[u8]) -> Vec<u8> {
        let (mut b, _) = hfs_image(&[("arbitrary", member)]);
        while b.len() % 0x200 != 0 {
            b.push(0);
        }
        b
    }

    /// Builds a card image that follows the documented gamecard layout: the
    /// card header at 0x0 with HEAD at 0x100, the root HFS0 at the requested
    /// file placement, and one bounded partition HFS0 per root entry. The
    /// RomAreaStartPageAddress page is derived from the secure partition
    /// placement unless the caller overrides it.
    fn card(parts: &[(&str, &[u8])], root: u64, rom_page: Option<u64>) -> Vec<u8> {
        let images: Vec<Vec<u8>> = parts.iter().map(|(_, member)| partition(member)).collect();
        let owned: Vec<(&str, &[u8])> = parts
            .iter()
            .zip(images.iter())
            .map(|((name, _), image)| (*name, image.as_slice()))
            .collect();
        card_from_partitions(&owned, root, rom_page)
    }

    fn card_from_partitions(parts: &[(&str, &[u8])], root: u64, rom_page: Option<u64>) -> Vec<u8> {
        let (root_image, header_size) = hfs_image(parts);
        let mut b = vec![0u8; usize::try_from(root).expect("test placement fits usize")];
        if b.len() < 0x200 {
            b.resize(0x200, 0);
        }
        b[0x100..0x104].copy_from_slice(b"HEAD");
        b[0x10D] = 0xFA; // Declares the 1 GiB standard supported card size.
        // Valid data reaching the declared 1 GiB capacity end.
        b[0x118..0x11c].copy_from_slice(&0x20_0000u32.to_le_bytes());
        b.extend_from_slice(&root_image);
        let mut offset = root + header_size;
        let mut secure = None;
        for &(name, image) in parts {
            if name == "secure" {
                secure = Some(offset);
            }
            offset += image.len() as u64;
        }
        let page = match (rom_page, secure) {
            (Some(page), _) => page,
            (None, Some(start)) => start / 0x200,
            (None, None) => 0x80,
        };
        b[0x104..0x108].copy_from_slice(&(page as u32).to_le_bytes());
        b[0x130..0x138].copy_from_slice(&root.to_le_bytes());
        b[0x138..0x140].copy_from_slice(&header_size.to_le_bytes());
        b
    }
    fn nca() -> Vec<u8> {
        let mut b = vec![0; 0xe00];
        b[0x200..0x204].copy_from_slice(b"NCA3");
        b[0x208..0x210].copy_from_slice(&0xe00u64.to_le_bytes());
        b[0x240..0x244].copy_from_slice(&6u32.to_le_bytes());
        b[0x244..0x248].copy_from_slice(&7u32.to_le_bytes());
        b[0x400] = 2;
        b[0x402] = 1;
        b[0x403] = 2;
        b[0x404] = 1;
        b[0x428..0x42c].copy_from_slice(&0x200u32.to_le_bytes());
        b[0x42c..0x430].copy_from_slice(&2u32.to_le_bytes());
        b[0x438..0x440].copy_from_slice(&32u64.to_le_bytes());
        b[0x440..0x448].copy_from_slice(&32u64.to_le_bytes());
        b[0x448..0x450].copy_from_slice(&16u64.to_le_bytes());
        b
    }
    #[test]
    fn ncz_preserved_readable_nca_header_is_not_a_standalone_claim() {
        for block in [false, true] {
            let mut archive = ncz(block);
            let original = nca();
            archive[..0xc00].copy_from_slice(&original[..0xc00]);
            archive[0x208..0x210].copy_from_slice(&0x4010u64.to_le_bytes());
            assert_ne!(archive.len() as u64, 0x4010);
            let standalone = parse(archive.clone(), "a.ncz").unwrap();
            assert!(matches!(
                standalone.recognition,
                RecognitionOutcome::Recognized {
                    family: RecognizedFamily::Ncz,
                    ..
                }
            ));
            assert_eq!(
                standalone.package_structure_eligibility,
                StructuralEligibility::Ineligible
            );
            for (container, family) in [
                (package(&archive, "arbitrary"), RecognizedFamily::Pfs0),
                (xci(&archive), RecognizedFamily::Xci),
            ] {
                let result = parse(container, "a.bin").unwrap();
                assert!(
                    matches!(result.recognition, RecognitionOutcome::Recognized { family: actual, compression_variant: CompressionVariant::Ncz } if actual == family)
                );
                assert_eq!(
                    result.package_structure_eligibility,
                    StructuralEligibility::Eligible
                );
            }
        }
    }
    #[test]
    fn empty_xci_root_does_not_establish_required_partition_hierarchy() {
        let mut bytes = xci(&[0; 8]);
        bytes[0xF004..0xF00C].fill(0);
        assert_eq!(parse(bytes, "a.xci").unwrap_err().code(), MalformedInput);
    }
    #[test]
    fn zstd_without_content_size_checks_derivable_raw_and_rle_totals() {
        for rle in [false, true] {
            let mut bytes = ncz(false);
            bytes.truncate(0x4050);
            // Non-single-segment frame, absent FCS, 1 KiB window; last raw/RLE
            // block represents sixteen bytes. No entropy decoding is needed.
            bytes.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 0, 0]);
            bytes.extend_from_slice(&[if rle { 0x83 } else { 0x81 }, 0, 0]);
            bytes.extend_from_slice(&vec![0; if rle { 1 } else { 16 }]);
            assert!(parse(bytes.clone(), "a.ncz").is_ok());
            bytes[0x4018..0x4020].copy_from_slice(&17u64.to_le_bytes());
            assert_eq!(parse(bytes, "a.ncz").unwrap_err().code(), MalformedInput);
        }
    }
    #[test]
    fn positive_top_level_mapping_and_ticket_independence() {
        for block in [false, true] {
            let archive = ncz(block);
            let a = parse(archive.clone(), "a.ncz").unwrap();
            assert_eq!(
                a.package_structure_eligibility,
                StructuralEligibility::Ineligible
            );
            for name in ["unrelated", "ticket.tik"] {
                let b = package(&archive, name);
                let r = parse(b.clone(), "a.nsz").unwrap();
                assert_eq!(
                    r.package_structure_eligibility,
                    StructuralEligibility::Eligible
                );
                let other = parse(b, "a.nsx").unwrap();
                assert_eq!(r.recognition, other.recognition);
                assert_eq!(
                    r.package_structure_eligibility,
                    other.package_structure_eligibility
                );
                assert_eq!(
                    r.ticket_name_observation,
                    if name.ends_with(".tik") {
                        TicketNameObservation::Present
                    } else {
                        TicketNameObservation::NotObserved
                    }
                );
            }
            assert_eq!(
                parse(xci(&archive), "a.xcz")
                    .unwrap()
                    .package_structure_eligibility,
                StructuralEligibility::Eligible
            );
        }
        assert_eq!(
            parse(nca(), "a.nca").unwrap().package_structure_eligibility,
            StructuralEligibility::Ineligible
        );
        assert_eq!(
            parse(package(&nca(), "n"), "a.nsp")
                .unwrap()
                .package_structure_eligibility,
            StructuralEligibility::NotEstablished
        );
        assert_eq!(
            parse(xci(&nca()), "a.xci")
                .unwrap()
                .package_structure_eligibility,
            StructuralEligibility::Eligible
        );
    }
    #[test]
    fn unknown_and_polyglot_ambiguity_fail_closed() {
        let r = parse(vec![0; 0x5000], "a.nca").unwrap();
        assert_eq!(r.recognition, RecognitionOutcome::Unknown);
        // One file can carry both a complete PFS0 frame and the supported
        // card profile: the card signature area doubles as PFS0 metadata.
        let mut b = xci(&[0; 8]);
        b[..4].copy_from_slice(b"PFS0");
        b[4..8].copy_from_slice(&1u32.to_le_bytes());
        b[8..12].copy_from_slice(&2u32.to_le_bytes());
        b[12..16].copy_from_slice(&[0; 4]);
        let span = b.len() as u64 - 42;
        b[16..24].copy_from_slice(&0u64.to_le_bytes());
        b[24..32].copy_from_slice(&span.to_le_bytes());
        b[32..36].copy_from_slice(&0u32.to_le_bytes());
        b[36..40].copy_from_slice(&0u32.to_le_bytes());
        b[40..42].copy_from_slice(b"a\0");
        let r = parse(b, "a.nsp").unwrap();
        assert!(matches!(
            r.recognition,
            RecognitionOutcome::Ambiguous { .. }
        ));
        assert_eq!(
            r.package_structure_eligibility,
            StructuralEligibility::NotEstablished
        );
    }
    #[test]
    fn ncz_truncation_lists_offsets_and_frames_are_checked() {
        for cut in [0x4008, 0x4010, 0x4030, 0x4050, 0x4058] {
            let mut b = ncz(true);
            b.truncate(cut);
            assert!(parse(b, "a.ncz").is_err());
        }
        let mut b = ncz(true);
        b[0x4068..0x406c].copy_from_slice(&17u32.to_le_bytes());
        assert_eq!(parse(b, "a.ncz").unwrap_err().code(), MalformedInput);
        let mut b = ncz(false);
        b[0x4050] = 0;
        assert_eq!(parse(b, "a.ncz").unwrap_err().code(), MalformedInput);
        let mut b = ncz(false);
        b[0x4010..0x4018].copy_from_slice(&0x5000u64.to_le_bytes());
        assert!(parse(b, "a.ncz").is_err());
    }
    #[test]
    fn cumulative_limits_and_sanitized_failures() {
        let mut b = b"PFS0".to_vec();
        b.extend_from_slice(&65537u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&[0; 4]);
        assert_eq!(parse(b, "secret.nsp").unwrap_err().code(), LimitExceeded);
        let mut ledger = Budget::default();
        charge(&mut ledger.metadata, META_LIMIT, META_LIMIT).unwrap();
        assert_eq!(
            charge(&mut ledger.metadata, 1, META_LIMIT)
                .unwrap_err()
                .code(),
            LimitExceeded
        );
        assert_eq!(err(MalformedInput).to_string(), "malformed_input");
    }

    #[test]
    fn extensions_never_admit_or_reclassify_bytes() {
        let bytes = package(&ncz(false), "arbitrary.bin");
        let reference = parse(bytes.clone(), "input.nsz").unwrap();
        for suffix in ["nsp", "nsz", "nsx", "xci", "xcz", "nca", "ncz", "other"] {
            let result = parse(bytes.clone(), &format!("input.{suffix}")).unwrap();
            assert_eq!(result.recognition, reference.recognition);
            assert_eq!(
                result.package_structure_eligibility,
                reference.package_structure_eligibility
            );
            assert_eq!(
                parse(b"arbitrary".to_vec(), &format!("input.{suffix}"))
                    .unwrap()
                    .recognition,
                RecognitionOutcome::Unknown
            );
        }
        assert_eq!(
            reference.extension_observation,
            ExtensionObservation::Compatible
        );
        assert_eq!(
            parse(bytes.clone(), "input.nsp")
                .unwrap()
                .extension_observation,
            ExtensionObservation::Mismatch
        );
        assert_eq!(
            parse(bytes, "input.other").unwrap().extension_observation,
            ExtensionObservation::Unrecognized
        );
    }

    #[test]
    fn readable_nca_checks_authoritative_hash_layer_layout() {
        for (offset, value) in [(0x402, 2), (0x403, 1), (0x42c, 1), (0x428, 33), (0x448, 0)] {
            let mut bytes = nca();
            bytes[offset] = value;
            assert!(parse(bytes, "input.nca").is_err(), "field {offset:x}");
        }
        let mut bytes = nca();
        bytes[0x440..0x448].copy_from_slice(&0x1000u64.to_le_bytes());
        assert_eq!(
            parse(bytes, "input.nca").unwrap_err().code(),
            MalformedInput
        );
    }

    #[test]
    fn hfs_hash_target_and_parent_bounds_are_validated() {
        // The first partition HFS0 starts right after the 0x200 root header,
        // so its single member record begins at 0xF210.
        let mut bytes = xci(&[0; 8]);
        // Nonzero modern hash-target offset is valid when the hashed span fits.
        bytes[0xF224..0xF228].copy_from_slice(&2u32.to_le_bytes());
        bytes[0xF228..0xF230].copy_from_slice(&3u64.to_le_bytes());
        assert!(parse(bytes.clone(), "input.xci").is_ok());
        bytes[0xF228..0xF230].copy_from_slice(&8u64.to_le_bytes());
        assert_eq!(
            parse(bytes, "input.xci").unwrap_err().code(),
            MalformedInput
        );
        let mut bytes = xci(&[0; 8]);
        bytes[0xF210..0xF218].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(parse(bytes, "input.xci").is_err());
    }

    #[test]
    fn overlapping_hfs_member_spans_are_rejected_directly_and_nested() {
        // Direct: a two-member table whose second span starts inside the
        // first member's span.
        let member: &[u8] = &[0; 0x300];
        let (mut direct, _) = hfs_image(&[("alpha", member), ("beta", member)]);
        direct[16 + 64..16 + 72].copy_from_slice(&0x200u64.to_le_bytes());
        let mut reader = Cursor::new(&direct);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget::default(),
        };
        assert_eq!(
            parser
                .hfs(0, direct.len() as u64, EmptyTablePolicy::Strict)
                .err()
                .unwrap()
                .code(),
            MalformedInput
        );
        // Nested: the same overlap inside the root table of a card image.
        let mut bytes = card(
            &[("update", member), ("normal", member), ("secure", member)],
            0xF000,
            None,
        );
        bytes[0xF050..0xF058].copy_from_slice(&0x200u64.to_le_bytes());
        assert_eq!(parse(bytes, "a.xci").unwrap_err().code(), MalformedInput);
    }

    #[test]
    fn xci_root_must_sit_at_the_documented_placement() {
        let leaf: &[u8] = &[0; 8];
        let bytes = card(
            &[("update", leaf), ("normal", leaf), ("secure", leaf)],
            0x200,
            None,
        );
        assert_eq!(
            parse(bytes, "a.xci").unwrap_err().code(),
            UnsupportedStructure
        );
    }

    #[test]
    fn xci_root_partitions_must_use_unique_known_names() {
        let leaf: &[u8] = &[0; 8];
        let duplicate = card(
            &[("update", leaf), ("update", leaf), ("secure", leaf)],
            0xF000,
            None,
        );
        assert_eq!(
            parse(duplicate, "a.xci").unwrap_err().code(),
            UnsupportedStructure
        );
        let unknown = card(
            &[("update", leaf), ("bogus", leaf), ("secure", leaf)],
            0xF000,
            None,
        );
        assert_eq!(
            parse(unknown, "a.xci").unwrap_err().code(),
            UnsupportedStructure
        );
    }

    #[test]
    fn xci_missing_required_root_partitions_is_not_a_supported_profile() {
        let leaf: &[u8] = &[0; 8];
        let bytes = card(&[("update", leaf), ("normal", leaf)], 0xF000, None);
        assert_eq!(
            parse(bytes, "a.xci").unwrap_err().code(),
            UnsupportedStructure
        );
    }

    #[test]
    fn xci_padded_normal_is_ordinary_and_structurally_eligible() {
        use crate::test_synthetic_xci::{valid, with_padded_normal};
        let canonical = valid().image;
        let fixture = with_padded_normal(valid());
        assert_eq!(canonical.len(), fixture.image.len());
        for (offset, (before, after)) in canonical.iter().zip(&fixture.image).enumerate() {
            if before != after {
                assert!(
                    (0x140..0x160).contains(&offset)
                        || (0xf070..0xf090).contains(&offset)
                        || (0xf408..0xf40c).contains(&offset)
                );
            }
        }
        // The root, update and normal headers occupy one page each.
        assert_eq!(&fixture.image[0x104..0x108], &0x7b_u32.to_le_bytes());
        let normal = &fixture.image[0xf400..0xf600];
        assert_eq!(&normal[..12], b"HFS0\0\0\0\0\xf0\x01\0\0");
        assert_eq!(&normal[12..], &[0; 500]);
        let result = parse(fixture.image.clone(), "card.xci").unwrap();
        assert_eq!(
            result.recognition,
            RecognitionOutcome::Recognized {
                family: RecognizedFamily::Xci,
                compression_variant: CompressionVariant::NotEstablished,
            }
        );
        assert_eq!(
            result.package_structure_eligibility,
            StructuralEligibility::Eligible
        );
        for (name, observation) in [
            ("renamed.bin", ExtensionObservation::Unrecognized),
            ("renamed.nsp", ExtensionObservation::Mismatch),
            ("renamed.xcz", ExtensionObservation::NotEstablished),
        ] {
            let renamed = parse(fixture.image.clone(), name).unwrap();
            assert_eq!(renamed.recognition, result.recognition);
            assert_eq!(renamed.extension_observation, observation);
        }
        let legacy = crate::test_synthetic_xci::with_legacy_rom_area_page(fixture);
        assert_eq!(
            parse(legacy.image, "card.xci").unwrap_err().code(),
            UnsupportedStructure
        );
    }

    #[test]
    fn padded_normal_requires_version_zero_and_the_direct_normal_partition() {
        let (padded, _) = hfs_image(&[]);
        let populated = partition(&[0; 8]);
        let mut parts = [
            ("secure", populated.as_slice()),
            ("logo", &populated),
            ("normal", &populated),
            ("update", &populated),
        ];
        let build = |parts: &[(&str, &[u8])]| card_from_partitions(parts, 0xf000, None);
        for i in 0..parts.len() {
            parts[i].1 = &padded;
            let result = parse(build(&parts), "input.xci");
            if parts[i].0 == "normal" {
                result.unwrap();
            } else {
                assert_eq!(result.unwrap_err().code(), MalformedInput);
            }
            parts[i].1 = &populated;
        }
        let mut canonical = padded.clone();
        canonical[8..12].fill(0);
        for version in [1, 2, 0xff] {
            for normal in [&canonical, &populated, &padded] {
                parts[2].1 = normal;
                let mut bytes = build(&parts);
                bytes[0x10e] = version;
                let result = parse(bytes, "input.xci");
                if normal == &padded {
                    assert_eq!(result.unwrap_err().code(), MalformedInput);
                } else {
                    result.unwrap();
                }
            }
        }
        for name in ["normal", "other"] {
            parts[1].0 = name;
            assert_eq!(
                parse(build(&parts), "input.xci").unwrap_err().code(),
                UnsupportedStructure
            );
        }
        assert_eq!(
            parse(build(&parts[2..]), "input.xci").unwrap_err().code(),
            UnsupportedStructure
        );
        let root = build(&[]);
        assert_eq!(
            parse(root.clone(), "input.xci").unwrap_err().code(),
            MalformedInput
        );
        let mut reader = Cursor::new(&root[0xf000..]);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget::default(),
        };
        assert!(
            matches!(parser.hfs(0, 512, EmptyTablePolicy::Strict), Err(e) if e.code() == MalformedInput)
        );
        assert_eq!(reader.position(), 16);
    }

    #[test]
    fn padded_normal_rejects_malformed_headers_and_parent_spans() {
        let (table, _) = hfs_image(&[]);
        let other = partition(&[]);
        let build = |normal: &[u8]| {
            card_from_partitions(
                &[("update", &other), ("normal", normal), ("secure", &other)],
                0xf000,
                None,
            )
        };
        let base = build(&table);
        parse(base.clone(), "card.xci").unwrap();
        let reject =
            |bytes| assert_eq!(parse(bytes, "card.xci").unwrap_err().code(), MalformedInput);
        // A declared entry needs another 64 bytes beyond the immediate parent.
        let mut with_entry = table.clone();
        with_entry[4..8].copy_from_slice(&1_u32.to_le_bytes());
        assert_eq!(
            parse(build(&with_entry), "card.xci").unwrap_err().code(),
            TruncatedInput
        );
        for (offset, value) in [(8, 1), (8, 495), (8, 497), (8, u32::MAX), (12, 1)] {
            let mut bad = table.clone();
            bad[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            reject(build(&bad));
        }
        for offset in [0, 16, 263, 511] {
            let mut bad = table.clone();
            bad[offset] = b'x';
            reject(build(&bad));
        }
        // The short parent has readable bytes after its end. The longer one
        // has a full extra page and does not overlap the next partition.
        let mut short = base.clone();
        short[0xf058..0xf060].copy_from_slice(&511_u64.to_le_bytes());
        reject(short);
        reject(build(&[table.as_slice(), &[0; 512]].concat()));
        for offset in [0_u64, u64::MAX] {
            let mut bad = base.clone();
            bad[0xf050..0xf058].copy_from_slice(&offset.to_le_bytes());
            reject(bad);
        }
        let mut truncated = card_from_partitions(
            &[("update", &other), ("secure", &other), ("normal", &table)],
            0xf000,
            None,
        );
        let mut misaligned = truncated.clone();
        misaligned.insert(0xf600, 0);
        misaligned[0xf090..0xf098].copy_from_slice(&1025_u64.to_le_bytes());
        reject(misaligned);
        truncated.pop();
        assert_eq!(
            parse(truncated, "card.xci").unwrap_err().code(),
            TruncatedInput
        );
    }

    #[test]
    fn compressed_members_exclude_padded_normal_in_either_order() {
        let (mut empty, _) = hfs_image(&[]);
        empty[8..12].fill(0);
        let program = ncz(false);
        assert!(matches!(
            parse(program.clone(), "program.ncz").unwrap().recognition,
            RecognitionOutcome::Recognized {
                family: RecognizedFamily::Ncz,
                ..
            }
        ));
        let (mut secure, _) = hfs_image(&[("meta.nca", &nca()), ("program.ncz", &program)]);
        secure.resize(secure.len().next_multiple_of(512), 0);
        for secure_first in [false, true] {
            let mut parts = [
                ("normal", empty.as_slice()),
                ("secure", &secure),
                ("update", &empty),
            ];
            if secure_first {
                parts.swap(0, 1);
            }
            let mut card = card_from_partitions(&parts, 0xf000, Some(0x80));
            assert_eq!(
                parse(card.clone(), "input.xcz").unwrap().recognition,
                RecognitionOutcome::Recognized {
                    family: RecognizedFamily::Xci,
                    compression_variant: CompressionVariant::Ncz,
                }
            );
            #[cfg(target_os = "macos")]
            inspect_xcz(&card).unwrap();
            // Keep both members, their bounds and the copied card page intact.
            let start = 0xf200 + if secure_first { secure.len() } else { 0 };
            assert_eq!(&card[start..start + 512], empty.as_slice());
            card[start + 8..start + 12].copy_from_slice(&496_u32.to_le_bytes());
            #[cfg(target_os = "macos")]
            assert_eq!(inspect_xcz(&card).unwrap_err().code(), MalformedInput);
            assert_eq!(parse(card, "input.xcz").unwrap_err().code(), MalformedInput);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn padded_normal_charges_the_complete_header_once_within_both_limits() {
        for (metadata, reads) in [(512, 512), (511, 512), (512, 511)] {
            let mut reader = CountingReader::new(Cursor::new(hfs_image(&[]).0));
            let mut parser = Parser {
                reader: &mut reader,
                budget: Budget {
                    metadata: META_LIMIT - metadata,
                    reads: READ_LIMIT - reads,
                    ..Budget::default()
                },
            };
            let result = parser.hfs(0, 512, EmptyTablePolicy::VersionZeroNormal);
            if metadata == 512 && reads == 512 {
                let members = result.unwrap();
                assert!(members.has_padded_empty_table() && members.names.is_empty());
                assert_eq!(parser.budget.metadata, META_LIMIT);
                assert_eq!(parser.budget.reads, READ_LIMIT);
                assert_eq!(parser.reader.bytes_read, 512);
            } else {
                assert!(matches!(result, Err(e) if e.code() == LimitExceeded));
                assert_eq!(parser.reader.bytes_read, 16);
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn conversion_requires_the_same_padded_normal_on_both_passes() {
        use crate::test_synthetic_xci::{expand_root_header_padding, valid, with_padded_normal};
        let canonical = valid().image;
        let padded = with_padded_normal(valid()).image;
        let relocated = expand_root_header_padding(with_padded_normal(valid())).image;
        for bytes in [&canonical, &padded, &relocated] {
            inspect_xci_for_conversion(&mut Cursor::new(bytes), bytes.len() as u64).unwrap();
        }
        for (first, second) in [
            (&canonical, &padded),
            (&padded, &canonical),
            (&padded, &relocated),
        ] {
            let layout = Parser {
                reader: &mut Cursor::new(first),
                budget: Budget::default(),
            }
            .xci(first.len() as u64, EmptyTablePolicy::Strict)
            .unwrap();
            let result = Parser {
                reader: &mut Cursor::new(second),
                budget: Budget::default(),
            }
            .conversion_source_with_hash_policy(second.len() as u64, layout);
            assert_eq!(result.unwrap_err().code(), MalformedInput);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn padded_normal_does_not_bypass_conversion_integrity_checks() {
        use crate::test_synthetic_xci::{valid, with_padded_normal};
        let mut fixture = with_padded_normal(valid());
        let normal = fixture.root_entries[1];
        let original = fixture.image.clone();
        for field in ["digest", "absent", "oversized", "reserved", "padding"] {
            fixture.image.clone_from(&original);
            match field {
                "digest" => fixture.corrupt_digest(normal),
                "absent" => {
                    fixture.set_hashed_size(normal, 0);
                    fixture.image[0xf070..0xf090].fill(0);
                }
                "oversized" => fixture.set_hashed_size(normal, 513),
                "reserved" => {
                    fixture.set_prefix_hash(normal, 511);
                    fixture.set_reserved(normal, 1_u64.to_le_bytes());
                }
                _ => {
                    fixture.image[normal.data_offset + 17] = 1;
                    fixture.set_prefix_hash(normal, 512);
                }
            }
            set_xci_root_hash(&mut fixture.image);
            if matches!(field, "digest" | "absent" | "reserved") {
                parse(fixture.image.clone(), "card.xci").unwrap();
            }
            let length = fixture.image.len() as u64;
            assert_eq!(
                inspect_xci_for_conversion(&mut Cursor::new(&fixture.image), length)
                    .unwrap_err()
                    .code(),
                MalformedInput
            );
        }
    }

    #[test]
    fn xci_ordinary_card_accepts_the_serialized_secure_area_page() {
        let member = nca();
        let bytes = xci(&member);
        // The root header is 0x200 bytes and each earlier partition is 0x1000.
        // The secure partition starts at 0x11200, or page 0x89 from file byte zero.
        assert_eq!(u32le(&bytes[0x104..0x108]), 0x89);
        assert!(parse(bytes, "a.xci").is_ok_and(|result| matches!(
            result.recognition,
            RecognitionOutcome::Recognized {
                family: RecognizedFamily::Xci,
                ..
            }
        )));
    }

    #[test]
    fn xci_ordinary_card_rejects_the_legacy_plus_eight_page() {
        let member = nca();
        let mut bytes = xci(&member);
        let page = u32le(&bytes[0x104..0x108]);
        const SERIALIZED_PAGE: u64 = 0x89;
        const LEGACY_PAGE: u32 = 0x91;
        assert_eq!(page, SERIALIZED_PAGE);
        assert_eq!(u64::from(LEGACY_PAGE), SERIALIZED_PAGE + 8);
        bytes[0x104..0x108].copy_from_slice(&LEGACY_PAGE.to_le_bytes());
        let result = parse(bytes, "a.xci");
        assert!(
            !result.as_ref().is_ok_and(|result| matches!(
                result.recognition,
                RecognitionOutcome::Recognized {
                    family: RecognizedFamily::Xci,
                    ..
                }
            )),
            "legacy page {} was recognized: {result:?}",
            page + 8
        );
    }

    #[test]
    fn xci_ordinary_trimmed_and_full_readable_layouts_keep_the_same_page_origin() {
        let member = nca();
        let trimmed = xci(&member);
        assert_eq!(u32le(&trimmed[0x104..0x108]), 0x89);
        assert!(
            parse(trimmed.clone(), "trimmed.xci").is_ok_and(|result| matches!(
                result.recognition,
                RecognitionOutcome::Recognized {
                    family: RecognizedFamily::Xci,
                    ..
                }
            ))
        );

        let mut full_readable = trimmed;
        full_readable.extend_from_slice(&[0; 0x400]);
        assert_eq!(u32le(&full_readable[0x104..0x108]), 0x89);
        assert!(
            parse(full_readable, "full-readable.xci").is_ok_and(|result| matches!(
                result.recognition,
                RecognitionOutcome::Recognized {
                    family: RecognizedFamily::Xci,
                    ..
                }
            ))
        );
    }

    #[test]
    fn xci_prefixed_header_remains_unsupported() {
        let member = nca();
        let mut prefixed = vec![0; 0x1000];
        prefixed.extend_from_slice(&xci(&member));
        assert!(
            !parse(prefixed, "prefixed.xci").is_ok_and(|result| matches!(
                result.recognition,
                RecognitionOutcome::Recognized {
                    family: RecognizedFamily::Xci,
                    ..
                }
            ))
        );
    }

    #[test]
    fn xci_partition_member_must_be_a_bounded_hfs0() {
        let leaf: &[u8] = &[0; 8];
        let mut bytes = xci(leaf);
        // One root header plus two 0x400 partition images place the secure
        // partition header at 0xFA00.
        bytes[0xFA00..0xFA04].fill(0);
        assert_eq!(parse(bytes, "a.xci").unwrap_err().code(), MalformedInput);
    }

    #[test]
    fn xci_logo_partition_is_optional_but_known() {
        let leaf: &[u8] = &[0; 8];
        let bytes = card(
            &[
                ("update", leaf),
                ("normal", leaf),
                ("logo", leaf),
                ("secure", leaf),
            ],
            0xF000,
            None,
        );
        let result = parse(bytes, "a.xci").unwrap();
        assert!(matches!(
            result.recognition,
            RecognitionOutcome::Recognized {
                family: RecognizedFamily::Xci,
                compression_variant: CompressionVariant::NotEstablished,
            }
        ));
        assert_eq!(
            result.package_structure_eligibility,
            StructuralEligibility::Eligible
        );
    }

    #[test]
    fn xci_compressed_card_tolerates_the_copied_source_page_address() {
        let leaf: &[u8] = &[0; 8];
        let archive = ncz(false);
        let bytes = card(
            &[
                ("update", leaf),
                ("normal", leaf),
                ("secure", archive.as_slice()),
            ],
            0xF000,
            Some(0x80),
        );
        let result = parse(bytes, "a.xcz").unwrap();
        assert!(matches!(
            result.recognition,
            RecognitionOutcome::Recognized {
                family: RecognizedFamily::Xci,
                compression_variant: CompressionVariant::Ncz,
            }
        ));
        assert_eq!(
            result.package_structure_eligibility,
            StructuralEligibility::Eligible
        );
    }

    #[test]
    fn xci_compressed_card_rejects_zero_rom_area_page() {
        let leaf: &[u8] = &[0; 8];
        let archive = ncz(false);
        let bytes = card(
            &[
                ("update", leaf),
                ("normal", leaf),
                ("secure", archive.as_slice()),
            ],
            0xF000,
            Some(0),
        );
        assert_eq!(
            parse(bytes, "a.xcz").unwrap_err().code(),
            UnsupportedStructure
        );
    }

    #[test]
    fn xci_compressed_card_rejects_rom_area_page_beyond_declared_capacity() {
        let leaf: &[u8] = &[0; 8];
        let archive = ncz(false);
        let mut bytes = card(
            &[
                ("update", leaf),
                ("normal", leaf),
                ("secure", archive.as_slice()),
            ],
            0xF000,
            Some(0xFFFF_FFFF),
        );
        bytes[0x10D] = 0xFA;
        assert_eq!(
            parse(bytes, "a.xcz").unwrap_err().code(),
            UnsupportedStructure
        );
    }

    #[test]
    fn xci_compressed_card_bounds_page_and_valid_data_end_by_declared_size() {
        let leaf: &[u8] = &[0; 8];
        let archive = ncz(false);
        let parts = [
            ("update", leaf),
            ("normal", leaf),
            ("secure", archive.as_slice()),
        ];
        // A 1 GiB declaration names 0x20_0000 pages: the page after the last
        // one cannot start the ROM area, and a valid-data end past the
        // declared capacity is not representable on that card.
        let mut beyond_page = card(&parts, 0xF000, Some(0x20_0000));
        beyond_page[0x10D] = 0xFA;
        assert_eq!(
            parse(beyond_page, "a.xcz").unwrap_err().code(),
            UnsupportedStructure
        );
        let mut beyond_end = card(&parts, 0xF000, Some(0x80));
        beyond_end[0x10D] = 0xFA;
        beyond_end[0x118..0x11C].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert_eq!(
            parse(beyond_end, "a.xcz").unwrap_err().code(),
            UnsupportedStructure
        );
        let mut last_page = card(&parts, 0xF000, Some(0x1F_FFFF));
        last_page[0x10D] = 0xFA;
        assert!(matches!(
            parse(last_page, "a.xcz").unwrap().recognition,
            RecognitionOutcome::Recognized {
                family: RecognizedFamily::Xci,
                compression_variant: CompressionVariant::Ncz,
            }
        ));
    }

    #[test]
    fn xci_compressed_card_rejects_rom_area_page_after_valid_data_end() {
        let leaf: &[u8] = &[0; 8];
        let archive = ncz(false);
        let mut bytes = card(
            &[
                ("update", leaf),
                ("normal", leaf),
                ("secure", archive.as_slice()),
            ],
            0xF000,
            Some(0x80),
        );
        bytes[0x10D] = 0xFA;
        bytes[0x118..0x11C].copy_from_slice(&0x40u32.to_le_bytes());
        assert_eq!(
            parse(bytes, "a.xcz").unwrap_err().code(),
            UnsupportedStructure
        );
    }

    #[test]
    fn xci_compressed_card_page_bound_follows_declared_rom_size() {
        let leaf: &[u8] = &[0; 8];
        let archive = ncz(false);
        let parts = [
            ("update", leaf),
            ("normal", leaf),
            ("secure", archive.as_slice()),
        ];
        // The same page the 1 GiB declaration rejects stays within a 2 GiB
        // declaration, so the bound follows the declared card size.
        let mut two_gib = card(&parts, 0xF000, Some(0x20_0000));
        two_gib[0x10D] = 0xF8;
        assert!(matches!(
            parse(two_gib, "a.xcz").unwrap().recognition,
            RecognitionOutcome::Recognized {
                family: RecognizedFamily::Xci,
                compression_variant: CompressionVariant::Ncz,
            }
        ));
        // An undocumented size code cannot establish card geometry.
        let mut unknown = card(&parts, 0xF000, Some(0x80));
        unknown[0x10D] = 0;
        assert_eq!(
            parse(unknown, "a.xcz").unwrap_err().code(),
            UnsupportedStructure
        );
    }

    #[test]
    fn xci_unsupported_nested_nca_profile_does_not_invalidate_card_structure() {
        let leaf: &[u8] = &[0; 8];
        let mut member = nca();
        member[0x404] = 5;
        let bytes = card(
            &[
                ("update", leaf),
                ("normal", leaf),
                ("secure", member.as_slice()),
            ],
            0xF000,
            None,
        );
        let result = parse(bytes, "a.xci").unwrap();
        assert!(matches!(
            result.recognition,
            RecognitionOutcome::Recognized {
                family: RecognizedFamily::Xci,
                compression_variant: CompressionVariant::NotEstablished,
            }
        ));
        assert_eq!(
            result.package_structure_eligibility,
            StructuralEligibility::Eligible
        );
    }

    #[test]
    fn pfs0_member_with_incomplete_nca3_header_keeps_proven_structure() {
        let mut member = vec![0; 0x204];
        member[0x200..0x204].copy_from_slice(b"NCA3");
        let mut reader = Cursor::new(&member);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget::default(),
        };
        assert_eq!(
            parser.nca(0, member.len() as u64).unwrap_err().code(),
            TruncatedInput
        );
        let result = parse(package(&member, "member.nca"), "a.nsp").unwrap();
        assert!(matches!(
            result.recognition,
            RecognitionOutcome::Recognized {
                family: RecognizedFamily::Pfs0,
                compression_variant: CompressionVariant::NotEstablished,
            }
        ));
        assert_eq!(
            result.package_structure_eligibility,
            StructuralEligibility::NotEstablished
        );
    }

    #[test]
    fn pfs0_member_with_inconsistent_nca3_header_keeps_proven_structure() {
        let mut member = nca();
        member[0x208..0x210].copy_from_slice(&0xe01u64.to_le_bytes());
        let mut reader = Cursor::new(&member);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget::default(),
        };
        assert_eq!(
            parser.nca(0, member.len() as u64).unwrap_err().code(),
            MalformedInput
        );
        let result = parse(package(&member, "member.nca"), "a.nsp").unwrap();
        assert!(matches!(
            result.recognition,
            RecognitionOutcome::Recognized {
                family: RecognizedFamily::Pfs0,
                compression_variant: CompressionVariant::NotEstablished,
            }
        ));
        assert_eq!(
            result.package_structure_eligibility,
            StructuralEligibility::NotEstablished
        );
    }

    #[test]
    fn pfs0_member_with_unsupported_nca_profile_keeps_the_established_frame() {
        let mut member = nca();
        member[0x404] = 5;
        let mut reader = Cursor::new(&member);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget::default(),
        };
        assert_eq!(
            parser.nca(0, member.len() as u64).unwrap_err().code(),
            UnsupportedStructure
        );
        let result = parse(package(&member, "member.nca"), "a.nsp").unwrap();
        assert!(matches!(
            result.recognition,
            RecognitionOutcome::Recognized {
                family: RecognizedFamily::Pfs0,
                compression_variant: CompressionVariant::NotEstablished,
            }
        ));
        assert_eq!(
            result.package_structure_eligibility,
            StructuralEligibility::NotEstablished
        );
        assert_eq!(
            result.ticket_name_observation,
            TicketNameObservation::NotObserved
        );
        assert_eq!(
            result.extension_observation,
            ExtensionObservation::NotEstablished
        );
    }

    #[test]
    fn aggregate_member_budget_does_not_reset_in_nested_archive() {
        let bytes = ncz(false);
        let mut reader = Cursor::new(&bytes);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget {
                entries: ENTRY_LIMIT,
                ..Budget::default()
            },
        };
        assert_eq!(
            parser.ncz(0, bytes.len() as u64).unwrap_err().code(),
            LimitExceeded
        );
        let mut reader = Cursor::new(&bytes);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget {
                reads: READ_LIMIT,
                ..Budget::default()
            },
        };
        assert_eq!(
            parser.ncz(0, bytes.len() as u64).unwrap_err().code(),
            LimitExceeded
        );
    }

    #[test]
    fn parser_work_budget_counts_ncz_descriptors_frames_and_blocks() {
        let bytes = ncz(false);
        let mut reader = Cursor::new(&bytes);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget::default(),
        };
        parser.ncz(0, bytes.len() as u64).unwrap();
        // One section descriptor, one frame header, one block header.
        assert_eq!(parser.budget.work, 3);
        let bytes = ncz(true);
        let mut reader = Cursor::new(&bytes);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget::default(),
        };
        parser.ncz(0, bytes.len() as u64).unwrap();
        // One section descriptor and one block-size descriptor; block sizes
        // equal to the expected extents skip per-frame parsing.
        assert_eq!(parser.budget.work, 2);
    }

    #[test]
    fn parser_work_budget_is_cumulative_across_nested_ncz_parses() {
        let leaf: &[u8] = &[0; 8];
        let archive = ncz(false);
        let bytes = card(
            &[
                ("update", leaf),
                ("normal", archive.as_slice()),
                ("secure", archive.as_slice()),
            ],
            0xF000,
            Some(0x80),
        );
        let mut reader = Cursor::new(&bytes);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget::default(),
        };
        parser
            .xci(bytes.len() as u64, EmptyTablePolicy::Strict)
            .unwrap();
        // Both nested archives share the one cumulative counter.
        assert_eq!(parser.budget.work, 6);
        let mut reader = Cursor::new(&bytes);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget {
                work: WORK_LIMIT - 6,
                ..Budget::default()
            },
        };
        assert!(
            parser
                .xci(bytes.len() as u64, EmptyTablePolicy::Strict)
                .is_ok()
        );
        let mut reader = Cursor::new(&bytes);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget {
                work: WORK_LIMIT - 5,
                ..Budget::default()
            },
        };
        assert_eq!(
            parser
                .xci(bytes.len() as u64, EmptyTablePolicy::Strict)
                .unwrap_err()
                .code(),
            LimitExceeded
        );
    }

    #[test]
    fn parser_work_budget_preserves_concatenated_frames() {
        let bytes = ncz_two_frames();
        let mut reader = Cursor::new(&bytes);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget::default(),
        };
        parser.ncz(0, bytes.len() as u64).unwrap();
        // One section descriptor plus both frames and both block headers.
        assert_eq!(parser.budget.work, 5);
        let mut reader = Cursor::new(&bytes);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget {
                work: WORK_LIMIT - 5,
                ..Budget::default()
            },
        };
        assert!(parser.ncz(0, bytes.len() as u64).is_ok());
        let mut reader = Cursor::new(&bytes);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget {
                work: WORK_LIMIT - 4,
                ..Budget::default()
            },
        };
        assert_eq!(
            parser.ncz(0, bytes.len() as u64).unwrap_err().code(),
            LimitExceeded
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn parser_hash_prefix_respects_read_budget() {
        let bytes = [0_u8; 1];
        let mut reader = Cursor::new(bytes);
        let mut parser = Parser {
            reader: &mut reader,
            budget: Budget {
                reads: READ_LIMIT,
                ..Budget::default()
            },
        };

        assert_eq!(
            parser
                .hash_prefix(0, bytes.len() as u64, 1)
                .unwrap_err()
                .code(),
            LimitExceeded
        );
        assert_eq!(parser.reader.position(), 0);
    }

    #[test]
    fn parser_work_ceiling_is_below_the_metadata_budget_maximum() {
        // Counted units also charge the metadata budget at three bytes each at
        // minimum, so the metadata budget alone admits at most META_LIMIT / 3
        // units; a larger work ceiling could never bind. The values pass
        // through black_box so the check stays a runtime assertion.
        let metadata_only_maximum = std::hint::black_box(META_LIMIT) / 3;
        assert!(WORK_LIMIT < metadata_only_maximum);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn xcz_input_accepts_exact_absent_hashes_and_reports_a_stale_root_hash() {
        let bytes = xcz();
        let source = inspect_xcz(&bytes).expect("upstream-style absent hashes are qualified");
        assert!(source.all_hfs_entry_hashes_absent);
        assert_eq!(source.root_hash_status, XciRootHashStatus::StaleUnverified);
        assert_eq!(source.secure_members.len(), 2);
        assert!(inspect_xci_for_conversion(&mut Cursor::new(&bytes), bytes.len() as u64).is_err());

        assert_eq!(
            recognize(
                &mut Cursor::new(&bytes),
                bytes.len() as u64,
                std::path::Path::new("synthetic.xcz"),
            )
            .unwrap_err()
            .code(),
            MalformedInput,
            "public recognition keeps the existing empty-table rule"
        );

        let root = 0xF000_usize;
        let root_header_size =
            usize::try_from(u64le(&bytes[0x138..0x140])).expect("test header size");
        let update_start = root + root_header_size;
        let mut unsupported_empty_table = bytes.clone();
        unsupported_empty_table[update_start + 8..update_start + 12]
            .copy_from_slice(&2_u32.to_le_bytes());
        assert!(inspect_xcz(&unsupported_empty_table).is_err());

        let mut malformed_empty_name = bytes.clone();
        malformed_empty_name[update_start + 16] = b'X';
        assert!(inspect_xcz(&malformed_empty_name).is_err());

        let mut partial_absence = bytes.clone();
        partial_absence[0xF010 + 32] = 1;
        assert!(inspect_xcz(&partial_absence).is_err());

        let mut nonzero_reserved = bytes.clone();
        nonzero_reserved[0xF010 + 24] = 1;
        assert!(inspect_xcz(&nonzero_reserved).is_err());

        let mut nonzero_nested_reserved = bytes;
        let nested_entry = usize::try_from(source.secure_partition_offset)
            .expect("nested HFS0 offset fits usize")
            + 16
            + 24;
        nonzero_nested_reserved[nested_entry] = 1;
        assert!(inspect_xcz(&nonzero_nested_reserved).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn xcz_input_checks_declared_prefix_hashes_and_root_header_hash_separately() {
        let mut bytes = xcz();
        let root = 0xF000_usize;
        let root_header_size =
            usize::try_from(u64le(&bytes[0x138..0x140])).expect("test header size");
        let update_start = root + root_header_size;
        let prefix = &bytes[update_start..update_start + 16];
        let digest = Sha256::digest(prefix);
        bytes[root + 16 + 20..root + 16 + 24].copy_from_slice(&16_u32.to_le_bytes());
        bytes[root + 16 + 32..root + 16 + 64].copy_from_slice(&digest);

        assert!(
            inspect_xcz(&bytes).is_err(),
            "a stale card-header root hash is allowed only when every entry hash is absent"
        );

        set_xci_root_hash(&mut bytes);
        let source = inspect_xcz(&bytes).expect("declared prefix and root hashes verify");
        assert!(!source.all_hfs_entry_hashes_absent);
        assert_eq!(source.root_hash_status, XciRootHashStatus::Verified);

        bytes[root + 16 + 32] ^= 0x80;
        assert!(inspect_xcz(&bytes).is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn bounded_hfs_prefixes_keep_large_member_hashing_inside_the_shared_budget() {
        const LARGE_MEMBER_LENGTH: u64 = 150 * 1024 * 1024;

        let nsp = crate::test_synthetic_nsp_qualification::valid();
        let mut fixture = crate::test_synthetic_xci::build(
            &nsp.meta_nca,
            &nsp.program_nca,
            &nsp.package,
            &nsp.key_file,
            ["meta.nca", "program.nca"],
            false,
        );
        let secure = fixture.root_entries[2];
        let program = fixture.secure_entries[1];
        let logical_length =
            usize::try_from(LARGE_MEMBER_LENGTH).expect("the sparse large-member test fits usize");
        assert!(logical_length >= program.data_len);

        let program_offset =
            u64::try_from(program.data_offset).expect("synthetic Program offset fits u64");
        let secure_offset =
            u64::try_from(secure.data_offset).expect("synthetic secure offset fits u64");
        let secure_length = program_offset
            .checked_sub(secure_offset)
            .and_then(|prefix| prefix.checked_add(LARGE_MEMBER_LENGTH))
            .expect("synthetic secure length fits u64");
        fixture.image[program.table_offset + 8..program.table_offset + 16]
            .copy_from_slice(&LARGE_MEMBER_LENGTH.to_le_bytes());
        fixture.image[secure.table_offset + 8..secure.table_offset + 16]
            .copy_from_slice(&secure_length.to_le_bytes());
        fixture.image[program.data_offset..program.data_offset + 0x200].fill(0);
        fixture.secure_entries[1].data_len = logical_length;
        fixture.root_entries[2].data_len =
            usize::try_from(secure_length).expect("synthetic secure length fits usize");

        for entry in fixture.secure_entries.clone() {
            fixture.set_prefix_hash(entry, entry.data_len.min(0x200));
        }
        for entry in fixture.root_entries.clone() {
            fixture.set_prefix_hash(entry, entry.data_len.min(0x200));
        }

        let directory = tempfile::tempdir().expect("temporary sparse-XCI directory");
        let path = directory.path().join("large-prefix-only.xci");
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("sparse XCI file");
        file.write_all(&fixture.image).expect("write XCI prefix");
        file.set_len(
            u64::try_from(program.data_offset)
                .expect("Program offset fits u64")
                .checked_add(LARGE_MEMBER_LENGTH)
                .expect("sparse XCI length fits u64"),
        )
        .expect("extend sparse Program member");
        let file_length = file.metadata().expect("sparse XCI metadata").len();

        let (source, bytes_read) = {
            let mut counted = CountingReader::new(&mut file);
            let source = inspect_xci_for_conversion(&mut counted, file_length)
                .expect("strict XCI validation hashes only bounded declared prefixes");
            (source, counted.bytes_read)
        };
        assert_eq!(source.secure_members[1].length, LARGE_MEMBER_LENGTH);
        let cumulative_hash_bytes = source
            .root_entries
            .iter()
            .chain(&source.secure_entries)
            .map(|entry| u64::from(entry.hashed_size))
            .sum::<u64>();
        for entry in source.root_entries.iter().chain(&source.secure_entries) {
            assert_eq!(
                u64::from(entry.hashed_size),
                entry.length.min(0x200),
                "{} uses exactly the declared HFS0 prefix policy",
                entry.name
            );
        }
        assert_eq!(READ_LIMIT, 256 * 1024 * 1024);
        assert_eq!(cumulative_hash_bytes, 5 * 0x200);
        assert!(cumulative_hash_bytes <= READ_LIMIT);
        assert!(bytes_read <= READ_LIMIT);
        assert!(bytes_read < LARGE_MEMBER_LENGTH);

        // A byte outside the declared HFS0 prefix can change while strict
        // structural inspection still succeeds. Full NCA integrity therefore
        // comes from semantic full-content qualification, not this parser.
        let changed_byte_offset = program
            .data_offset
            .checked_add(0x1000)
            .expect("Program offset fits usize");
        assert!(changed_byte_offset < program.data_offset + logical_length);
        file.seek(SeekFrom::Start(
            u64::try_from(changed_byte_offset).expect("mutation offset fits u64"),
        ))
        .expect("seek beyond the HFS0 prefix");
        file.write_all(&[0x80])
            .expect("change data beyond the HFS0 prefix");
        let changed = inspect_xci_for_conversion(&mut file, file_length)
            .expect("strict validation does not claim full-member integrity");
        assert_eq!(
            changed.secure_entries[1].digest,
            source.secure_entries[1].digest
        );
    }
}
