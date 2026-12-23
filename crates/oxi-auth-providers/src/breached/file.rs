//! Reading a breached password file once at startup, and writing one.

use std::fmt;
use std::fs::File;
use std::io::{BufWriter, ErrorKind, Read, Write};
use std::path::Path;

use sha2::{Digest, Sha256};
use xorf::{BinaryFuse16, Filter};

use super::format::{
    BreachFileError, BreachFileInfo, DIGEST_BYTES, FORMAT_VERSION, Header, ListSource, MAGIC,
    MAX_HEADER_BYTES, PREFIX_BYTES,
};

const CHUNK_BYTES: usize = 64 * 1024;

/// Breached passwords held in memory as a `BinaryFuse16` filter.
///
/// A listed password is always found. A password that is not listed is reported as listed about
/// once in 65 000 checks.
pub struct BreachedPasswordFile {
    filter: BinaryFuse16,
    info: BreachFileInfo,
}

impl fmt::Debug for BreachedPasswordFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BreachedPasswordFile")
            .field("info", &self.info)
            .finish_non_exhaustive()
    }
}

impl BreachedPasswordFile {
    /// Read and verify the whole file. The fingerprints go straight into their final place, so the
    /// file takes as much memory as it weighs and is never read again.
    pub fn open(path: &Path) -> Result<Self, BreachFileError> {
        // Check metadata before `File::open` so FIFOs/named pipes never block open() and
        // directories/devices fail immediately with a predictable error.
        let pre_meta = std::fs::metadata(path).map_err(|source| match source.kind() {
            ErrorKind::NotFound => BreachFileError::Missing,
            _ => BreachFileError::Io(source),
        })?;
        if !pre_meta.is_file() {
            return Err(BreachFileError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                "breached password path is not a regular file",
            )));
        }
        let file = File::open(path).map_err(|source| match source.kind() {
            ErrorKind::NotFound => BreachFileError::Missing,
            _ => BreachFileError::Io(source),
        })?;
        let meta = file.metadata().map_err(BreachFileError::Io)?;
        if !meta.is_file() {
            return Err(BreachFileError::Io(std::io::Error::new(
                ErrorKind::InvalidInput,
                "breached password path is not a regular file",
            )));
        }
        let actual = meta.len();
        if actual == 0 {
            return Err(BreachFileError::Empty);
        }
        let mut input = HashingReader {
            input: file,
            digest: Sha256::new(),
        };
        // A file cut while it is being read ends early.
        let read_err = |source: std::io::Error| match source.kind() {
            ErrorKind::UnexpectedEof => BreachFileError::WrongLength {
                expected: actual,
                actual: path.metadata().map_or(0, |meta| meta.len()),
            },
            _ => BreachFileError::Io(source),
        };

        if actual < (PREFIX_BYTES + DIGEST_BYTES) as u64 {
            return Err(BreachFileError::WrongLength {
                expected: (PREFIX_BYTES + DIGEST_BYTES) as u64,
                actual,
            });
        }
        let mut magic = [0; MAGIC.len()];
        input.read_exact(&mut magic).map_err(read_err)?;
        if magic != MAGIC {
            return Err(BreachFileError::WrongSignature);
        }
        let version = input.read_u32().map_err(read_err)?;
        if version != FORMAT_VERSION {
            return Err(BreachFileError::UnsupportedVersion { found: version });
        }
        let header_len = input.read_u32().map_err(read_err)?;
        let header_bytes = usize::try_from(header_len)
            .ok()
            .filter(|len| *len <= MAX_HEADER_BYTES)
            .ok_or_else(|| {
                BreachFileError::InvalidHeader(format!("{header_len} bytes is too long"))
            })?;
        let mut raw_header = vec![0; header_bytes];
        input.read_exact(&mut raw_header).map_err(read_err)?;
        let header: Header = serde_json::from_slice(&raw_header)
            .map_err(|e| BreachFileError::InvalidHeader(e.to_string()))?;
        let descriptor = header.descriptor()?;

        // The length is compared before the memory is allocated: a false header cannot ask for more
        // than the file really has, and checked arithmetic prevents any overflow.
        let payload_bytes = header
            .fingerprints
            .checked_mul(size_of::<u16>() as u64)
            .ok_or_else(|| {
                BreachFileError::InvalidHeader("fingerprint size overflow".to_owned())
            })?;
        let expected = ((PREFIX_BYTES + header_bytes + DIGEST_BYTES) as u64)
            .checked_add(payload_bytes)
            .ok_or_else(|| BreachFileError::InvalidHeader("file length overflow".to_owned()))?;
        if actual != expected {
            return Err(BreachFileError::WrongLength { expected, actual });
        }
        let count = usize::try_from(header.fingerprints)
            .map_err(|e| BreachFileError::InvalidHeader(e.to_string()))?;
        let mut fingerprints = Vec::new();
        fingerprints.try_reserve_exact(count).map_err(|_| {
            BreachFileError::InvalidHeader(format!(
                "cannot allocate memory for {count} fingerprints"
            ))
        })?;
        let mut chunk = vec![0; CHUNK_BYTES];
        while fingerprints.len() < count {
            let bytes =
                CHUNK_BYTES.min((count - fingerprints.len()).saturating_mul(size_of::<u16>()));
            let part = &mut chunk[..bytes];
            input.read_exact(part).map_err(read_err)?;
            fingerprints.extend(
                part.as_chunks::<2>()
                    .0
                    .iter()
                    .map(|pair| u16::from_le_bytes(*pair)),
            );
        }
        let mut stored = [0; DIGEST_BYTES];
        input.input.read_exact(&mut stored).map_err(read_err)?;
        // Reject files that grew concurrently after the initial metadata length check.
        let mut trailing = [0u8; 1];
        if input
            .input
            .read(&mut trailing)
            .map_err(BreachFileError::Io)?
            != 0
        {
            return Err(BreachFileError::WrongLength {
                expected,
                actual: expected.saturating_add(1),
            });
        }
        if input.digest.finalize().as_slice() != stored {
            return Err(BreachFileError::WrongChecksum);
        }
        header.check_complete()?;

        Ok(Self {
            filter: BinaryFuse16 {
                descriptor,
                fingerprints: fingerprints.into_boxed_slice(),
            },
            info: header.into_info(actual, hex::encode(stored)),
        })
    }

    pub fn info(&self) -> &BreachFileInfo {
        &self.info
    }

    /// Whether the filter knows a key made by [`super::password_key`].
    pub fn contains_key(&self, key: u64) -> bool {
        self.filter.contains(&key)
    }
}

struct HashingReader {
    input: File,
    digest: Sha256,
}

impl HashingReader {
    fn read_exact(&mut self, out: &mut [u8]) -> std::io::Result<()> {
        self.input.read_exact(out)?;
        self.digest.update(out);
        Ok(())
    }

    fn read_u32(&mut self) -> std::io::Result<u32> {
        let mut raw = [0; 4];
        self.read_exact(&mut raw)?;
        Ok(u32::from_le_bytes(raw))
    }
}

/// Build the filter from password keys and write the file next to its final place, then rename it:
/// a reader never sees a half-written file. The same keys and source always give the same bytes.
///
/// Returns the SHA-256 the file ends with.
pub fn write_breached_password_file(
    path: &Path,
    source: &ListSource,
    mut keys: Vec<u64>,
) -> Result<String, BreachFileError> {
    keys.sort_unstable();
    keys.dedup();
    if keys.is_empty() {
        return Err(BreachFileError::NoEntries);
    }
    let filter = BinaryFuse16::try_from(&keys).map_err(BreachFileError::FilterFailed)?;
    let header = Header::new(
        source,
        keys.len() as u64,
        &filter.descriptor,
        filter.fingerprints.len() as u64,
    );
    drop(keys);
    let raw_header =
        serde_json::to_vec(&header).map_err(|e| BreachFileError::InvalidHeader(e.to_string()))?;
    let header_len = u32::try_from(raw_header.len())
        .ok()
        .filter(|len| *len as usize <= MAX_HEADER_BYTES)
        .ok_or_else(|| BreachFileError::InvalidHeader("the source is too long".to_owned()))?;

    write_atomically(path, |out| {
        let mut digest = Sha256::new();
        let mut put = |bytes: &[u8]| {
            digest.update(bytes);
            out.write_all(bytes)
        };
        put(&MAGIC)?;
        put(&FORMAT_VERSION.to_le_bytes())?;
        put(&header_len.to_le_bytes())?;
        put(&raw_header)?;
        for part in filter.fingerprints.chunks(CHUNK_BYTES / size_of::<u16>()) {
            let bytes: Vec<u8> = part.iter().flat_map(|value| value.to_le_bytes()).collect();
            put(&bytes)?;
        }
        let digest = digest.finalize();
        out.write_all(&digest)?;
        Ok(hex::encode(digest))
    })
    .map_err(BreachFileError::Io)
}

/// Write a file under a temporary name and rename it when it is complete and on the disk.
pub(super) fn write_atomically<T>(
    path: &Path,
    write: impl FnOnce(&mut BufWriter<File>) -> std::io::Result<T>,
) -> std::io::Result<T> {
    let mut partial = path.as_os_str().to_owned();
    partial.push(".partial");
    let mut out = BufWriter::new(File::create(&partial)?);
    let value = write(&mut out)?;
    out.into_inner()
        .map_err(std::io::IntoInnerError::into_error)?
        .sync_all()?;
    std::fs::rename(&partial, path)?;
    Ok(value)
}
