//! Reuse a byte comparison of two Windows build outputs. A file ID alone
//! misses in-place edits, and a USN alone is local to a journal instance.
//! If either filesystem cannot supply these guarantees, compare as usual.

use std::fs::File;
use std::io::{Read, Write};
use std::mem::{offset_of, size_of};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr;

use blake3::{Hash, Hasher};
use tempfile::NamedTempFile;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_FILE_USN_DATA, FSCTL_WRITE_USN_CLOSE_RECORD,
    READ_FILE_USN_DATA, USN_JOURNAL_DATA_V0, USN_RECORD_V3,
};

use crate::util::short_hash;

/// Both handles deny writes and deletion until the comparison and any
/// checkpoint have finished. The records belong to the build unit, not out/.
pub(super) struct Comparison<'a> {
    source: &'a File,
    copy: &'a File,
    source_key: PathBuf,
    pair_key: PathBuf,
    source_version: Hash,
    copy_version: Hash,
}

impl<'a> Comparison<'a> {
    pub(super) fn new(
        dir: &Path,
        src: &Path,
        dst: &Path,
        source: &'a File,
        copy: &'a File,
    ) -> Option<Self> {
        Some(Self {
            source,
            copy,
            source_key: dir.join(format!("copy-source-{}", short_hash(&src.file_name()?))),
            pair_key: dir.join(format!("copy-pair-{}", short_hash(&dst))),
            source_version: version(source, false)?,
            copy_version: version(copy, false)?,
        })
    }

    fn pair(&self) -> Hash {
        Hasher::new()
            .update(self.source_version.as_bytes())
            .update(self.copy_version.as_bytes())
            .finalize()
    }

    pub(super) fn matches(&self) -> bool {
        matches_record(&self.pair_key, self.pair())
    }

    /// Only call after verifying every byte. Windows can coalesce repeated
    /// writes until the last handle closes, including unrelated readers.
    /// Force a CLOSE boundary so the next write must advance the USN.
    pub(super) fn remember(mut self) -> Option<()> {
        // Other worktrees may already have verified this source. Advancing
        // its USN on every new destination would invalidate their records.
        if !matches_record(&self.source_key, self.source_version) {
            self.source_version = version(self.source, true)?;
            save(&self.source_key, self.source_version)?;
        }
        self.copy_version = version(self.copy, true)?;
        save(&self.pair_key, self.pair())
    }
}

fn matches_record(path: &Path, value: Hash) -> bool {
    let mut buf = [0; 32];
    let Ok(mut record) = File::open(path) else {
        return false;
    };
    record
        .metadata()
        .is_ok_and(|m| m.is_file() && m.len() == buf.len() as u64)
        && record.read_exact(&mut buf).is_ok()
        && &buf == value.as_bytes()
}

fn save(path: &Path, value: Hash) -> Option<()> {
    let mut temp = NamedTempFile::new_in(path.parent()?).ok()?;
    temp.write_all(value.as_bytes()).ok()?;
    temp.persist(path).ok()?;
    Some(())
}

fn version(file: &File, checkpoint: bool) -> Option<Hash> {
    let mut id = FILE_ID_INFO::default();
    // SAFETY: the borrowed handle stays open, and the buffer matches FileIdInfo.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut id).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return None;
    }
    let usn = if checkpoint {
        let mut bytes = [0; 8];
        if control(file, FSCTL_WRITE_USN_CLOSE_RECORD, &mut bytes)? != bytes.len() {
            return None;
        }
        i64::from_le_bytes(bytes)
    } else {
        last_usn(file, &id)?
    };
    let mut data = [0; size_of::<USN_JOURNAL_DATA_V0>()];
    if control(file, FSCTL_QUERY_USN_JOURNAL, &mut data)? != data.len() {
        return None;
    }
    let journal = number(&data, offset_of!(USN_JOURNAL_DATA_V0, UsnJournalID))?;
    let lowest = number(&data, offset_of!(USN_JOURNAL_DATA_V0, LowestValidUsn))?;
    let next = number(&data, offset_of!(USN_JOURNAL_DATA_V0, NextUsn))?;
    if journal == 0 || usn <= 0 || !(lowest..next).contains(&usn) {
        return None;
    }
    Some(
        Hasher::new()
            .update(b"cargo-copy-v1")
            .update(&id.VolumeSerialNumber.to_le_bytes())
            .update(&id.FileId.Identifier)
            .update(&journal.to_le_bytes())
            .update(&usn.to_le_bytes())
            .finalize(),
    )
}

fn last_usn(file: &File, id: &FILE_ID_INFO) -> Option<i64> {
    let mut record = [0; 1024];
    let len = control(file, FSCTL_READ_FILE_USN_DATA, &mut record)?;
    parse_usn(record.get(..len)?, id)
}

fn parse_usn(record: &[u8], id: &FILE_ID_INFO) -> Option<i64> {
    // Only use V3 records, which have a full 128-bit file ID on ReFS.
    if record.len() < offset_of!(USN_RECORD_V3, FileName)
        || u32::from_le_bytes(record[..4].try_into().ok()?) as usize != record.len()
        || record[4..8] != [3, 0, 0, 0]
        || record[8..24] != id.FileId.Identifier
    {
        return None;
    }
    number(record, offset_of!(USN_RECORD_V3, Usn))
}

fn number(data: &[u8], offset: usize) -> Option<i64> {
    Some(i64::from_le_bytes(
        data.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn control(file: &File, code: u32, output: &mut [u8]) -> Option<usize> {
    let request = READ_FILE_USN_DATA {
        MinMajorVersion: 3,
        MaxMajorVersion: 3,
    };
    let (input, len) = if code == FSCTL_READ_FILE_USN_DATA {
        (
            (&raw const request).cast(),
            size_of::<READ_FILE_USN_DATA>() as u32,
        )
    } else {
        (ptr::null(), 0)
    };
    let mut returned = 0;
    // SAFETY: the synchronous call only borrows the file and the indicated
    // buffers. It cannot retain them after returning.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            code,
            input,
            len,
            output.as_mut_ptr().cast(),
            output.len() as u32,
            &mut returned,
            ptr::null_mut(),
        )
    };
    (ok != 0).then_some(returned as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accept_complete_v3_records_for_the_open_file() {
        let mut id = FILE_ID_INFO::default();
        let mut record = [0; 80];
        record[..4].copy_from_slice(&80u32.to_le_bytes());
        record[4] = 3;
        record[offset_of!(USN_RECORD_V3, Usn)] = 42;
        assert_eq!(parse_usn(&record, &id), Some(42));
        for len in 0..record.len() {
            assert_eq!(parse_usn(&record[..len], &id), None);
        }
        record[4] = 2;
        assert_eq!(parse_usn(&record, &id), None);
        record[4] = 3;
        id.FileId.Identifier[15] = 1;
        assert_eq!(parse_usn(&record, &id), None);
    }

    #[test]
    fn verify_both_files_even_with_a_reader_held_open() {
        use std::fs;

        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        let src = dir.join("source");
        let dst = dir.join("copy");
        fs::write(&src, b"abc").unwrap();
        fs::copy(&src, &dst).unwrap();
        let source = File::open(&src).unwrap();
        let copy = File::open(&dst).unwrap();
        // Keep the handles open across multiple writes of the same kind.
        let overwrite = |path| {
            File::options()
                .write(true)
                .open(path)
                .unwrap()
                .write_all(b"a")
                .unwrap()
        };
        overwrite(&src);
        overwrite(&dst);
        let compare = || Comparison::new(dir, &src, &dst, &source, &copy);
        let Some(first) = compare() else {
            // There is no fast path on volumes without a usable journal.
            return;
        };
        assert!(!first.matches());
        if first.remember().is_none() {
            return;
        }
        assert!(compare().unwrap().matches());
        overwrite(&src);
        assert!(!compare().unwrap().matches());
        compare().unwrap().remember().unwrap();
        assert!(compare().unwrap().matches());
        overwrite(&dst);
        assert!(!compare().unwrap().matches());
        compare().unwrap().remember().unwrap();
        let pair = compare().unwrap();
        fs::write(&pair.pair_key, b"incomplete").unwrap();
        assert!(!pair.matches());
    }
}
