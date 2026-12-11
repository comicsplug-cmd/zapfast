//! Durable copies of downloaded attachments, addressed by content.
//!
//! The media cache is exactly that: a cache, documented as safe to
//! delete, and WhatsApp's copies of attachments expire. A downloaded
//! file that only lives in the cache can therefore be lost for good.
//! Files the reader asks for are also kept here, under the account's
//! state folder rather than its cache, named by the SHA-256 of their
//! decrypted bytes:
//!
//! `<store>/<first two hex chars>/<sha256>.<extension>`
//!
//! The name an archive row remembers beside the file's path is that
//! file name (its *blob*), never an absolute path, so a profile moved
//! or restored elsewhere still resolves to the same copy. Identical
//! bytes downloaded into several chats are stored once.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

/// The extension rules a blob name keeps, the same ones download file
/// names use: short, plain ASCII, safe on every file system. Anything
/// else becomes `bin`.
fn safe_extension(extension: &str) -> String {
    if extension.is_empty()
        || extension.len() > 16
        || !extension
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return "bin".to_owned();
    }
    extension.to_ascii_lowercase()
}

/// The blob name for content hashing to `sha256` (lowercase hex) with
/// `extension`: what rows remember beside a downloaded file's path.
pub fn blob_name(sha256: &str, extension: &str) -> String {
    format!("{sha256}.{}", safe_extension(extension))
}

fn blob_parts(blob: &str) -> Option<(&str, &str)> {
    let (hash, extension) = blob.split_once('.')?;
    let hex = hash.len() == 64
        && hash
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase());
    // `safe_extension` rewrites anything unsafe, so a stored name is
    // valid only when it already matches what it would produce.
    let clean = !extension.is_empty()
        && extension.len() <= 16
        && extension
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && extension == extension.to_ascii_lowercase();
    (hex && clean).then_some((hash, extension))
}

/// Whether `blob` is a name [`blob_name`] could have produced. Archive
/// rows are data, not code, so a name is checked before it ever joins
/// onto the store folder.
pub fn is_valid_blob(blob: &str) -> bool {
    blob_parts(blob).is_some()
}

/// Where `blob` sits inside `store_dir`, or `None` when it is not a
/// blob name at all.
pub fn resolve(store_dir: &Path, blob: &str) -> Option<PathBuf> {
    let (hash, _) = blob_parts(blob)?;
    Some(store_dir.join(&hash[..2]).join(blob))
}

/// Streams `path` through SHA-256, returning the lowercase hex digest
/// and the byte count read.
pub fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        total += read as u64;
    }
    Ok((hex(&hasher.finalize()), total))
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Keeps a copy of `source` in the store and returns its blob name.
/// The bytes are hashed as they are copied, the copy is flushed to
/// disk before it is published under its hash name, and a copy that
/// is already there is kept rather than written again. The staging
/// file (`media_store_dir/.<n>.<ext>.part` shaped names) is removed
/// on every failure path; one left by an interrupted process is
/// discarded by the worker's staging sweep.
pub fn ingest(source: &Path, store_dir: &Path, extension: &str) -> std::io::Result<String> {
    std::fs::create_dir_all(store_dir)?;
    // The same bytes kept already (a forward downloaded again, a
    // backfill over a file the store has) need no second copy: hash
    // first and keep the copy that is there.
    let (known_hash, _) = hash_file(source)?;
    let known_blob = blob_name(&known_hash, extension);
    if resolve(store_dir, &known_blob).is_some_and(|path| path.is_file()) {
        return Ok(known_blob);
    }
    let staging = store_dir.join(format!(
        ".{}-{:016x}.part",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or_default()
    ));
    let mut input = std::fs::File::open(source)?;
    let mut staged = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let copied = loop {
        match input.read(&mut buffer) {
            Ok(0) => break Ok(()),
            Ok(read) => {
                let bytes = &buffer[..read];
                hasher.update(bytes);
                staged.write_all(bytes)?;
            }
            Err(error) => break Err(error),
        }
    };
    if let Err(error) = copied {
        drop(staged);
        let _ = std::fs::remove_file(&staging);
        return Err(error);
    }
    staged.sync_all()?;
    drop(staged);
    let blob = blob_name(&hex(&hasher.finalize()), extension);
    let target = resolve(store_dir, &blob).expect("a name blob_name made is valid");
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::rename(&staging, &target) {
        Ok(()) => Ok(blob),
        Err(_) if target.is_file() => {
            // The same bytes arrived twice at once; the copy already
            // published under this name is the same file.
            let _ = std::fs::remove_file(&staging);
            Ok(blob)
        }
        Err(error) => {
            let _ = std::fs::remove_file(&staging);
            Err(error)
        }
    }
}

/// Removes a stored copy that no archive row names any more, if the
/// caller has checked that none does. A missing blob (or one that is
/// not a blob name) is not an error.
pub fn remove(store_dir: &Path, blob: &str) -> std::io::Result<()> {
    let Some(path) = resolve(store_dir, blob) else {
        return Ok(());
    };
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_names_round_trip_and_reject_foreign_names() {
        let hash = "a".repeat(64);
        let blob = blob_name(&hash, "PDF");
        assert_eq!(blob, format!("{hash}.pdf"));
        assert!(is_valid_blob(&blob));
        let dir = Path::new("/store");
        assert_eq!(resolve(dir, &blob), Some(dir.join("aa").join(&blob)));
        for foreign in [
            "../escape.pdf".to_owned(),
            "aa/bb.pdf".to_owned(),
            "not-a-hash.pdf".to_owned(),
            "A".repeat(64),
            format!("{hash}."),
            format!("{hash}.toolongextension17"),
            format!("{hash}.pdf.exe"),
        ] {
            let foreign = foreign;
            assert!(!is_valid_blob(&foreign), "{foreign} must not validate");
            assert_eq!(resolve(dir, &foreign), None);
        }
        assert_eq!(blob_name(&hash, "weird/path"), format!("{hash}.bin"));
    }

    #[test]
    fn ingest_stores_one_copy_per_content_and_keeps_it_verifiable() {
        let directory = tempfile::tempdir().unwrap();
        let store = directory.path().join("store");
        let source = directory.path().join("report.pdf");
        std::fs::write(&source, b"fixture bytes").unwrap();
        let blob = ingest(&source, &store, "pdf").unwrap();
        let kept = resolve(&store, &blob).expect("resolves");
        assert_eq!(std::fs::read(&kept).unwrap(), b"fixture bytes");
        let (hash, bytes) = hash_file(&kept).unwrap();
        assert_eq!(blob, blob_name(&hash, "pdf"));
        assert_eq!(bytes, 13);
        // The same bytes under another name are the same stored copy.
        let again = directory.path().join("copy.pdf");
        std::fs::write(&again, b"fixture bytes").unwrap();
        assert_eq!(ingest(&again, &store, "pdf").unwrap(), blob);
        let shards: Vec<_> = std::fs::read_dir(store.join(&blob[..2]))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(shards.len(), 1, "one stored file, no staging left");
        remove(&store, &blob).unwrap();
        assert!(!kept.exists());
        assert!(remove(&store, &blob).is_ok(), "removing twice is fine");
    }
}
