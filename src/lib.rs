pub mod anomaly;
pub mod parser;

use std::fs::File;
use std::io;
use std::path::Path;

use memmap2::Mmap;
use rayon::prelude::*;

pub use anomaly::{AnalysisConfig, AnalysisReport, ChunkAcc};
use parser::{parse_line, split_into_chunks, LineOutcome};

pub fn analyze_files<P: AsRef<Path>>(
    paths: &[P],
    config: &AnalysisConfig,
) -> io::Result<AnalysisReport> {
    let mut combined = ChunkAcc::default();
    for path in paths {
        let file_acc = analyze_file_acc(path.as_ref())?;
        combined = combined.merge(file_acc);
    }
    Ok(combined.finalize(paths.len(), config))
}

pub fn analyze_bytes(bytes: &[u8], target_chunks: usize) -> ChunkAcc {
    if bytes.is_empty() {
        return ChunkAcc::default();
    }
    let chunks = split_into_chunks(bytes, target_chunks);
    chunks
        .into_par_iter()
        .map(process_chunk)
        .reduce(ChunkAcc::default, ChunkAcc::merge)
}

fn analyze_file_acc(path: &Path) -> io::Result<ChunkAcc> {
    let file = File::open(path).map_err(|e| {
        io::Error::new(e.kind(), format!("failed to open '{}': {e}", path.display()))
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("'{}' is not a regular file", path.display()),
        ));
    }
    if meta.len() == 0 {
        return Ok(ChunkAcc::default());
    }

    // SAFETY: File handle remains open for `mmap` lifetime and metadata confirms a non-empty regular file.
    // shortcut: mmap assumes the file is not concurrently truncated by another writer (which can raise SIGBUS).
    let mmap = unsafe { Mmap::map(&file) }.map_err(|e| {
        io::Error::new(e.kind(), format!("failed to mmap '{}': {e}", path.display()))
    })?;

    let target_chunks = rayon::current_num_threads().saturating_mul(4).max(1);
    Ok(analyze_bytes(&mmap, target_chunks))
}

fn process_chunk(mut chunk: &[u8]) -> ChunkAcc {
    if chunk.last() == Some(&b'\n') {
        chunk = &chunk[..chunk.len() - 1];
    }
    let mut acc = ChunkAcc::default();
    if chunk.is_empty() {
        return acc;
    }

    for raw_line in chunk.split(|&b| b == b'\n') {
        match parse_line(raw_line) {
            Ok(record) => acc.record(record),
            Err(LineOutcome::Empty) => {}
            Err(LineOutcome::Malformed) => acc.malformed_lines += 1,
        }
    }
    acc
}
