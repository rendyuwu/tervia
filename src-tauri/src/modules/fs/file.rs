use crate::modules::sync::engine::{settings_path, SyncState, SETTINGS_FILE};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Serialize;

const MAX_READ_BYTES: u64 = 10 * 1024 * 1024; // 10 MB
const BINARY_SNIFF_BYTES: usize = 8 * 1024;

#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ReadResult {
    Text {
        content: String,
        size: u64,
    },
    /// Decoded image. `data_url` is ready for `<img src>`.
    Image {
        #[serde(rename = "dataUrl")]
        data_url: String,
        mime: String,
        size: u64,
    },
    Binary {
        size: u64,
    },
    /// File exceeds MAX_READ_BYTES. UI decides whether to offer "open anyway".
    TooLarge {
        size: u64,
        limit: u64,
    },
}

/// Sniff an image mime from path extension and magic bytes. Returns `None`
/// for unrecognized formats.
fn sniff_image_mime(path: &Path, bytes: &[u8]) -> Option<&'static str> {
    // Magic-byte check first; authoritative when present.
    if bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return Some("image/png");
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some("image/jpeg");
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        return Some("image/gif");
    }
    if bytes.starts_with(b"BM") {
        return Some("image/bmp");
    }
    // RIFF????WEBP
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return Some("image/webp");
    }
    // ICO: 00 00 01 00 ; CUR: 00 00 02 00
    if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        return Some("image/x-icon");
    }
    // SVG and other text-based formats: defer to extension.
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    match ext.as_deref() {
        Some("svg") => Some("image/svg+xml"),
        Some("avif") => Some("image/avif"),
        _ => None,
    }
}

#[tauri::command]
pub async fn fs_read_file(path: String) -> Result<ReadResult, String> {
    tauri::async_runtime::spawn_blocking(move || fs_read_file_inner(path))
        .await
        .map_err(|e| format!("fs_read_file join error: {e}"))?
}

fn fs_read_file_inner(path: String) -> Result<ReadResult, String> {
    let p = PathBuf::from(&path);
    let meta = std::fs::metadata(&p).map_err(|e| {
        log::debug!("fs_read_file stat({}) failed: {e}", p.display());
        e.to_string()
    })?;

    let size = meta.len();
    if size > MAX_READ_BYTES {
        return Ok(ReadResult::TooLarge {
            size,
            limit: MAX_READ_BYTES,
        });
    }

    let bytes = std::fs::read(&p).map_err(|e| {
        log::debug!("fs_read_file read({}) failed: {e}", p.display());
        e.to_string()
    })?;

    Ok(classify_bytes(&p, bytes))
}

/// Resolve a path to its real, symlink-free absolute form (frontend
/// forward-slash form). Used by the AI read tools so the secret deny-list
/// sees through an innocuously-named symlink (e.g. `notes.txt` ->
/// `~/.ssh/id_rsa`) to the actual target before deciding whether to allow the
/// read. Errors (e.g. the path does not exist) are propagated so the caller
/// can fall back to checking the literal path string.
#[tauri::command]
pub async fn fs_canonicalize(path: String) -> Result<String, String> {
    tauri::async_runtime::spawn_blocking(move || fs_canonicalize_inner(path))
        .await
        .map_err(|e| format!("fs_canonicalize join error: {e}"))?
}

fn fs_canonicalize_inner(path: String) -> Result<String, String> {
    let p = PathBuf::from(&path);
    let canon = std::fs::canonicalize(&p).map_err(|e| {
        log::debug!("fs_canonicalize({}) failed: {e}", p.display());
        e.to_string()
    })?;
    Ok(super::to_canon(&canon))
}

/// Classify a byte buffer into a `ReadResult`. `path` only drives
/// extension-based MIME hints (SVG, AVIF); callers reading a git blob can
/// pass the repo-relative path. Size is `bytes.len()`.
pub(crate) fn classify_bytes(path: &Path, bytes: Vec<u8>) -> ReadResult {
    let size = bytes.len() as u64;

    // Image sniff before the null-byte check. PNG/JPEG/etc. contain nulls
    // and would otherwise be reported as plain binary.
    if let Some(mime) = sniff_image_mime(path, &bytes) {
        // SVG is text; encode as UTF-8 in the data URL so it renders even
        // if the file has odd whitespace.
        let data_url = if mime == "image/svg+xml" {
            match std::str::from_utf8(&bytes) {
                Ok(s) => format!("data:{mime};utf8,{}", urlencode_svg(s)),
                Err(_) => format!("data:{mime};base64,{}", B64.encode(&bytes)),
            }
        } else {
            format!("data:{mime};base64,{}", B64.encode(&bytes))
        };
        return ReadResult::Image {
            data_url,
            mime: mime.to_string(),
            size,
        };
    }

    // UTF-16 BOM decode, BEFORE the null-byte sniff below: UTF-16LE/BE text
    // (e.g. a PuTTY `.reg` export from `regedit.exe`, which writes UTF-16LE
    // with a `FF FE` BOM by default) has a `0x00` byte after every ASCII
    // character and would otherwise be caught by that sniff and reported as
    // `Binary`. A decode failure (an unpaired surrogate) falls through to the
    // null-byte/UTF-8 path unchanged rather than erroring - the BOM alone is
    // not a strong enough claim to refuse the file outright.
    if bytes.len() >= 2 {
        let (pairs, _) = bytes[2..].as_chunks::<2>();
        let content = if bytes[0] == 0xFF && bytes[1] == 0xFE {
            let units: Vec<u16> = pairs.iter().map(|c| u16::from_le_bytes(*c)).collect();
            String::from_utf16(&units).ok()
        } else if bytes[0] == 0xFE && bytes[1] == 0xFF {
            let units: Vec<u16> = pairs.iter().map(|c| u16::from_be_bytes(*c)).collect();
            String::from_utf16(&units).ok()
        } else {
            None
        };
        if let Some(content) = content {
            return ReadResult::Text { content, size };
        }
    }

    // Null-byte sniff on the first chunk. Misses UTF-16 content with no BOM
    // (the branch above only catches the BOM-marked case) but cheaply catches
    // the common "this is a PNG" mistake.
    let sniff_len = bytes.len().min(BINARY_SNIFF_BYTES);
    if bytes[..sniff_len].contains(&0) {
        return ReadResult::Binary { size };
    }

    match String::from_utf8(bytes) {
        Ok(content) => ReadResult::Text { content, size },
        Err(_) => ReadResult::Binary { size },
    }
}

/// Minimal percent-encoding for SVG embedded in a `data:` URL. Only escapes
/// characters that break the URL grammar; leaves the SVG mostly readable.
fn urlencode_svg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '#' => out.push_str("%23"),
            '%' => out.push_str("%25"),
            '"' => out.push_str("%22"),
            '<' => out.push_str("%3C"),
            '>' => out.push_str("%3E"),
            _ => out.push(c),
        }
    }
    out
}

/// Result of a partial (offset/limit) file read. Only the requested line
/// range crosses the IPC boundary so the AI tool avoids multi-MB payloads.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ReadPortionResult {
    Text {
        content: String,
        size: u64,
        #[serde(rename = "totalLines")]
        total_lines: usize,
        #[serde(rename = "startLine")]
        start_line: usize,
        #[serde(rename = "endLine")]
        end_line: usize,
    },
    Binary {
        size: u64,
    },
    TooLarge {
        size: u64,
        limit: u64,
    },
}

/// Read a line range from a text file. Streamed through `BufReader` so only
/// the requested `[offset, offset+limit)` range is allocated as `String`s;
/// the rest is scanned byte-by-byte to count newlines.
#[tauri::command]
pub async fn fs_read_file_portion(
    path: String,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<ReadPortionResult, String> {
    tauri::async_runtime::spawn_blocking(move || fs_read_file_portion_inner(path, offset, limit))
        .await
        .map_err(|e| format!("fs_read_file_portion join error: {e}"))?
}

fn fs_read_file_portion_inner(
    path: String,
    offset: Option<usize>,
    limit: Option<usize>,
) -> Result<ReadPortionResult, String> {
    let p = PathBuf::from(&path);
    let meta = std::fs::metadata(&p).map_err(|e| {
        log::debug!("fs_read_file_portion stat({}) failed: {e}", p.display());
        e.to_string()
    })?;

    let size = meta.len();
    if size > MAX_READ_BYTES {
        return Ok(ReadPortionResult::TooLarge {
            size,
            limit: MAX_READ_BYTES,
        });
    }

    let file = std::fs::File::open(&p).map_err(|e| {
        log::debug!("fs_read_file_portion open({}) failed: {e}", p.display());
        e.to_string()
    })?;

    let mut reader = BufReader::new(file);

    // Binary sniff: peek at the first chunk without consuming from the buffer.
    {
        let buf = reader.fill_buf().map_err(|e| {
            log::debug!("fs_read_file_portion fill_buf({}) failed: {e}", p.display());
            e.to_string()
        })?;
        let sniff_len = buf.len().min(BINARY_SNIFF_BYTES);
        if buf[..sniff_len].contains(&0) {
            return Ok(ReadPortionResult::Binary { size });
        }
    }

    let start = offset.unwrap_or(0);
    // Hard cap so a misbehaving caller cannot ask for `usize::MAX` lines and
    // overflow `start + lim` below (panic in debug, wrap in release).
    const MAX_LINE_LIMIT: usize = 10_000;
    let lim = limit.unwrap_or(2000).min(MAX_LINE_LIMIT);
    let end = start.saturating_add(lim);

    // Stream lines: skip `start`, collect up to `lim`, then count the rest.
    let mut line_buf = String::new();
    let mut total_lines: usize = 0;
    let mut collected: Vec<String> = Vec::with_capacity(lim.min(2048));

    loop {
        line_buf.clear();
        let bytes_read = reader.read_line(&mut line_buf).map_err(|e| {
            log::debug!(
                "fs_read_file_portion read_line({}) failed: {e}",
                p.display()
            );
            e.to_string()
        })?;
        if bytes_read == 0 {
            break;
        }

        if total_lines >= start && total_lines < end {
            // Strip trailing \r\n so output matches
            // `full_content.split("\n").slice(...)` on the frontend.
            let trimmed = line_buf.trim_end_matches(['\r', '\n']);
            collected.push(trimmed.to_string());
        }
        total_lines += 1;
    }

    let end_line = (start + collected.len()).min(total_lines);
    let content = collected.join("\n");

    Ok(ReadPortionResult::Text {
        content,
        size,
        total_lines,
        start_line: start,
        end_line,
    })
}

/// Atomic write: stage into a sibling temp file, then rename over the target.
/// Prevents a partial write from leaving a half-saved file on crash/power loss.
#[tauri::command]
pub async fn fs_write_file(
    webview: tauri::Webview,
    state: tauri::State<'_, SyncState>,
    path: String,
    content: String,
) -> Result<(), String> {
    let state = state.inner().clone();
    let settings = webview.label() == "settings";
    tauri::async_runtime::spawn_blocking(move || {
        let target = Path::new(&path);
        if target.file_name().is_some_and(|name| name == SETTINGS_FILE)
            && settings_path().as_deref() == Some(target)
        {
            return state.write_settings(target, &content, settings);
        }
        fs_write_file_inner(path, content)
    })
    .await
    .map_err(|e| format!("fs_write_file join error: {e}"))?
}

fn fs_write_file_inner(path: String, content: String) -> Result<(), String> {
    let target = PathBuf::from(&path);
    crate::modules::fs::atomic::atomic_write(&target, content.as_bytes()).map_err(|e| {
        log::warn!("fs_write_file({}) failed: {e}", target.display());
        e.to_string()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The frontend tells "there is no such file" apart from "there is a file
    /// and it would not open" by matching the `(os error N)` suffix Rust appends
    /// to an OS error's `Display` - see `tauriStoreFileIo.read` in
    /// `src/lib/storeRecovery.ts`. It has nothing else to go on: this command
    /// returns `Result<_, String>`, so the message IS the contract.
    ///
    /// That distinction is load-bearing rather than cosmetic. An absent file is
    /// a first run, and the store layer above will write a default over it; a
    /// file that would not open must be left alone. Replacing `e.to_string()`
    /// here with a friendlier message would flip every first run to "unreadable"
    /// and leave every store inert, with nothing else in the suite noticing.
    #[test]
    fn missing_file_error_carries_the_os_error_suffix() {
        let dir = std::env::temp_dir().join("tervia-fs-read-missing-test");
        let missing = dir.join("no-such-file.json");
        let _ = std::fs::remove_dir_all(&dir);

        // Matched rather than `expect_err`: `ReadResult` is not `Debug`, and
        // giving it one only so a test can unwrap would be the test shaping the
        // type.
        let err = match fs_read_file_inner(missing.to_string_lossy().into_owned()) {
            Err(e) => e,
            Ok(_) => panic!("reading an absent file must fail"),
        };

        // 2 is ENOENT and Windows' ERROR_FILE_NOT_FOUND; 3 is Windows'
        // ERROR_PATH_NOT_FOUND, which is what a missing parent gives.
        assert!(
            err.trim_end().ends_with("(os error 2)") || err.trim_end().ends_with("(os error 3)"),
            "the frontend matches on this suffix; got {err:?}"
        );
    }

    /// A PuTTY `.reg` export (`regedit.exe`'s default "Export Registry File")
    /// is UTF-16LE with a `FF FE` BOM. Every ASCII character in that encoding
    /// carries a trailing `0x00` byte, which the null-byte sniff a few lines
    /// above this test would otherwise classify as `Binary` - this is the case
    /// the BOM check exists to catch before that sniff ever runs.
    #[test]
    fn utf16le_bom_decodes_as_text() {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in "Windows Registry Editor Version 5.00\r\n".encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        match classify_bytes(Path::new("export.reg"), bytes) {
            ReadResult::Text { content, .. } => {
                assert_eq!(content, "Windows Registry Editor Version 5.00\r\n");
            }
            ReadResult::Binary { .. } => panic!("UTF-16LE BOM text misread as binary"),
            _ => panic!("expected Text"),
        }
    }

    /// The big-endian counterpart - less common in the wild, but the same BOM
    /// check handles both marks with the same fallback.
    #[test]
    fn utf16be_bom_decodes_as_text() {
        let mut bytes = vec![0xFE, 0xFF];
        for unit in "hello".encode_utf16() {
            bytes.extend_from_slice(&unit.to_be_bytes());
        }
        match classify_bytes(Path::new("export.reg"), bytes) {
            ReadResult::Text { content, .. } => assert_eq!(content, "hello"),
            ReadResult::Binary { .. } => panic!("UTF-16BE BOM text misread as binary"),
            _ => panic!("expected Text"),
        }
    }
}
