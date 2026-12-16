//! Initramfs layout: skips uncompressed early cpio archives (microcode), then identifies the
//! compression of the main payload by its magic bytes.
//!
//! It reads only headers (a shell `skipcpio | head -c 4` pipeline fails with SIGPIPE). It does
//! **not** decompress or validate the compressed stream.

use std::fmt;

/// Compression of the main initramfs payload. These are the formats the Linux kernel can unpack
/// for an initramfs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Compression {
    /// Zstandard (`28 b5 2f fd`). dracut's default on Fedora 44/45.
    Zstd,
    /// gzip (`1f 8b`).
    Gzip,
    /// xz (`fd 37 7a 58 5a 00`).
    Xz,
    /// LZ4 legacy frame (`02 21 4c 18`), the format the kernel accepts.
    Lz4Legacy,
    /// lzma (`5d 00 00`).
    Lzma,
    /// bzip2 (`BZh`).
    Bzip2,
    /// lzop (`89 4c 5a 4f`).
    Lzo,
}

impl fmt::Display for Compression {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Zstd => "zstd",
            Self::Gzip => "gzip",
            Self::Xz => "xz",
            Self::Lz4Legacy => "lz4",
            Self::Lzma => "lzma",
            Self::Bzip2 => "bzip2",
            Self::Lzo => "lzo",
        })
    }
}

/// What follows the uncompressed cpio prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Payload {
    /// A compressed stream starting at `offset`.
    Compressed {
        /// The compression format.
        compression: Compression,
        /// Byte offset of the stream.
        offset: u64,
    },
    /// The whole image is uncompressed cpio; nothing follows.
    UncompressedCpio,
}

/// The layout of an initramfs image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitrdLayout {
    /// Number of uncompressed cpio archives before the payload (typically 0 or 1).
    pub cpio_archives: usize,
    /// Bytes taken by those archives and the zero padding after them.
    pub cpio_prefix_bytes: u64,
    pub payload: Payload,
}

impl InitrdLayout {
    /// The payload compression, if the payload is compressed.
    #[must_use]
    pub fn compression(&self) -> Option<Compression> {
        match self.payload {
            Payload::Compressed { compression, .. } => Some(compression),
            Payload::UncompressedCpio => None,
        }
    }
}

/// The initramfs could not be analysed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum InitrdError {
    #[error("the initramfs is empty")]
    Empty,
    #[error("truncated cpio header at byte {offset}")]
    TruncatedCpioHeader {
        /// Offset of the header.
        offset: u64,
    },
    #[error("invalid cpio header field {field} at byte {offset}")]
    InvalidCpioField {
        /// Offset of the header.
        offset: u64,
        field: &'static str,
    },
    #[error("cpio entry at byte {offset} extends past the end of the image")]
    CpioEntryOutOfBounds {
        /// Offset of the entry header.
        offset: u64,
    },
    #[error("cpio archive starting at byte {offset} has no TRAILER!!! entry")]
    MissingCpioTrailer {
        /// Offset of the archive.
        offset: u64,
    },
    #[error("payload at byte {offset} is only {len} bytes long")]
    TruncatedPayload {
        /// Offset of the payload.
        offset: u64,
        /// Remaining bytes.
        len: usize,
    },
    #[error("unknown initramfs compression at byte {offset}: magic {magic:02x?}")]
    UnknownCompression {
        /// Offset of the payload.
        offset: u64,
        /// Up to the first 6 bytes.
        magic: Vec<u8>,
    },
}

const CPIO_HEADER_LEN: usize = 110;
const CPIO_TRAILER: &[u8] = b"TRAILER!!!";

/// Analyses an initramfs image (a standalone initrd or a UKI `.initrd` section).
///
/// # Errors
///
/// See [`InitrdError`]. Every offset and length is bounds-checked; malformed input never panics.
pub fn detect(data: &[u8]) -> Result<InitrdLayout, InitrdError> {
    if data.is_empty() {
        return Err(InitrdError::Empty);
    }
    let mut offset = 0_usize;
    let mut archives = 0_usize;
    while is_newc_magic(data.get(offset..).unwrap_or_default()) {
        offset = skip_cpio_archive(data, offset)?;
        archives = archives.saturating_add(1);
        // Zero padding between archives (dracut pads the early cpio to a block boundary).
        while data.get(offset) == Some(&0) {
            offset = offset.saturating_add(1);
        }
    }
    let rest = data.get(offset..).unwrap_or_default();
    let prefix = offset as u64;
    let layout = |payload| InitrdLayout {
        cpio_archives: archives,
        cpio_prefix_bytes: prefix,
        payload,
    };
    if rest.is_empty() {
        return Ok(layout(Payload::UncompressedCpio));
    }
    match magic(rest) {
        Some(compression) => Ok(layout(Payload::Compressed {
            compression,
            offset: prefix,
        })),
        None if rest.len() < 6 => Err(InitrdError::TruncatedPayload {
            offset: prefix,
            len: rest.len(),
        }),
        None => Err(InitrdError::UnknownCompression {
            offset: prefix,
            magic: rest.iter().take(6).copied().collect(),
        }),
    }
}

fn magic(b: &[u8]) -> Option<Compression> {
    Some(match b {
        [0x28, 0xb5, 0x2f, 0xfd, ..] => Compression::Zstd,
        [0x1f, 0x8b, ..] => Compression::Gzip,
        [0xfd, b'7', b'z', b'X', b'Z', 0x00, ..] => Compression::Xz,
        [0x02, 0x21, 0x4c, 0x18, ..] => Compression::Lz4Legacy,
        [0x5d, 0x00, 0x00, ..] => Compression::Lzma,
        [b'B', b'Z', b'h', ..] => Compression::Bzip2,
        [0x89, b'L', b'Z', b'O', ..] => Compression::Lzo,
        _ => return None,
    })
}

/// newc (`070701`) or newc with CRC (`070702`).
fn is_newc_magic(b: &[u8]) -> bool {
    b.starts_with(b"070701") || b.starts_with(b"070702")
}

/// Rounds `n` up to a multiple of 4 relative to `base` (cpio alignment is relative to the start
/// of the archive).
fn align4(base: usize, n: usize) -> Option<usize> {
    let rel = n.checked_sub(base)?;
    base.checked_add(rel.checked_add(3)? & !3)
}

/// Skips one newc archive starting at `start`; returns the offset just after its trailer entry.
fn skip_cpio_archive(data: &[u8], start: usize) -> Result<usize, InitrdError> {
    let mut pos = start;
    loop {
        let off = pos as u64;
        let header = data
            .get(pos..pos.saturating_add(CPIO_HEADER_LEN))
            .filter(|h| h.len() == CPIO_HEADER_LEN)
            .ok_or(InitrdError::TruncatedCpioHeader { offset: off })?;
        if !is_newc_magic(header) {
            return Err(InitrdError::MissingCpioTrailer {
                offset: start as u64,
            });
        }
        let filesize = hex_field(header, 54, off, "filesize")?;
        let namesize = hex_field(header, 94, off, "namesize")?;
        let oob = InitrdError::CpioEntryOutOfBounds { offset: off };
        let name_start = pos.checked_add(CPIO_HEADER_LEN).ok_or(oob.clone())?;
        let name_end = name_start.checked_add(namesize).ok_or(oob.clone())?;
        let name = data.get(name_start..name_end).ok_or(oob.clone())?;
        let data_start = align4(start, name_end).ok_or(oob.clone())?;
        let data_end = data_start.checked_add(filesize).ok_or(oob.clone())?;
        if data_end > data.len() {
            return Err(oob);
        }
        let next = align4(start, data_end).ok_or(oob)?;
        if name.strip_suffix(&[0]).unwrap_or(name) == CPIO_TRAILER {
            // The trailer's padding may be cut off at the end of the image.
            return Ok(next.min(data.len()));
        }
        pos = next;
    }
}

/// Parses the 8-hex-digit header field at byte `at`.
fn hex_field(
    header: &[u8],
    at: usize,
    offset: u64,
    field: &'static str,
) -> Result<usize, InitrdError> {
    let err = InitrdError::InvalidCpioField { offset, field };
    let digits = header.get(at..at.saturating_add(8)).ok_or(err.clone())?;
    let text = std::str::from_utf8(digits).map_err(|_| err.clone())?;
    if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(err);
    }
    let v = u32::from_str_radix(text, 16).map_err(|_| err.clone())?;
    usize::try_from(v).map_err(|_| err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Builds a newc archive with the given (name, data) entries and a trailer.
    fn cpio(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut push = |name: &str, data: &[u8]| {
            let namesize = name.len() + 1;
            out.extend_from_slice(b"070701");
            for v in [0, 0o100644, 0, 0, 1, 0, data.len(), 0, 0, 0, 0, namesize, 0] {
                out.extend_from_slice(format!("{v:08x}").as_bytes());
            }
            out.extend_from_slice(name.as_bytes());
            out.push(0);
            while out.len() % 4 != 0 {
                out.push(0);
            }
            out.extend_from_slice(data);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        };
        for (n, d) in entries {
            push(n, d);
        }
        push("TRAILER!!!", b"");
        out
    }

    fn early() -> Vec<u8> {
        let mut e = cpio(&[("kernel/x86/microcode/GenuineIntel.bin", b"ucode")]);
        e.resize(512, 0);
        e
    }

    #[test]
    fn plain_compressed_images() {
        for (bytes, want) in [
            (&[0x28, 0xb5, 0x2f, 0xfd, 0, 0][..], Compression::Zstd),
            (&[0x1f, 0x8b, 8, 0, 0, 0], Compression::Gzip),
            (&[0xfd, b'7', b'z', b'X', b'Z', 0, 0], Compression::Xz),
            (&[0x02, 0x21, 0x4c, 0x18, 0, 0], Compression::Lz4Legacy),
            (&[0x5d, 0, 0, 0x80, 0, 0], Compression::Lzma),
            (b"BZh91AY&SY", Compression::Bzip2),
            (&[0x89, b'L', b'Z', b'O', 0, 0], Compression::Lzo),
        ] {
            let l = detect(bytes).unwrap();
            assert_eq!(l.cpio_archives, 0);
            assert_eq!(l.compression(), Some(want), "{bytes:02x?}");
            assert_eq!(
                l.payload,
                Payload::Compressed {
                    compression: want,
                    offset: 0
                }
            );
        }
    }

    #[test]
    fn early_cpio_then_zstd() {
        let mut img = early();
        img.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd, 1, 2, 3]);
        let l = detect(&img).unwrap();
        assert_eq!(l.cpio_archives, 1);
        assert_eq!(l.cpio_prefix_bytes, 512);
        assert_eq!(
            l.payload,
            Payload::Compressed {
                compression: Compression::Zstd,
                offset: 512
            }
        );
    }

    #[test]
    fn two_early_archives() {
        let mut img = early();
        img.extend_from_slice(&early());
        img.extend_from_slice(&[0x1f, 0x8b, 8]);
        let l = detect(&img).unwrap();
        assert_eq!(l.cpio_archives, 2);
        assert_eq!(l.compression(), Some(Compression::Gzip));
    }

    #[test]
    fn whole_image_uncompressed_cpio() {
        let l = detect(&cpio(&[("init", b"#!/bin/sh\n")])).unwrap();
        assert_eq!(l.payload, Payload::UncompressedCpio);
        assert_eq!(l.compression(), None);
    }

    #[test]
    fn invalid_compression_data() {
        assert_eq!(detect(&[]), Err(InitrdError::Empty));
        assert_eq!(
            detect(b"\x00\x01\x02\x03\x04\x05\x06"),
            Err(InitrdError::UnknownCompression {
                offset: 0,
                magic: vec![0, 1, 2, 3, 4, 5]
            })
        );
        let mut img = early();
        img.extend_from_slice(&[0x28, 0xb5]);
        assert_eq!(
            detect(&img),
            Err(InitrdError::TruncatedPayload {
                offset: 512,
                len: 2
            })
        );
        let mut img = early();
        img.extend_from_slice(b"ELF\x7fjunk");
        assert!(matches!(
            detect(&img),
            Err(InitrdError::UnknownCompression { offset: 512, .. })
        ));
    }

    #[test]
    fn truncated_cpio_header() {
        let a = cpio(&[("x", b"y")]);
        assert_eq!(
            detect(&a[..50]),
            Err(InitrdError::TruncatedCpioHeader { offset: 0 })
        );
    }

    #[test]
    fn missing_trailer() {
        let mut a = cpio(&[("x", b"yy")]);
        let entry_len = a.len() - 112 - 12; // drop the trailer entry (header + name + padding)
        a.truncate(entry_len);
        assert!(matches!(
            detect(&a),
            Err(InitrdError::TruncatedCpioHeader { .. } | InitrdError::MissingCpioTrailer { .. })
        ));
        // Followed by non-cpio bytes instead of a trailer.
        let mut b = cpio(&[("x", b"yy")]);
        b.truncate(entry_len);
        b.extend_from_slice(&[0xab; 200]);
        assert_eq!(
            detect(&b),
            Err(InitrdError::MissingCpioTrailer { offset: 0 })
        );
    }

    #[test]
    fn invalid_hex_field() {
        let mut a = cpio(&[("x", b"y")]);
        a[60] = b'g'; // inside filesize (bytes 54..62)
        assert_eq!(
            detect(&a),
            Err(InitrdError::InvalidCpioField {
                offset: 0,
                field: "filesize"
            })
        );
        let mut b = cpio(&[("x", b"y")]);
        b[100] = b'+'; // inside namesize (bytes 94..102)
        assert_eq!(
            detect(&b),
            Err(InitrdError::InvalidCpioField {
                offset: 0,
                field: "namesize"
            })
        );
    }

    #[test]
    fn entry_sizes_past_the_end() {
        let mut a = cpio(&[("x", b"y")]);
        a[54..62].copy_from_slice(b"7fffffff"); // filesize far beyond the data
        assert_eq!(
            detect(&a),
            Err(InitrdError::CpioEntryOutOfBounds { offset: 0 })
        );
        let mut b = cpio(&[("x", b"y")]);
        b[94..102].copy_from_slice(b"ffffffff"); // namesize beyond the data
        assert_eq!(
            detect(&b),
            Err(InitrdError::CpioEntryOutOfBounds { offset: 0 })
        );
    }

    proptest! {
        #[test]
        fn never_panics_on_arbitrary_bytes(data in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let _ = detect(&data);
        }

        #[test]
        fn never_panics_on_mutated_cpio(pos in 0_usize..600, val in any::<u8>()) {
            let mut img = early();
            img.extend_from_slice(&[0x28, 0xb5, 0x2f, 0xfd]);
            if let Some(b) = img.get_mut(pos) { *b = val; }
            let _ = detect(&img);
        }
    }
}
