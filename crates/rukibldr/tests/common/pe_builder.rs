//! Test support: in-memory PE32+ images for UKI, kernel and stub stand-ins, including
//! malformed ones that real tools refuse to create.
#![allow(dead_code)]

/// Kernel release embedded in the static fixtures.
pub const FIXTURE_KVER: &str = "6.99.0-1.ruki.x86_64";
/// Build id embedded in the static fixtures' `.cmdline`.
pub const FIXTURE_BUILD: &str = "0123456789abcdef0123456789abcdef";

/// Replaces the 8-byte section name `from` with `to` in the section table (first 4 KiB) of a copy
/// of `image`. Used to make duplicate/missing sections, which objcopy refuses to create.
pub fn rename_section(image: &[u8], from: &str, to: &str) -> Vec<u8> {
    let pad = |s: &str| {
        let mut b = [0_u8; 8];
        b[..s.len()].copy_from_slice(s.as_bytes());
        b
    };
    let (from, to) = (pad(from), pad(to));
    let mut out = image.to_vec();
    let pos = out[..4096.min(out.len())]
        .windows(8)
        .position(|w| w == from)
        .expect("section name not found in the header area");
    out[pos..pos + 8].copy_from_slice(&to);
    out
}

/// The `.sbat` of the test stub ([`fake_stub`]): dracut's default record and a systemd-stub
/// record. It is also exactly the `.sbat` of `uki-valid.efi` and of [`PeBuilder::uki`], i.e. what
/// dracut writes for [`fake_kernel`] (no `.sbat`) and [`fake_stub`] (provenance).
pub const TEST_STUB_SBAT: &[u8] = b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\nsystemd-stub,1,The systemd Developers,systemd,259,https://systemd.io/\n";

/// A `.sbat` with the shape of dracut 108's merge on Fedora 44: the kernel's records, the
/// NUL padding of the kernel's section, then the stub's records. shim stops at the NUL run.
pub fn f44_shaped_sbat() -> Vec<u8> {
    let mut v = b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\nkernel.fedora,1,Red Hat,kernel-core,7.3.6-200.fc44.x86_64,mailto:secalert@redhat.com\n".to_vec();
    v.extend(std::iter::repeat_n(0_u8, 3935));
    v.extend_from_slice(b"systemd-stub,1,The systemd Developers,systemd,259,https://systemd.io/\nsystemd-stub.fedora,1,Fedora Linux,systemd,259.10-1.fc44,https://bugzilla.redhat.com/\n");
    v
}

/// A PE32+ stand-in for the systemd-stub with [`TEST_STUB_SBAT`] (build preflight input).
pub fn fake_stub() -> Vec<u8> {
    let mut b = PeBuilder::new();
    b.sections = vec![Sec::new(".sbat", TEST_STUB_SBAT)];
    b.build()
}

/// A PE32+ stand-in for the kernel image without `.sbat` (it contributes no record).
pub fn fake_kernel() -> Vec<u8> {
    let mut b = PeBuilder::new();
    b.sections = vec![Sec::new(".text", &[0xc3])];
    b.build()
}

/// An initramfs as dracut lays it out: an uncompressed early cpio (microcode), zero padding to
/// a 512-byte boundary, then the gzip-compressed main archive (here: gzip of nothing).
pub fn early_cpio_gzip_initrd() -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in [("early_cpio", &b"1"[..]), ("TRAILER!!!", &b""[..])] {
        out.extend_from_slice(b"070701");
        for v in [
            0,
            0o100644,
            0,
            0,
            1,
            0,
            data.len(),
            0,
            0,
            0,
            0,
            name.len() + 1,
            0,
        ] {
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
    }
    while out.len() % 512 != 0 {
        out.push(0);
    }
    // gzip header, one empty final stored deflate block, CRC-32 and size of the empty input.
    out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 1, 0, 0, 0xff, 0xff]);
    out.extend_from_slice(&[0; 8]);
    out
}

/// A PE32+ stand-in for the kernel image with the given `.sbat` contents.
pub fn fake_kernel_with_sbat(sbat: &[u8]) -> Vec<u8> {
    let mut b = PeBuilder::new();
    b.sections = vec![Sec::new(".sbat", sbat)];
    b.build()
}

/// A fake bzImage whose `kernel_version` string is `"<kver> (test) #1"`.
pub fn fake_bzimage(kver: &str) -> Vec<u8> {
    let mut v = vec![0_u8; 0x600];
    v[0x202..0x206].copy_from_slice(b"HdrS");
    v[0x206..0x208].copy_from_slice(&0x020f_u16.to_le_bytes());
    v[0x20E..0x210].copy_from_slice(&0x0200_u16.to_le_bytes());
    let s = format!("{kver} (test) #1\0");
    v[0x400..0x400 + s.len()].copy_from_slice(s.as_bytes());
    v
}

/// One section of a [`PeBuilder`] image.
#[derive(Clone)]
pub struct Sec {
    pub name: [u8; 8],
    pub data: Vec<u8>,
    /// Overrides `VirtualSize` (default: `data.len()`).
    pub virtual_size: Option<u32>,
    /// Overrides (`PointerToRawData`, `SizeOfRawData`).
    pub raw: Option<(u32, u32)>,
}

impl Sec {
    pub fn new(name: &str, data: &[u8]) -> Self {
        let mut n = [0_u8; 8];
        n[..name.len()].copy_from_slice(name.as_bytes());
        Self {
            name: n,
            data: data.to_vec(),
            virtual_size: None,
            raw: None,
        }
    }

    /// Whether the section is named exactly `name`.
    pub fn is(&self, name: &str) -> bool {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(8);
        &self.name[..end] == name.as_bytes()
    }
}

/// Builds minimal PE32+ images: DOS header, PE signature, file header, a 240-byte optional header
/// with 16 data directories, the section table, and section data at 0x200-aligned offsets.
#[derive(Clone)]
pub struct PeBuilder {
    pub optional_magic: u16,
    pub machine: u16,
    pub sections: Vec<Sec>,
    /// Data directory 4 override (file offset, size).
    pub security: Option<(u32, u32)>,
    /// Bytes appended after the last section (for example a certificate table).
    pub trailer: Vec<u8>,
}

pub const OPT_HDR_OFFSET: usize = 0x40 + 4 + 20;

impl PeBuilder {
    pub fn new() -> Self {
        Self {
            optional_magic: 0x20b,
            machine: 0x8664,
            sections: Vec::new(),
            security: None,
            trailer: Vec::new(),
        }
    }

    /// A structurally valid UKI for `kver` and `build`.
    pub fn uki(kver: &str, build: &str) -> Self {
        let mut b = Self::new();
        b.sections = vec![
            Sec::new(".osrel", b"ID=fedora\nVERSION_ID=44\n"),
            Sec::new(
                ".cmdline",
                format!("root=UUID=1 ro ruki.uki={build}\0").as_bytes(),
            ),
            Sec::new(".sbat", TEST_STUB_SBAT),
            Sec::new(".linux", &fake_bzimage(kver)),
            Sec::new(".initrd", &early_cpio_gzip_initrd()),
        ];
        b
    }

    pub fn section(mut self, s: Sec) -> Self {
        self.sections.push(s);
        self
    }

    /// Appends a certificate table with `n` `WIN_CERTIFICATE` entries (24 bytes each).
    /// Replaces the `.sbat` contents (SBAT tests).
    pub fn with_sbat(mut self, sbat: &[u8]) -> Self {
        self.sections
            .iter_mut()
            .find(|s| s.is(".sbat"))
            .expect("the builder has no .sbat section")
            .data = sbat.to_vec();
        self
    }

    pub fn signed(mut self, n: usize) -> Self {
        let mut table = Vec::new();
        for _ in 0..n {
            table.extend_from_slice(&24_u32.to_le_bytes());
            table.extend_from_slice(&0x0200_u16.to_le_bytes());
            table.extend_from_slice(&0x0002_u16.to_le_bytes());
            table.extend_from_slice(&[0xaa; 16]);
        }
        self.trailer = table;
        self.security = Some((u32::MAX, 0)); // placeholder: resolved in build()
        self
    }

    pub fn build(&self) -> Vec<u8> {
        let n = self.sections.len();
        let table_offset = OPT_HDR_OFFSET + 240;
        let headers_end = table_offset + 40 * n;
        let align = |x: usize| (x + 0x1ff) & !0x1ff;
        let mut out = vec![0_u8; align(headers_end).max(0x200)];
        out[0..2].copy_from_slice(b"MZ");
        out[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
        out[0x40..0x44].copy_from_slice(b"PE\0\0");
        let fh = 0x44;
        out[fh..fh + 2].copy_from_slice(&self.machine.to_le_bytes());
        out[fh + 2..fh + 4].copy_from_slice(&(n as u16).to_le_bytes());
        out[fh + 16..fh + 18].copy_from_slice(&240_u16.to_le_bytes());
        out[fh + 18..fh + 20].copy_from_slice(&0x0022_u16.to_le_bytes());
        let oh = OPT_HDR_OFFSET;
        out[oh..oh + 2].copy_from_slice(&self.optional_magic.to_le_bytes());
        out[oh + 24..oh + 32].copy_from_slice(&0x1_4000_0000_u64.to_le_bytes()); // ImageBase
        out[oh + 32..oh + 36].copy_from_slice(&0x1000_u32.to_le_bytes()); // SectionAlignment
        out[oh + 36..oh + 40].copy_from_slice(&0x200_u32.to_le_bytes()); // FileAlignment
        let size_of_headers = out.len() as u32;
        out[oh + 60..oh + 64].copy_from_slice(&size_of_headers.to_le_bytes()); // SizeOfHeaders
        out[oh + 68..oh + 70].copy_from_slice(&10_u16.to_le_bytes()); // EFI application
        out[oh + 108..oh + 112].copy_from_slice(&16_u32.to_le_bytes()); // NumberOfRvaAndSizes

        let mut data_at = out.len();
        let mut headers = Vec::new();
        for (i, s) in self.sections.iter().enumerate() {
            let raw_size = align(s.data.len()) as u32;
            let (ptr, size) = s.raw.unwrap_or((data_at as u32, raw_size));
            headers.push((s, ptr, size, 0x1000 * (i as u32 + 1)));
            if s.raw.is_none() {
                out.resize(data_at, 0);
                out.extend_from_slice(&s.data);
                out.resize(data_at + raw_size as usize, 0);
                data_at += raw_size as usize;
            }
        }
        let mut image_size = 0x1000_u32 * (n as u32 + 1);
        for (i, (s, ptr, size, va)) in headers.iter().enumerate() {
            let h = table_offset + 40 * i;
            out[h..h + 8].copy_from_slice(&s.name);
            let vsize = s.virtual_size.unwrap_or(s.data.len() as u32);
            out[h + 8..h + 12].copy_from_slice(&vsize.to_le_bytes());
            out[h + 12..h + 16].copy_from_slice(&va.to_le_bytes());
            out[h + 16..h + 20].copy_from_slice(&size.to_le_bytes());
            out[h + 20..h + 24].copy_from_slice(&ptr.to_le_bytes());
            out[h + 36..h + 40].copy_from_slice(&0x4000_0040_u32.to_le_bytes());
            image_size = image_size.max(va + 0x1000);
        }
        out[oh + 56..oh + 60].copy_from_slice(&image_size.to_le_bytes()); // SizeOfImage
        if !self.trailer.is_empty() {
            while out.len() % 8 != 0 {
                out.push(0);
            }
        }
        let trailer_at = out.len() as u32;
        out.extend_from_slice(&self.trailer);
        if let Some((off, size)) = self.security {
            let (off, size) = if off == u32::MAX {
                (trailer_at, self.trailer.len() as u32)
            } else {
                (off, size)
            };
            let dd = oh + 112 + 4 * 8;
            out[dd..dd + 4].copy_from_slice(&off.to_le_bytes());
            out[dd + 4..dd + 8].copy_from_slice(&size.to_le_bytes());
        }
        out
    }
}
