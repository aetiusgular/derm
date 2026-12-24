//! Whether variables can reach into a program before it starts: by the system's loader,
//! which takes some that load code or keep the program from running.
//!
//! A program for Linux that names no loader starts without one, as derm's releases do. One
//! that is built from a clone names one. On a Mac each program has a loader, which leaves
//! those variables out for one that is signed with Apple's hardened runtime: derm's
//! releases are (`packaging/macos/build-zip.sh`, with no entitlement that takes it back).
//! derm goes by the program's own file. What it cannot read counts as one that a variable
//! can reach.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Whether variables of the loader's can reach into the `program`, a path.
pub(super) fn is_open(program: &Path) -> bool {
    // Links are followed.
    let is_shut = File::open(program).ok().and_then(|mut file| {
        let magic = at(&mut file, 0, 4)?;
        match &magic[..] {
            b"\x7fELF" => names_no_loader(&mut file),
            [0xca, 0xfe, 0xba, 0xbe] => each_is_hardened(&mut file),
            _ => is_hardened(&mut file, 0),
        }
    });
    !is_shut.unwrap_or(false)
}

fn at(file: &mut File, from: u64, length: usize) -> Option<Vec<u8>> {
    let mut bytes = vec![0; length];
    file.seek(SeekFrom::Start(from)).ok()?;
    file.read_exact(&mut bytes).ok()?;
    Some(bytes)
}

/// The number of `size` bytes that stands at `from`, the last byte first.
fn number(bytes: &[u8], from: usize, size: usize) -> Option<u64> {
    let bytes = bytes.get(from..from + size)?;
    Some(bytes.iter().rev().fold(0, |n, b| (n << 8) | u64::from(*b)))
}

/// The same of four bytes, the first byte first.
fn number_be(bytes: &[u8], from: usize) -> Option<u32> {
    let bytes = bytes.get(from..from + 4)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

/// ELF, 64 bits (elf(5)): none of its segments names an interpreter, which is the loader.
fn names_no_loader(file: &mut File) -> Option<bool> {
    const PT_INTERP: u64 = 3;
    let head = at(file, 0, 64)?;
    // 64 bits, and the last byte first.
    if head[4..6] != [2, 1] {
        return None;
    }
    let (from, size, count) = (
        number(&head, 32, 8)?,
        number(&head, 54, 2)?,
        number(&head, 56, 2)?,
    );
    for n in 0..count {
        let kind = at(file, from.checked_add(n * size)?, 4)?;
        if number(&kind, 0, 4)? == PT_INTERP {
            return Some(false);
        }
    }
    Some(count > 0)
}

/// A Mach-O file for more than one processor (<mach-o/fat.h>).
fn each_is_hardened(file: &mut File) -> Option<bool> {
    let count = number_be(&at(file, 4, 4)?, 0)?;
    // The same bytes begin a class file of Java's, with a larger number.
    if !(1..=16).contains(&count) {
        return None;
    }
    let list = at(file, 8, count as usize * 20)?;
    for n in 0..count as usize {
        if !is_hardened(file, number_be(&list, n * 20 + 8)?.into())? {
            return Some(false);
        }
    }
    Some(true)
}

/// A Mach-O file of 64 bits that begins at `start` (<mach-o/loader.h>), and the flags in its
/// signature (<kern/cs_blobs.h>).
fn is_hardened(file: &mut File, start: u64) -> Option<bool> {
    const MAGIC: u64 = 0xfeed_facf;
    const LC_CODE_SIGNATURE: u64 = 0x1d;
    const SIGNATURE: u32 = 0xfade_0cc0;
    const DIRECTORY: u32 = 0xfade_0c02;
    const CS_RUNTIME: u32 = 0x1_0000;
    let head = at(file, start, 32)?;
    if number(&head, 0, 4)? != MAGIC {
        return None;
    }
    let commands = at(
        file,
        start + 32,
        number(&head, 20, 4)?.min(1 << 20) as usize,
    )?;
    let mut from = 0;
    let signature = loop {
        if number(&commands, from, 4)? == LC_CODE_SIGNATURE {
            break start + number(&commands, from + 8, 4)?;
        }
        from += (number(&commands, from + 4, 4)? as usize).max(8);
    };
    let head = at(file, signature, 12)?;
    let count = number_be(&head, 8)?;
    if number_be(&head, 0)? != SIGNATURE || count > 64 {
        return None;
    }
    let list = at(file, signature + 12, count as usize * 8)?;
    let mut found = false;
    for n in 0..count as usize {
        let blob = signature + u64::from(number_be(&list, n * 8 + 4)?);
        let blob = at(file, blob, 16)?;
        if number_be(&blob, 0)? == DIRECTORY {
            found = true;
            if number_be(&blob, 12)? & CS_RUNTIME == 0 {
                return Some(false);
            }
        }
    }
    Some(found)
}

#[cfg(test)]
mod tests {
    /// The start of a program for Linux whose one segment is of `kind`.
    fn elf(kind: u8) -> Vec<u8> {
        let mut head = vec![0; 64 + 56];
        head[..6].copy_from_slice(b"\x7fELF\x02\x01");
        head[32] = 64;
        head[54] = 56;
        head[56] = 1;
        head[64] = kind;
        head
    }

    /// A program for a Mac whose signature has `flags`.
    fn mach(flags: u32) -> Vec<u8> {
        let mut all = Vec::new();
        for n in [0xfeed_facf_u32, 0, 0, 2, 1, 16, 0, 0, 0x1d, 16, 48, 36] {
            all.extend(n.to_le_bytes());
        }
        for n in [0xfade_0cc0_u32, 36, 1, 0, 20, 0xfade_0c02, 16, 0, flags] {
            all.extend(n.to_be_bytes());
        }
        all
    }

    #[test]
    fn a_program_says_whether_a_variable_can_reach_into_it() {
        let file = std::env::temp_dir().join(format!("derm-loader-{}", std::process::id()));
        let is_open = |bytes: &[u8]| {
            std::fs::write(&file, bytes).unwrap();
            super::is_open(&file)
        };
        assert!(!is_open(&elf(1)));
        assert!(is_open(&elf(3)));
        assert!(!is_open(&mach(0x1_0000)));
        assert!(is_open(&mach(0x2)));
        let both = |second: u32| {
            let mut all = Vec::new();
            for n in [0xcafe_babe_u32, 2, 0, 0, 48, 84, 0, 0, 0, 132, 84, 0] {
                all.extend(n.to_be_bytes());
            }
            all.extend(mach(0x1_0000));
            all.extend(mach(second));
            all
        };
        assert!(!is_open(&both(0x1_0002)));
        assert!(is_open(&both(0)));
        for other in ["", "#!/bin/sh\nexec derm \"$@\"\n", "\x7fELF"] {
            assert!(is_open(other.as_bytes()), "{other}");
        }
        std::fs::remove_file(&file).unwrap();
        assert!(super::is_open(&file));
    }

    /// This one is built from a clone.
    #[test]
    #[cfg(all(target_os = "linux", not(target_feature = "crt-static")))]
    fn a_program_of_this_build_has_a_loader() {
        assert!(super::is_open(&std::env::current_exe().unwrap()));
    }
}
