//! Headerless transport for a normal authenticated .shd byte stream.
//! Only filenames carry part numbers. No sidecar, split header or plaintext join.
use crate::crypto::{self, Cred, Header};
use crate::engine::PartGuard;
use crate::format::{size_mismatch, HEADER};
use crate::i18n::{t, tf};
use crate::lock::{lock_container, FileLock, Mode};
use crate::progress::*;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
const LIMIT: u64 = 999_999;

pub fn parse_size(s: &str) -> R<u64> {
    let s = s.trim();
    let end = s.bytes().take_while(u8::is_ascii_digit).count();
    let unit = UNITS.iter().position(|u| u.eq_ignore_ascii_case(s[end..].trim()));
    let n = s[..end].parse::<u64>().ok().filter(|&n| n > 0);
    n.zip(unit).and_then(|(n, u)| n.checked_mul(1u64 << (10 * (u + 1)))).ok_or_else(|| t("vol.size").into())
}

pub fn part_info(path: &Path) -> Option<(PathBuf, u64)> {
    let ext = path.extension()?.to_str()?;
    if ext.len() != 6 || !ext.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let base = path.with_extension("");
    let i = ext.parse::<u64>().ok()?;
    (i > 0 && is_base(&base)).then_some((base, i))
}

pub fn is_base(p: &Path) -> bool {
    p.extension().is_some_and(|s| s.eq_ignore_ascii_case("shd"))
}

fn part(base: &Path, index: u64) -> PathBuf {
    let mut name = base.as_os_str().to_owned();
    name.push(format!(".{index:06}"));
    name.into()
}

pub fn first(base: &Path) -> PathBuf {
    part(base, 1)
}

pub fn validate(base: &Path, size: u64) -> R<()> {
    if size < 1024 || !size.is_multiple_of(1024) || !is_base(base) {
        return Err(t("vol.size").into());
    }
    absent(&first(base))
}

fn absent(p: &Path) -> R<()> {
    match fs::symlink_metadata(p) {
        Err(x) if x.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(tf("vol.conflict", &[&p.display()])),
        Err(x) => Err(e(x)),
    }
}

/// Split a fully verified ciphertext. Reserve each name exclusively, keep all
/// guards until the last piece passes a byte-for-byte readback.
pub(crate) fn publish(src: &Path, base: &Path, size: u64, len: u64) -> R<u64> {
    validate(base, size)?;
    let count = len.div_ceil(size);
    if !(1..=LIMIT).contains(&count) {
        return Err(t("vol.count").into());
    }
    let _lock = lock_container(&first(base), Mode::Exclusive)?;
    absent(&part(base, count + 1))?;
    let mut input = crate::container::open_regular(src)?;
    if input.metadata().map_err(e)?.len() != len {
        return Err(size_mismatch());
    }
    let mut guards = Vec::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut check = vec![0u8; buf.len()];
    progress_start(len);
    for index in 1..=count {
        check_cancel()?;
        let path = part(base, index);
        let (guard, mut out) = PartGuard::create(path.clone()).map_err(|x| tf("eng.save_failed", &[&x]))?;
        let bytes = size.min(len - (index - 1) * size);
        let mut left = bytes;
        while left != 0 {
            check_cancel()?;
            let n = left.min(buf.len() as u64) as usize;
            input.read_exact(&mut buf[..n]).map_err(e)?;
            out.write_all(&buf[..n]).map_err(e)?;
            left -= n as u64;
        }
        out.sync_all().map_err(e)?;
        drop(out);
        let mut saved = crate::container::open_regular(&path)?;
        use std::io::{Seek, SeekFrom};
        input.seek(SeekFrom::Start((index - 1) * size)).map_err(e)?;
        left = bytes;
        while left != 0 {
            check_cancel()?;
            let n = left.min(buf.len() as u64) as usize;
            input.read_exact(&mut buf[..n]).map_err(e)?;
            saved.read_exact(&mut check[..n]).map_err(e)?;
            if check[..n] != buf[..n] {
                return Err(size_mismatch());
            }
            left -= n as u64;
            progress_add(n as u64);
        }
        if saved.read(&mut check[..1]).map_err(e)? != 0 {
            return Err(size_mismatch());
        }
        guards.push(guard);
    }
    check_cancel()?;
    for g in guards {
        g.keep();
    }
    Ok(count)
}

pub(crate) struct Input {
    file: File,
    pub base: PathBuf,
    split: bool,
    index: u64,
    count: u64,
    width: u64,
    remaining: u64,
    total: u64,
    _lock: FileLock,
}

impl Input {
    pub fn open(path: &Path, cred: &Cred) -> R<(Self, Header)> {
        let info = part_info(path);
        let split = info.is_some();
        let (base, selected) = info.unwrap_or_else(|| (path.to_owned(), 1));
        let start = if split { first(&base) } else { base.clone() };
        let lock = lock_container(&start, Mode::Shared)?;
        let mut file = crate::container::open_regular(&start)?;
        let width = file.metadata().map_err(e)?.len();
        let h = crypto::read_header_inner(&mut file, cred, split)?;
        let total = h.file_len;
        let count = total.div_ceil(width);
        if split {
            if selected > count || count > LIMIT || (count > 1 && (width < 1024 || !width.is_multiple_of(1024))) {
                return Err(size_mismatch());
            }
            absent(&part(&base, count + 1))?;
            // Missing, truncated and extra data fail before allocating extraction space.
            for i in 2..=count {
                check_cancel()?;
                let p = part(&base, i);
                let md = fs::symlink_metadata(&p).map_err(|_| tf("vol.missing", &[&p.display()]))?;
                if !md.is_file() || crate::sysinfo::is_reparse(&md) || md.len() != width.min(total - (i - 1) * width) {
                    return Err(tf("vol.missing", &[&p.display()]));
                }
            }
        }
        Ok((Self { file, base, split, index: 1, count, width, remaining: width - HEADER as u64, total, _lock: lock }, h))
    }

    pub fn propagate(&self, items: &[PathBuf], strict: bool) -> R<Option<String>> {
        if !self.split {
            return crate::ads::propagate(&self.base, items, strict);
        }
        let mut marks = shield_platform::fs::DownloadMarks::default();
        for i in 1..=self.count {
            check_cancel()?;
            marks.include(&part(&self.base, i));
        }
        crate::ads::check_mark_result(marks.apply(items), strict)
    }
}

impl Read for Input {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.remaining == 0 {
            if self.file.read(&mut [0])? != 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidData, size_mismatch()));
            }
            if self.index == self.count {
                return Ok(0);
            }
            self.index += 1;
            self.file = crate::sysinfo::open_regular(&part(&self.base, self.index))?;
            self.remaining = self.width.min(self.total - (self.index - 1) * self.width);
            if self.file.metadata()?.len() != self.remaining {
                return Err(io::Error::new(io::ErrorKind::InvalidData, size_mismatch()));
            }
        }
        let n = self.remaining.min(buf.len() as u64) as usize;
        let got = self.file.read(&mut buf[..n])?;
        if got == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.remaining -= got as u64;
        Ok(got)
    }
}

pub fn verify(path: &Path, cred: &Cred) -> R<String> {
    set_stage(ST_CHECK);
    let (input, h) = Input::open(path, cred)?;
    crypto::stream_after_header(input, &h, &mut io::sink())?;
    Ok(tf("cont.body_ok", &[&h.n_chunks()]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{self, tests_support::*};

    #[test]
    fn strict_units_overflow_and_part_names() {
        for (i, unit) in UNITS.iter().enumerate() {
            assert_eq!(parse_size(&format!("2 {unit}")).unwrap(), 2 << (10 * (i + 1)));
        }
        for s in ["", "0MiB", "-3GiB", "2", "32KB", "2.5TiB", "18446744073709551615GiB"] {
            assert!(parse_size(s).is_err());
        }
        assert_eq!(part_info(Path::new("a.SHD.000002")), Some(("a.SHD".into(), 2)));
        for n in ["a.shd.000000", "a.000003", "a.shd.1", "a.shd.+00001"] {
            assert!(part_info(Path::new(n)).is_none());
        }
    }

    #[test]
    fn split_is_exact_ciphertext_and_rolls_back_only_new_parts() {
        let dir = tmpdir();
        let p = dir.join("raw");
        let base = dir.join("v.shd");
        let raw = (0..3159).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        fs::write(&p, &raw).unwrap();
        fs::write(part(&base, 2), b"existing").unwrap();
        assert!(publish(&p, &base, 1024, raw.len() as u64).is_err());
        assert!(!first(&base).exists());
        assert_eq!(fs::read(part(&base, 2)).unwrap(), b"existing");
        let b = dir.join("other.shd");
        assert_eq!(publish(&p, &b, 1024, raw.len() as u64).unwrap(), 4);
        let joined: Vec<u8> = (1..=4).flat_map(|i| fs::read(part(&b, i)).unwrap()).collect();
        assert_eq!(joined, raw);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn decrypt_from_middle_and_refuse_broken_sets_before_output() {
        let dir = tmpdir();
        let out = dir.join("out");
        fs::create_dir(&out).unwrap();
        let src = dir.join("photo.zip");
        let mut data = vec![0; 163_843];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut data);
        fs::write(&src, &data).unwrap();
        let c = cred("example phrase for this test", 0);
        let mut o = opts();
        o.serpent = true;
        o.split_bytes = Some(17 * 1024);
        let dst = dir.join("photo.shd");
        o.shred_src = true;
        assert!(engine::do_encrypt(&src, &dst, &c, &o).is_err());
        o.shred_src = false;
        engine::do_encrypt(&src, &dst, &c, &o).unwrap();
        assert!(!dst.exists());
        assert_eq!(fs::read(&src).unwrap(), data);
        let mid = part(&dst, 3);
        verify(&mid, &c).unwrap();
        let saved = fs::read(&mid).unwrap();
        fs::remove_file(&mid).unwrap();
        assert!(dec(&first(&dst), &out, &c).is_err());
        fs::write(&mid, &saved[..saved.len()-1]).unwrap();
        assert!(dec(&first(&dst), &out, &c).is_err());
        fs::write(&mid, vec![1u8; saved.len()]).unwrap();
        assert!(dec(&mid, &out, &c).is_err());
        assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
        fs::write(&mid, saved).unwrap();
        #[cfg(windows)]
        for (i, zone) in [(1, 3), (2, 4), (3, 0)] {
            let mut stream = part(&dst, i).into_os_string();
            stream.push(":Zone.Identifier");
            fs::write(PathBuf::from(stream), format!("[ZoneTransfer]\r\nZoneId={zone}\r\n")).unwrap();
        }
        dec(&mid, &out, &c).unwrap();
        assert_eq!(fs::read(out.join("photo.zip")).unwrap(), data);
        #[cfg(windows)]
        assert_eq!(shield_platform::fs::read_zone(&out.join("photo.zip")).unwrap(), b"[ZoneTransfer]\r\nZoneId=4\r\n");
        let _ = fs::remove_dir_all(dir);
    }
}
