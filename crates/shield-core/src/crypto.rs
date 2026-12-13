//! Key derivation, key slots, the authenticated chunk stream and the random-access ChunkReader.
//! Plaintext is only produced from a chunk after that chunk's tag verified (PCC-004); the
//! extraction paths additionally authenticate the whole body first (into SecTemp).

use crate::entropy::{fill_random, rand_upto};
use crate::format::*;
use crate::harden::{lock_large, lock_mem, unlock_large, unlock_mem};
use crate::i18n::{t, tf};
use crate::progress::*;
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    Tag, XChaCha20Poly1305, XNonce,
};
use std::{
    fs::File,
    io::{self, BufReader, Read, Seek, SeekFrom, Write},
};
use zeroize::{Zeroize, Zeroizing};

/// Credentials. `pw` is already NFC-normalized (see password::normalize).
pub struct Cred {
    pub pw: Zeroizing<Vec<u8>>,
    pub kf: Option<Zeroizing<[u8; 64]>>,
    pub pim: u32,
}

impl Cred {
    #[cfg(test)]
    pub fn duplicate(&self) -> Cred {
        Cred { pw: self.pw.clone(), kf: self.kf.clone(), pim: self.pim }
    }
    pub fn is_empty(&self) -> bool {
        self.pw.is_empty() && self.kf.is_none()
    }
}

/// Validates the KDF parameters before any work (they are needed before authentication).
pub fn kdf_params(pim: u32) -> R<Params> {
    if pim > MAX_PIM {
        return Err(tf("crypto.pim_range", &[&MAX_PIM]));
    }
    let p = Params::new(KDF_MEM_KIB, BASE_T + pim, KDF_LANES, Some(KEY)).map_err(e)?;
    if p.m_cost() != KDF_MEM_KIB || p.p_cost() != KDF_LANES || p.t_cost() != BASE_T + pim || p.output_len() != Some(KEY) {
        return Err(t("crypto.kdf_params").into());
    }
    Ok(p)
}

/// One key derivation at a time (3.1.0 #13): each needs 256 MiB, and a cancelled one keeps running
/// on its worker until Argon2 returns. The slot is held by the worker, so the next derivation
/// waits until the previous one really ended and its memory was wiped.
struct KdfSlot {
    busy: std::sync::Mutex<bool>,
    freed: std::sync::Condvar,
}

static KDF_SLOT: KdfSlot = KdfSlot { busy: std::sync::Mutex::new(false), freed: std::sync::Condvar::new() };

/// Owned (Send) right to run one key derivation; released on drop.
struct SlotToken;

impl KdfSlot {
    /// Waits for the slot; gives up when `cancel` says so.
    fn acquire(&'static self, cancel: &dyn Fn() -> bool) -> R<SlotToken> {
        let mut b = self.busy.lock().unwrap_or_else(|p| p.into_inner());
        while *b {
            if cancel() {
                return Err(cancelled_msg());
            }
            b = self.freed.wait_timeout(b, std::time::Duration::from_millis(50)).unwrap_or_else(|p| p.into_inner()).0;
        }
        *b = true;
        Ok(SlotToken)
    }
}

impl Drop for SlotToken {
    fn drop(&mut self) {
        let mut b = KDF_SLOT.busy.lock().unwrap_or_else(|p| p.into_inner());
        *b = false;
        KDF_SLOT.freed.notify_all();
    }
}

#[cfg(test)]
pub(crate) mod kdf_probe {
    //! Test instrumentation: workers running at the same time, and whether that ever exceeded one.
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    pub static ACTIVE: AtomicUsize = AtomicUsize::new(0);
    pub static OVERLAP: AtomicBool = AtomicBool::new(false);
    pub static FINISHED: AtomicUsize = AtomicUsize::new(0);
}

/// Argon2id into `out` with locked, zeroized work memory. Runs on the KDF worker.
fn argon2_into(pw: &[u8], secret: &[u8], salt: &[u8], params: &Params, out: &mut [u8; KEY]) -> R<()> {
    let _busy = KdfGuard::new();
    let a = Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params.clone()).map_err(e)?;
    let mut mem: Zeroizing<Vec<Block>> = Zeroizing::new(Vec::new());
    mem.try_reserve_exact(params.block_count()).map_err(|_| t("crypto.kdf_mem").to_string())?;
    mem.resize(params.block_count(), Block::default());
    let bytes = mem.len() * core::mem::size_of::<Block>();
    let locked = lock_large(mem.as_ptr() as *const u8, bytes);
    let r = a.hash_password_into_with_memory(pw, salt, &mut out[..], &mut mem[..]);
    // zeroize while still locked, then unlock, then free
    mem.iter_mut().for_each(zeroize::Zeroize::zeroize);
    unlock_large(mem.as_ptr() as *const u8, bytes, locked);
    drop(mem);
    r.map_err(e)
}

/// KEK = Argon2id(password, salt, secret = key file digest). The 256 MiB work memory is supplied by
/// us so it can be locked in RAM (best effort) and is zeroized right after use.
///
/// 3.1.0 #13: the derivation runs on a worker thread and the caller waits on a channel, checking
/// `cancel`: Cancel returns at once (the worker finishes alone, wipes its copies and frees the
/// slot; a key it sends to nobody is zeroized when the message is dropped).
fn kek(c: &Cred, salt: &[u8]) -> R<XChaCha20Poly1305> {
    kek_with(c, salt, &cancelled)
}

fn kek_with(c: &Cred, salt: &[u8], cancel: &dyn Fn() -> bool) -> R<XChaCha20Poly1305> {
    if c.is_empty() {
        return Err(t("crypto.need_cred").into());
    }
    let params = kdf_params(c.pim)?;
    let slot = KDF_SLOT.acquire(cancel)?;
    let pw = c.pw.clone();
    let secret: Zeroizing<Vec<u8>> = Zeroizing::new(c.kf.as_ref().map(|k| k.to_vec()).unwrap_or_default());
    let salt = salt.to_vec();
    let (tx, rx) = std::sync::mpsc::channel::<R<Zeroizing<[u8; KEY]>>>();
    let worker = std::thread::Builder::new()
        .name("shield-kdf".into())
        .spawn(move || {
            let _slot = slot;
            #[cfg(test)]
            if kdf_probe::ACTIVE.fetch_add(1, std::sync::atomic::Ordering::SeqCst) != 0 {
                kdf_probe::OVERLAP.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            let mut out = Zeroizing::new([0u8; KEY]);
            lock_mem(out.as_ptr(), KEY);
            let r = argon2_into(&pw, &secret, &salt, &params, &mut out);
            unlock_mem(out.as_ptr(), KEY);
            drop(pw);
            drop(secret);
            #[cfg(test)]
            {
                kdf_probe::ACTIVE.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                kdf_probe::FINISHED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            let _ = tx.send(r.map(|_| out));
        })
        .map_err(e)?;
    loop {
        match rx.recv_timeout(std::time::Duration::from_millis(50)) {
            Ok(r) => {
                // The SDK is synchronous. Don't let a successful return race
                // with a worker still releasing its slot in the host process.
                worker.join().map_err(|_| crate::job::panic_msg())?;
                let out = r?;
                return XChaCha20Poly1305::new_from_slice(&out[..]).map_err(e);
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) if cancel() => return Err(cancelled_msg()),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return Err(crate::job::panic_msg()),
        }
    }
}

pub fn make_slot(c: &Cred, dek: &[u8; KEY]) -> R<[u8; SLOT]> {
    let mut slot = [0u8; SLOT];
    fill_random(&mut slot[..SALT + XNONCE])?;
    let k = kek(c, &slot[..SALT])?;
    let mut buf = Zeroizing::new([0u8; KEY]);
    buf.copy_from_slice(dek);
    let n = XNonce::clone_from_slice(&slot[SALT..SALT + XNONCE]);
    let tag = k.encrypt_in_place_detached(&n, SLOT_AAD, &mut buf[..]).map_err(e)?;
    slot[SALT + XNONCE..SALT + XNONCE + KEY].copy_from_slice(&buf[..]);
    slot[SALT + XNONCE + KEY..].copy_from_slice(&tag);
    Ok(slot)
}

pub fn open_slot(c: &Cred, slot: &[u8]) -> R<Option<Zeroizing<[u8; KEY]>>> {
    if slot.len() != SLOT {
        return Ok(None);
    }
    let k = kek(c, &slot[..SALT])?;
    let mut d = Zeroizing::new([0u8; KEY]);
    d.copy_from_slice(&slot[SALT + XNONCE..SALT + XNONCE + KEY]);
    let n = XNonce::clone_from_slice(&slot[SALT..SALT + XNONCE]);
    let tag = Tag::clone_from_slice(&slot[SALT + XNONCE + KEY..]);
    Ok(k.decrypt_in_place_detached(&n, SLOT_AAD, &mut d[..], &tag).ok().map(|_| d))
}

/// Tries both slots. Returns (slot index, DEK).
fn unlock(c: &Cred, slots: &[u8]) -> R<(usize, Zeroizing<[u8; KEY]>)> {
    kdf_params(c.pim)?;
    for i in 0..2 {
        check_cancel()?;
        if let Some(k) = open_slot(c, &slots[i * SLOT..(i + 1) * SLOT])? {
            return Ok((i, k));
        }
    }
    Err(bad())
}

/// Everything learned from an authenticated header.
pub struct Header {
    pub slot_idx: usize,
    pub dek: Zeroizing<[u8; KEY]>,
    pub prefix: [u8; PREFIX],
    pub meta_tag: [u8; TAG],
    pub meta: Meta,
    pub file_len: u64,
}

impl Header {
    pub fn cipher(&self) -> R<DataCipher> {
        DataCipher::new(&self.dek, self.prefix, &self.meta_tag, &self.meta)
    }
    pub fn n_chunks(&self) -> u64 {
        chunk_count(self.meta.padded_len)
    }
}

/// Reads slots + meta, authenticates, validates the meta and the exact file size.
pub fn read_header(f: &mut File, c: &Cred) -> R<Header> {
    read_header_inner(f, c, false)
}

/// With a split stream the first file holds the entire header. Validate the
/// remaining length against every physical part in volumes::Input.
pub(crate) fn read_header_inner(f: &mut File, c: &Cred, split: bool) -> R<Header> {
    let file_len = f.metadata().map_err(e)?.len();
    // 3.1.0 #13: too short to be a container: no 256 MiB key derivation for it
    if file_len < MIN_CONTAINER {
        return Err(bad());
    }
    let mut head = Zeroizing::new(vec![0u8; HEADER]);
    f.seek(SeekFrom::Start(0)).map_err(e)?;
    f.read_exact(&mut head).map_err(|_| bad())?;
    let (slot_idx, dek) = unlock(c, &head[..SLOTS])?;
    let mut prefix = [0u8; PREFIX];
    prefix.copy_from_slice(&head[SLOTS..SLOTS + PREFIX]);
    let mc = &head[SLOTS + PREFIX..HEADER];
    let mut meta_tag = [0u8; TAG];
    meta_tag.copy_from_slice(&mc[META_PT..]);
    let mut mp = Zeroizing::new([0u8; META_PT]);
    mp.copy_from_slice(&mc[..META_PT]);
    let ci = XChaCha20Poly1305::new_from_slice(&dek[..]).map_err(e)?;
    ci.decrypt_in_place_detached(
        &XNonce::from(nonce(&prefix, NONCE_META, 0)),
        &meta_aad(&prefix),
        &mut mp[..],
        &Tag::clone_from_slice(&meta_tag),
    )
    .map_err(|_| bad())?;
    let meta = decode_meta(&mp[..])?; // authentic from here on: errors are "unsupported"
    let expected = expected_size(meta.padded_len).ok_or_else(size_mismatch)?;
    if file_len > expected || (!split && file_len != expected) {
        return Err(size_mismatch());
    }
    Ok(Header { slot_idx, dek, prefix, meta_tag, meta, file_len: expected })
}

/// Chunk sealing/opening for one file.
pub struct DataCipher {
    aead: XChaCha20Poly1305,
    prefix: [u8; PREFIX],
    aad: Vec<u8>,
    n: u64,
    padded_len: u64,
    inner: Option<Zeroizing<[u8; KEY]>>,
}

// Zero-based chunk index in the upper half. Ctr64BE increments only the
// lower half, using at most 4096 blocks per 64 KiB chunk. No shared cursor.
fn serpent_ctr(key: &[u8; KEY], i: u64, buf: &mut [u8]) -> R<()> {
    use ctr::cipher::{InnerIvInit, KeyInit, StreamCipher};
    let mut iv = [0u8; 16];
    iv[..8].copy_from_slice(&i.to_be_bytes());
    // Serpent's fixed-size constructor selects 128 bits. Explicitly supply all 32 bytes.
    let block = serpent::Serpent::new_from_slice(key).map_err(|_| bad())?;
    let core = ctr::CtrCore::inner_iv_init(block, &iv.into());
    let mut stream = ctr::Ctr64BE::<serpent::Serpent>::from_core(core);
    stream.try_apply_keystream(buf).map_err(|_| bad())
}

impl DataCipher {
    fn new(dek: &[u8; KEY], prefix: [u8; PREFIX], meta_tag: &[u8; TAG], meta: &Meta) -> R<Self> {
        let (aead, inner, aad) = match meta.suite()? {
            PayloadSuite::Standard => (XChaCha20Poly1305::new(dek.into()), None, data_aad(meta_tag)),
            PayloadSuite::Serpent => {
                // Both keys depend on the same random per-file DEK, unlocked only
                // with the complete credential. Neither is the metadata key.
                let hk = hkdf::Hkdf::<sha3::Sha3_512>::new(Some(&prefix), dek);
                let mut outer = Zeroizing::new([0u8; KEY]);
                let mut inner = Zeroizing::new([0u8; KEY]);
                hk.expand(b"SHIELD-v3-DATA/XChaCha20-Poly1305", &mut outer[..]).map_err(|_| bad())?;
                hk.expand(b"SHIELD-v3-DATA/Serpent-256-CTR", &mut inner[..]).map_err(|_| bad())?;
                let aad = [b"SHIELD-v3-DATA".as_slice(), meta_tag].concat();
                (XChaCha20Poly1305::new((&*outer).into()), Some(inner), aad)
            }
        };
        Ok(Self { aead, prefix, aad, n: chunk_count(meta.padded_len), padded_len: meta.padded_len, inner })
    }

    fn valid_chunk(&self, i: u64, len: usize) -> bool {
        i < self.n && len as u64 == (self.padded_len - i * CHUNK as u64).min(CHUNK as u64)
    }
    fn nonce(&self, i: u64) -> XNonce {
        let flag = if i + 1 == self.n { NONCE_LAST } else { NONCE_DATA };
        XNonce::from(nonce(&self.prefix, flag, i + 1))
    }
    /// Encrypts `buf` in place and returns the tag.
    pub fn seal(&self, i: u64, buf: &mut [u8]) -> R<Tag> {
        if !self.valid_chunk(i, buf.len()) {
            return Err(bad());
        }
        if let Some(key) = &self.inner {
            serpent_ctr(key, i, buf)?;
        }
        self.aead.encrypt_in_place_detached(&self.nonce(i), &self.aad, buf).map_err(e)
    }
    /// Verifies and decrypts in place; on failure the buffer is zeroed (no unauthenticated output).
    pub fn open(&self, i: u64, buf: &mut [u8], tag: &[u8]) -> R<()> {
        if !self.valid_chunk(i, buf.len()) || tag.len() != TAG
            || self.aead.decrypt_in_place_detached(&self.nonce(i), &self.aad, buf, &Tag::clone_from_slice(tag)).is_err()
        {
            buf.zeroize();
            return Err(bad());
        }
        // CTR has no authentication of its own. Never run it before the outer tag passes.
        if let Some(key) = &self.inner {
            if let Err(err) = serpent_ctr(key, i, buf) {
                buf.zeroize();
                return Err(err);
            }
        }
        Ok(())
    }
}

/// Encrypts exactly `meta.real_len` bytes from `inp` (+ random padding) into `out`.
/// Fills in `meta.padded_len`. Returns the header values of the new file (no KDF needed to reopen).
pub fn encrypt_stream<Rd: Read, W: Write>(inp: &mut Rd, out: &mut W, c: &Cred, meta: &mut Meta) -> R<Header> {
    meta.suite()?;
    if meta.real_len == 0 {
        return Err(t("crypto.empty_input").into());
    }
    let mut dek = Zeroizing::new([0u8; KEY]);
    fill_random(&mut dek[..])?;
    let mut prefix = [0u8; PREFIX];
    fill_random(&mut prefix)?;
    let pad = rand_upto(pad_max(meta.real_len))?;
    meta.padded_len = meta.real_len.checked_add(pad).ok_or_else(|| t("crypto.size").to_string())?;
    let mut which = [0u8; 1];
    fill_random(&mut which)?;
    let real = (which[0] & 1) as usize;
    let mut slots = [0u8; SLOTS];
    fill_random(&mut slots)?;
    let s = make_slot(c, &dek)?;
    slots[real * SLOT..(real + 1) * SLOT].copy_from_slice(&s);

    let ci = XChaCha20Poly1305::new_from_slice(&dek[..]).map_err(e)?;
    let mut mp = encode_meta(meta);
    let mtag = ci
        .encrypt_in_place_detached(&XNonce::from(nonce(&prefix, NONCE_META, 0)), &meta_aad(&prefix), &mut mp[..])
        .map_err(e)?;
    let mut meta_tag = [0u8; TAG];
    meta_tag.copy_from_slice(&mtag);
    out.write_all(&slots).map_err(e)?;
    out.write_all(&prefix).map_err(e)?;
    out.write_all(&mp[..]).map_err(e)?;
    out.write_all(&meta_tag).map_err(e)?;

    let dc = DataCipher::new(&dek, prefix, &meta_tag, meta)?;
    let n = chunk_count(meta.padded_len);
    let mut buf = Zeroizing::new(vec![0u8; CHUNK]);
    let mut left_real = meta.real_len;
    progress_start(meta.padded_len);
    for i in 0..n {
        check_cancel()?;
        let sz = (meta.padded_len - i * CHUNK as u64).min(CHUNK as u64) as usize;
        let take = left_real.min(sz as u64) as usize;
        inp.read_exact(&mut buf[..take]).map_err(|x| tf("crypto.read_input", &[&x]))?;
        buf[take..sz].fill(0);
        left_real -= take as u64;
        let tag = dc.seal(i, &mut buf[..sz])?;
        out.write_all(&buf[..sz]).map_err(e)?;
        out.write_all(&tag).map_err(e)?;
        progress_add(sz as u64);
    }
    out.flush().map_err(e)?;
    Ok(Header { slot_idx: real, dek, prefix, meta_tag, meta: meta.clone(), file_len: expected_size(meta.padded_len).unwrap_or(0) })
}

/// Authenticates every chunk (including the padding) in order and writes the first `real_len`
/// plaintext bytes to `out`. Each chunk is written only after its own tag verified.
pub fn stream_body<W: Write>(f: &mut File, h: &Header, out: &mut W) -> R<()> {
    f.seek(SeekFrom::Start(HEADER as u64)).map_err(e)?;
    stream_after_header(f, h, out)
}

pub(crate) fn stream_after_header(reader: impl Read, h: &Header, out: &mut impl Write) -> R<()> {
    let mut r = BufReader::with_capacity(1 << 20, reader);
    let dc = h.cipher()?;
    let n = h.n_chunks();
    let mut buf = Zeroizing::new(vec![0u8; CHUNK + TAG]);
    let mut left = h.meta.real_len;
    progress_start(h.meta.padded_len);
    for i in 0..n {
        check_cancel()?;
        let sz = (h.meta.padded_len - i * CHUNK as u64).min(CHUNK as u64) as usize;
        r.read_exact(&mut buf[..sz + TAG]).map_err(|_| bad())?;
        let (body, tag) = buf[..sz + TAG].split_at_mut(sz);
        dc.open(i, body, tag)?;
        let take = left.min(sz as u64) as usize;
        if body[take..].iter().any(|&b| b != 0) {
            return Err(bad()); // padding must be zeros
        }
        out.write_all(&body[..take]).map_err(e)?;
        left -= take as u64;
        progress_add(sz as u64);
    }
    let mut extra = [0u8; 1];
    if r.read(&mut extra).map_err(e)? != 0 {
        return Err(size_mismatch());
    }
    out.flush().map_err(e)
}

/// Read + Seek view of the plaintext (0..real_len). Each chunk is authenticated when loaded; a few
/// decrypted chunks are cached in zeroizing buffers, nothing is written to disk.
pub struct ChunkReader {
    f: File,
    dc: DataCipher,
    real_len: u64,
    padded_len: u64,
    pos: u64,
    cache: Vec<(u64, Zeroizing<Vec<u8>>)>,
}

const CACHE: usize = 4;

impl ChunkReader {
    pub fn new(f: File, h: &Header) -> R<Self> {
        Ok(ChunkReader { f, dc: h.cipher()?, real_len: h.meta.real_len, padded_len: h.meta.padded_len, pos: 0, cache: Vec::new() })
    }
    fn chunk(&mut self, i: u64) -> io::Result<usize> {
        if let Some(k) = self.cache.iter().position(|(x, _)| *x == i) {
            return Ok(k);
        }
        let sz = (self.padded_len - i * CHUNK as u64).min(CHUNK as u64) as usize;
        let mut buf = Zeroizing::new(vec![0u8; sz + TAG]);
        self.f.seek(SeekFrom::Start(HEADER as u64 + i * (CHUNK + TAG) as u64))?;
        self.f.read_exact(&mut buf)?;
        let (body, tag) = buf.split_at_mut(sz);
        self.dc.open(i, body, tag).map_err(|m| io::Error::new(io::ErrorKind::InvalidData, m))?;
        buf.truncate(sz);
        if self.cache.len() >= CACHE {
            self.cache.remove(0);
        }
        self.cache.push((i, buf));
        Ok(self.cache.len() - 1)
    }
}

impl Read for ChunkReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.real_len || out.is_empty() {
            return Ok(0);
        }
        if cancelled() {
            return Err(crate::engine::cancelled_io());
        }
        let i = self.pos / CHUNK as u64;
        let off = (self.pos % CHUNK as u64) as usize;
        let k = self.chunk(i)?;
        let data = &self.cache[k].1;
        let n = (data.len() - off).min(out.len()).min((self.real_len - self.pos) as usize);
        out[..n].copy_from_slice(&data[off..off + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Seek for ChunkReader {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        let np = match p {
            SeekFrom::Start(o) => o as i128,
            SeekFrom::Current(d) => self.pos as i128 + d as i128,
            SeekFrom::End(d) => self.real_len as i128 + d as i128,
        };
        if np < 0 || np > u64::MAX as i128 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "seek"));
        }
        self.pos = np as u64;
        Ok(self.pos)
    }
}

#[cfg(test)]
mod kdf_tests {
    //! 3.1.0 #13: size check before the KDF, cancel, one derivation at a time.
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// 3.1.0 #9-A: the AEAD wipes its key when dropped (compile-time check of the trait) and the
    /// poly1305 `zeroize` feature stays enabled in the manifest.
    #[test]
    fn aead_key_and_mac_state_are_wiped_on_drop() {
        fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        wiped_on_drop::<XChaCha20Poly1305>();
        wiped_on_drop::<serpent::Serpent>();
        let toml = include_str!("../Cargo.toml");
        assert!(toml.contains("poly1305 = { version = \"0.8\", default-features = false, features = [\"zeroize\"] }"));
    }

    #[test]
    fn serpent_256_and_v3_interoperate_with_independent_primitives() {
        // libgcrypt 1.10.3 SERPENT256-CTR, Python hmac/sha3_512 HKDF and
        // libsodium crypto_aead_xchacha20poly1305_ietf_encrypt. See docs/11.
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let mut kat = [0u8; 16];
        serpent_ctr(&[0; KEY], 0, &mut kat).unwrap();
        assert_eq!(hex(&kat), "49672ba898d98df95019180445491089");
        let i = 0x1_0203_0405;
        let mut meta = Meta::new("sample", FLAG_ARCHIVE);
        meta.use_serpent();
        meta.padded_len = i * CHUNK as u64 + 35;
        let dc = DataCipher::new(&std::array::from_fn(|n| n as u8), std::array::from_fn(|n| n as u8), &[123; TAG], &meta).unwrap();
        let mut pt: Vec<u8> = (0..35).collect();
        let tag = dc.seal(i, &mut pt).unwrap();
        assert_eq!(hex(&pt) + &hex(&tag), "8631c0beb10783042b430ddfae3f6ebcb3bbb2b76dd95a52dc3e647d0d6e713d7c9c0cbbd7c9e69450164bbc0fa0eb40351785");
        dc.open(i, &mut pt, &tag).unwrap();
        assert_eq!(pt, (0..35).collect::<Vec<u8>>());
    }

    #[test]
    fn serpent_rejects_wrong_suite_index_length_tag_and_body() {
        let mut m = Meta::new("sample", FLAG_ARCHIVE);
        m.padded_len = 2 * CHUNK as u64 + 1;
        let build = |m: &Meta| DataCipher::new(&[11; KEY], [22; PREFIX], &[33; TAG], m).unwrap();
        let v2 = build(&m);
        m.use_serpent();
        let v3 = build(&m);
        let mut ciphertext = vec![42; CHUNK];
        let tag = v3.seal(0, &mut ciphertext).unwrap();
        assert!(v3.seal(2, &mut [0; 2]).is_err());
        assert!(v3.seal(u64::MAX, &mut [0]).is_err());
        for (dc, idx, len, tlen, flip) in [
            (&v2, 0, CHUNK, TAG, 0), (&v3, 1, CHUNK, TAG, 0), (&v3, u64::MAX, CHUNK, TAG, 0),
            (&v3, 0, CHUNK - 1, TAG, 0), (&v3, 0, CHUNK, TAG - 1, 0), (&v3, 0, CHUNK, TAG, 1),
        ] {
            let mut buf = ciphertext[..len].to_vec();
            buf[0] ^= flip;
            assert!(dc.open(idx, &mut buf, &tag[..tlen]).is_err());
            assert!(buf.iter().all(|&b| b == 0));
        }
        let mut last = [7];
        let mut last_tag = v3.seal(2, &mut last).unwrap();
        last_tag[0] ^= 1;
        assert!(v3.open(2, &mut last, &last_tag).is_err());
        assert_eq!(last, [0]);
    }

    fn cred(pim: u32) -> Cred {
        Cred { pw: Zeroizing::new(b"kdf test password words".to_vec()), kf: None, pim }
    }

    fn cancel_after(ms: u64) -> Arc<AtomicBool> {
        let f = Arc::new(AtomicBool::new(false));
        let g = f.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(ms));
            g.store(true, SeqCst);
        });
        f
    }

    #[test]
    fn cancel_returns_before_the_derivation_ends() {
        let salt = [7u8; SALT];
        let t0 = Instant::now();
        kek_with(&cred(4), &salt, &|| false).unwrap();
        let full = t0.elapsed();
        let f = cancel_after(20);
        let t1 = Instant::now();
        let r = kek_with(&cred(4), &salt, &|| f.load(SeqCst));
        let took = t1.elapsed();
        assert_eq!(r.err(), Some(cancelled_msg()));
        assert!(took < Duration::from_millis(400) && took < full, "cancel took {took:?}, a full derivation {full:?}");
        assert!(!kdf_probe::OVERLAP.load(SeqCst), "two derivations ran at once");
    }

    #[test]
    fn next_derivation_waits_for_the_previous_one() {
        let salt = [9u8; SALT];
        let held = KDF_SLOT.acquire(&|| false).unwrap(); // a derivation in progress
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(kek_with(&cred(0), &salt, &|| false).is_ok());
        });
        assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "started while another derivation held the slot");
        // waiting is cancellable too
        let f = cancel_after(20);
        assert_eq!(kek_with(&cred(0), &salt, &|| f.load(SeqCst)).err(), Some(cancelled_msg()));
        drop(held);
        assert_eq!(rx.recv_timeout(Duration::from_secs(60)), Ok(true), "runs once the slot is free");
        // a cancelled derivation keeps the slot until its worker really ended
        let before = kdf_probe::FINISHED.load(SeqCst);
        let f = cancel_after(10);
        let _ = kek_with(&cred(2), &salt, &|| f.load(SeqCst));
        kek_with(&cred(0), &salt, &|| false).unwrap();
        assert!(kdf_probe::FINISHED.load(SeqCst) > before);
        assert!(!kdf_probe::OVERLAP.load(SeqCst), "two derivations ran at once");
    }

    #[test]
    fn files_shorter_than_any_container_are_refused_without_a_derivation() {
        let d = std::env::temp_dir().join(format!("shield_kdf_{}", crate::entropy::rand_hex().unwrap()));
        std::fs::create_dir_all(&d).unwrap();
        for len in [0u64, 1, (HEADER + TAG) as u64, MIN_CONTAINER - 1] {
            let p = d.join(format!("f{len}.shd"));
            std::fs::write(&p, vec![0x5Au8; len as usize]).unwrap();
            // PIM 64 would take minutes: an immediate answer shows no derivation ran
            let t0 = Instant::now();
            let err = read_header(&mut File::open(&p).unwrap(), &cred(MAX_PIM)).err().unwrap();
            assert_eq!(err, bad(), "same message as a wrong password ({len} bytes)");
            assert!(t0.elapsed() < Duration::from_secs(2), "{len} bytes");
        }
        assert_eq!(MIN_CONTAINER, (HEADER + TAG + 32) as u64);
        let _ = std::fs::remove_dir_all(d);
    }
}
