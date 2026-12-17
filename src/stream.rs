//! The body of a file: 64 KiB chunks, each one sealed on its own (the STREAM construction).
//!
//! The nonce is the position of the chunk plus a byte that marks the last one. Removing,
//! repeating, swapping or adding chunks, or cutting the file anywhere, makes some chunk fail.

use crate::{
    Error,
    crypto::{Cipher, TAG},
};
use std::io::{ErrorKind, Read, Write};
use zeroize::Zeroizing;

pub(crate) const CHUNK: usize = 64 * 1024;
/// 256 TiB per file, far below the point where AES-GCM starts to lose its margin.
const MAX_CHUNKS: u64 = 1 << 32;

fn nonce(counter: u64, last: bool) -> Result<[u8; 12], Error> {
    if counter >= MAX_CHUNKS {
        return Err(Error::Invalid(
            "the file is too large (the limit is 256 TiB)",
        ));
    }
    let [a, b, c, d, e, f, g, h] = counter.to_be_bytes();
    Ok([0, 0, 0, a, b, c, d, e, f, g, h, u8::from(last)])
}

/// Splits a reader into chunks of `size` bytes, and knows which one is the last.
struct Chunks<R> {
    inner: R,
    size: usize,
    /// One byte read ahead: the only way to know that a full chunk is not the last.
    ahead: Option<u8>,
}

impl<R: Read> Chunks<R> {
    /// Fills `buf` with the next chunk and returns whether it is the last.
    fn next(&mut self, buf: &mut Vec<u8>) -> Result<bool, Error> {
        buf.clear();
        buf.resize(self.size + 1, 0);
        let mut len = 0;
        if let (Some(byte), Some(first)) = (self.ahead.take(), buf.first_mut()) {
            *first = byte;
            len = 1;
        }
        while let Some(free @ [_, ..]) = buf.get_mut(len..) {
            match self.inner.read(free) {
                Ok(0) => break,
                Ok(n) => len += n,
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e.into()),
            }
        }
        buf.truncate(len);
        if len > self.size {
            self.ahead = buf.pop();
        }
        Ok(self.ahead.is_none())
    }
}

pub(crate) fn seal(cipher: &Cipher, from: impl Read, mut to: impl Write) -> Result<(), Error> {
    let mut chunks = Chunks {
        inner: from,
        size: CHUNK,
        ahead: None,
    };
    let mut buf = Zeroizing::new(Vec::with_capacity(CHUNK + TAG));
    let mut counter = 0;
    loop {
        let last = chunks.next(&mut buf)?;
        cipher.seal(nonce(counter, last)?, &mut buf)?;
        to.write_all(&buf)?;
        if last {
            return Ok(to.flush()?);
        }
        counter += 1;
    }
}

/// Writes each chunk only after authenticating it. An error can still arrive halfway, so the
/// caller must discard what was written if this fails.
pub(crate) fn open(cipher: &Cipher, from: impl Read, mut to: impl Write) -> Result<(), Error> {
    let mut chunks = Chunks {
        inner: from,
        size: CHUNK + TAG,
        ahead: None,
    };
    let mut buf = Zeroizing::new(Vec::with_capacity(CHUNK + TAG + 1));
    let mut counter = 0;
    loop {
        let last = chunks.next(&mut buf)?;
        let plain = cipher
            .open(nonce(counter, last)?, &mut buf)
            .ok_or(Error::Tampered)?;
        // Only an empty file has an empty chunk: there must be a single way to write each one.
        if plain.is_empty() && counter > 0 {
            return Err(Error::Tampered);
        }
        to.write_all(plain)?;
        if last {
            return Ok(to.flush()?);
        }
        counter += 1;
    }
}
