//! Bounds-checked little-endian reads over untrusted bytes. Every accessor returns an error
//! with the failing offset instead of panicking.

use super::{DetectError, ErrorKind};

/// A view over an untrusted buffer.
#[derive(Clone, Copy)]
pub struct Bytes<'a> {
    data: &'a [u8],
    /// Absolute offset of `data[0]` in the original file, for error messages.
    base: u64,
}

impl<'a> Bytes<'a> {
    /// Wraps a whole file.
    pub fn new(data: &'a [u8]) -> Self {
        Bytes { data, base: 0 }
    }

    /// Length in bytes.
    pub fn len(&self) -> usize {
        self.data.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Absolute file offset of relative offset `off`.
    pub fn abs(&self, off: usize) -> u64 {
        self.base.saturating_add(off as u64)
    }

    fn err(&self, off: usize, what: &str) -> DetectError {
        DetectError::new(
            ErrorKind::Truncated,
            Some(self.abs(off)),
            format!(
                "{what}: need bytes at offset {} but the input is only {} bytes",
                self.abs(off),
                self.base.saturating_add(self.data.len() as u64)
            ),
        )
    }

    /// Sub-view `[off, off+len)`.
    pub fn slice(&self, off: usize, len: usize, what: &str) -> Result<Bytes<'a>, DetectError> {
        let end = off.checked_add(len).ok_or_else(|| {
            DetectError::new(
                ErrorKind::OutOfBounds,
                Some(self.abs(off)),
                format!("{what}: length overflow"),
            )
        })?;
        let data = self.data.get(off..end).ok_or_else(|| self.err(off, what))?;
        Ok(Bytes {
            data,
            base: self.abs(off),
        })
    }

    /// Raw bytes `[off, off+len)`.
    pub fn raw(&self, off: usize, len: usize, what: &str) -> Result<&'a [u8], DetectError> {
        Ok(self.slice(off, len, what)?.data)
    }

    /// All bytes of this view.
    pub fn all(&self) -> &'a [u8] {
        self.data
    }

    /// One byte.
    pub fn u8(&self, off: usize, what: &str) -> Result<u8, DetectError> {
        self.data
            .get(off)
            .copied()
            .ok_or_else(|| self.err(off, what))
    }

    /// Little-endian u16.
    pub fn u16le(&self, off: usize, what: &str) -> Result<u16, DetectError> {
        let b = self.raw(off, 2, what)?;
        Ok(u16::from_le_bytes([
            b.first().copied().unwrap_or(0),
            b.get(1).copied().unwrap_or(0),
        ]))
    }

    /// Little-endian u32.
    pub fn u32le(&self, off: usize, what: &str) -> Result<u32, DetectError> {
        let b = self.raw(off, 4, what)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(b);
        Ok(u32::from_le_bytes(a))
    }

    /// Big-endian u32.
    pub fn u32be(&self, off: usize, what: &str) -> Result<u32, DetectError> {
        let b = self.raw(off, 4, what)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(b);
        Ok(u32::from_be_bytes(a))
    }
}

/// Standard CRC-32 (IEEE 802.3, reflected, as `zlib.crc32`). A checksum, not cryptography.
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Rounds `x` up to a multiple of `align` (a power of two), or None on overflow.
pub fn round_up(x: usize, align: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    x.checked_add(mask).map(|v| v & !mask)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_matches_zlib_check_value() {
        // The standard CRC-32 check value for "123456789".
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn reads_fail_cleanly_out_of_bounds() {
        let b = Bytes::new(&[1, 2, 3]);
        assert!(b.u32le(0, "x").is_err());
        assert!(b.u8(3, "x").is_err());
        assert!(b.slice(usize::MAX, 2, "x").is_err());
        assert_eq!(b.u16le(1, "x").ok(), Some(0x0302));
    }

    #[test]
    fn round_up_works() {
        assert_eq!(round_up(4176, 4096), Some(8192));
        assert_eq!(round_up(8192, 4096), Some(8192));
        assert_eq!(round_up(usize::MAX, 4096), None);
    }
}
