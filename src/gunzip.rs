//! Streaming gunzip straight into the scrape body buffer.
//!
//! reqwest's own gzip support hands out the decoded body in 4 KiB pieces. That
//! restarts the decoder hundreds of times for a large body, each time saving
//! its 32 KiB window, and copies every piece once more into the body buffer.

use flate2::{
    Decompress,
    FlushDecompress,
    Status,
};

/// zlib's largest window, which every gzip stream can be decoded with.
const WINDOW_BITS: u8 = 15;

/// Smallest amount by which a full output buffer grows.
const MIN_GROWTH: usize = 32 * 1024;

#[derive(Debug, thiserror::Error)]
pub(crate) enum GunzipError {
    #[error("invalid gzip body: {0}")]
    Corrupt(#[from] flate2::DecompressError),
    #[error("gzip body is truncated")]
    Truncated,
    #[error("response body exceeds body_size_limit of {0} bytes")]
    LimitReached(u64),
}

/// Decodes one gzip body that arrives in chunks. Like Go's `gzip.Reader`, which
/// Prometheus uses, it accepts several concatenated members and verifies the
/// checksum and length of each.
pub(crate) struct Gunzip {
    member: Decompress,
    /// `member` has seen its trailer.
    finished: bool,
    /// Fail once the output reaches this many bytes; `0` disables the limit.
    limit: u64,
}

impl Gunzip {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            member: Decompress::new_gzip(WINDOW_BITS),
            finished: false,
            limit,
        }
    }

    /// Decode `input` and append the result to `output`.
    pub(crate) fn push(
        &mut self,
        mut input: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), GunzipError> {
        while !input.is_empty() {
            if self.finished {
                self.member = Decompress::new_gzip(WINDOW_BITS);
                self.finished = false;
            }
            loop {
                if output.len() == output.capacity() {
                    output.reserve(self.growth(output.len()));
                }
                let consumed_before = self.member.total_in();
                let status = self
                    .member
                    .decompress_vec(input, output, FlushDecompress::None)?;
                let consumed = self.member.total_in() - consumed_before;
                input = &input[usize::try_from(consumed).unwrap_or(usize::MAX)..];

                if self.limit > 0 && output.len() as u64 >= self.limit {
                    return Err(GunzipError::LimitReached(self.limit));
                }
                if status == Status::StreamEnd {
                    self.finished = true;
                    break;
                }
                // The decoder stops early only when the output is full. With
                // room left it has taken all input and written all it can.
                if output.len() < output.capacity() {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Check that the body ended where a gzip member ends.
    pub(crate) fn finish(&self) -> Result<(), GunzipError> {
        if self.finished {
            Ok(())
        } else {
            Err(GunzipError::Truncated)
        }
    }

    /// Double the buffer, but do not grow far past the limit.
    fn growth(&self, len: usize) -> usize {
        let growth = len.max(MIN_GROWTH);
        if self.limit == 0 {
            return growth;
        }
        let left = self.limit.saturating_sub(len as u64).max(1);
        growth.min(usize::try_from(left).unwrap_or(usize::MAX))
    }
}

/// Decode a whole gzip body handed over in pieces of `chunk` bytes, as the
/// scraper does with a response. `None` if it is corrupt, truncated or reaches
/// `limit`. For the fuzz target.
#[must_use]
pub fn gunzip_chunked(data: &[u8], chunk: usize, limit: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut gunzip = Gunzip::new(limit);
    for part in data.chunks(chunk.max(1)) {
        gunzip.push(part, &mut out).ok()?;
    }
    gunzip.finish().ok()?;
    Some(out)
}

/// Compress `data` as an exporter would, for tests and PGO training.
pub(crate) fn gzip(data: &[u8]) -> std::io::Result<Vec<u8>> {
    use std::io::Write as _;
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data)?;
    encoder.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(
        data: &[u8],
        chunk: usize,
        capacity: usize,
        limit: u64,
    ) -> Result<Vec<u8>, GunzipError> {
        let mut out = Vec::with_capacity(capacity);
        let mut gunzip = Gunzip::new(limit);
        for part in data.chunks(chunk) {
            gunzip.push(part, &mut out)?;
        }
        gunzip.finish()?;
        Ok(out)
    }

    fn sample() -> Vec<u8> {
        (0..20_000)
            .flat_map(|i| format!("metric_{}{{a=\"{}\"}} {i}\n", i % 7, i * 31).into_bytes())
            .collect()
    }

    #[test]
    fn decodes_for_any_chunk_size_and_buffer_capacity() {
        let plain = sample();
        let zipped = gzip(&plain).expect("gzip");
        for chunk in [1, 7, 4096, zipped.len()] {
            for capacity in [0, 1000, plain.len(), plain.len() + 1, plain.len() * 2] {
                let out = decode(&zipped, chunk, capacity, 0).expect("valid gzip");
                assert!(out == plain, "chunk {chunk}, capacity {capacity}");
            }
        }
    }

    #[test]
    fn decodes_concatenated_members_and_an_empty_one() {
        let mut zipped = gzip(b"a 1\n").expect("gzip");
        zipped.extend(gzip(b"").expect("gzip"));
        zipped.extend(gzip(b"b 2\n").expect("gzip"));
        for chunk in [1, 5, zipped.len()] {
            assert_eq!(
                decode(&zipped, chunk, 0, 0).expect("valid"),
                b"a 1\nb 2\n",
                "chunk {chunk}"
            );
        }
    }

    #[test]
    fn rejects_truncated_corrupt_and_trailing_data() {
        let zipped = gzip(&sample()).expect("gzip");
        for len in [0, 5, zipped.len() / 2, zipped.len() - 1] {
            assert!(
                matches!(
                    decode(&zipped[..len], 4096, 0, 0),
                    Err(GunzipError::Truncated)
                ),
                "len {len}"
            );
        }
        // The first byte of the trailer's checksum.
        let mut corrupt = zipped.clone();
        let crc = corrupt.len() - 8;
        corrupt[crc] ^= 1;
        assert!(matches!(
            decode(&corrupt, 4096, 0, 0),
            Err(GunzipError::Corrupt(_))
        ));
        let mut trailing = zipped;
        trailing.extend(b"not gzip");
        assert!(matches!(
            decode(&trailing, 4096, 0, 0),
            Err(GunzipError::Corrupt(_))
        ));
    }

    #[test]
    fn stops_at_the_limit_without_buffering_the_rest() {
        // 64 MiB of zeros in about 64 KiB.
        let bomb = gzip(&vec![0u8; 64 << 20]).expect("gzip");
        let mut out = Vec::new();
        let err = Gunzip::new(100_000)
            .push(&bomb, &mut out)
            .expect_err("over the limit");
        assert!(matches!(err, GunzipError::LimitReached(100_000)));
        assert!(out.capacity() < 300_000, "{}", out.capacity());

        // Like Prometheus, a body of exactly the limit already fails.
        let zipped = gzip(b"m 1\n").expect("gzip");
        assert!(decode(&zipped, 4096, 64, 4).is_err());
        assert!(decode(&zipped, 4096, 64, 5).is_ok());
    }
}
