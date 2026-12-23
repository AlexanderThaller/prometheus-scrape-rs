#![no_main]

//! The streaming decoder must agree with flate2's own multi-member reader for
//! any split of the body, and must never pass the size limit.

use std::io::{
    Read as _,
    Write as _,
};

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use prometheus_scrape_rs::gunzip::gunzip_chunked;

#[derive(Arbitrary, Debug)]
struct Input {
    members: Vec<Vec<u8>>,
    /// Bytes to overwrite in the compressed body.
    damage: Vec<(u16, u8)>,
    keep: Option<u16>,
    tail: Vec<u8>,
    chunk: u8,
    limit: u16,
}

fuzz_target!(|input: Input| {
    let mut body = Vec::new();
    for member in &input.members {
        let mut encoder = flate2::write::GzEncoder::new(&mut body, flate2::Compression::fast());
        encoder.write_all(member).expect("writing to memory");
        encoder.finish().expect("writing to memory");
    }
    for &(at, byte) in &input.damage {
        if let Some(slot) = body.get_mut(usize::from(at)) {
            *slot = byte;
        }
    }
    if let Some(keep) = input.keep {
        body.truncate(usize::from(keep));
    }
    body.extend(&input.tail);
    // An empty body is no gzip stream; the readers differ on that.
    if body.is_empty() {
        return;
    }

    let mut plain = Vec::new();
    let reference = flate2::bufread::MultiGzDecoder::new(body.as_slice())
        .read_to_end(&mut plain)
        .is_ok();
    let chunk = usize::from(input.chunk) + 1;
    let decoded = gunzip_chunked(&body, chunk, 0);
    assert_eq!(decoded.is_some(), reference);
    if let Some(decoded) = decoded {
        assert_eq!(decoded, plain);
        let limit = u64::from(input.limit) + 1;
        let limited = gunzip_chunked(&body, chunk, limit);
        assert_eq!(limited.is_some(), (plain.len() as u64) < limit);
    }
});
