//! Newline-delimited frames with a hard size bound. One compact JSON object per LF-terminated line.

use std::io::{self, BufRead, Write};

/// Maximum encoded IPC frame, excluding the LF.
pub const MAX_FRAME_BYTES: usize = 1_048_576;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame exceeds {limit} bytes")]
    TooLarge { limit: usize },
    #[error("connection closed in the middle of a frame")]
    Truncated,
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Read one frame (without its LF). `Ok(None)` is a clean end of stream between frames. A frame
/// longer than `limit` fails with [`FrameError::TooLarge`] without buffering the excess; the caller
/// must close the connection afterwards.
pub fn read_frame(reader: &mut impl BufRead, limit: usize) -> Result<Option<Vec<u8>>, FrameError> {
    read_frame_cancellable(reader, limit, || false)
}

/// Like [`read_frame`], but stops immediately with [`io::ErrorKind::Interrupted`] if `is_cancelled`
/// returns `true` when `fill_buf` is interrupted (e.g. SIGINT without `SA_RESTART`) or before
/// each read iteration.
pub fn read_frame_cancellable(
    reader: &mut impl BufRead,
    limit: usize,
    mut is_cancelled: impl FnMut() -> bool,
) -> Result<Option<Vec<u8>>, FrameError> {
    let mut frame = Vec::new();
    loop {
        if is_cancelled() {
            return Err(FrameError::Io(io::Error::new(
                io::ErrorKind::Interrupted,
                "cancelled",
            )));
        }
        let available = match reader.fill_buf() {
            Ok(buf) => buf,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                if is_cancelled() {
                    return Err(FrameError::Io(e));
                }
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        if available.is_empty() {
            return if frame.is_empty() {
                Ok(None)
            } else {
                Err(FrameError::Truncated)
            };
        }
        match available.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                if frame.len() + pos > limit {
                    return Err(FrameError::TooLarge { limit });
                }
                frame.extend_from_slice(&available[..pos]);
                reader.consume(pos + 1);
                return Ok(Some(frame));
            }
            None => {
                let n = available.len();
                if frame.len() + n > limit {
                    return Err(FrameError::TooLarge { limit });
                }
                frame.extend_from_slice(available);
                reader.consume(n);
            }
        }
    }
}

/// Write one frame: the bytes (which must not contain LF) followed by LF, then flush.
pub fn write_frame(writer: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    debug_assert!(!bytes.contains(&b'\n'));
    writer.write_all(bytes)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufReader, Cursor, Read};

    /// A reader that hands out at most `step` bytes per read, to exercise partial frames.
    struct Trickle {
        data: Vec<u8>,
        pos: usize,
        step: usize,
    }

    impl Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = self.step.min(buf.len()).min(self.data.len() - self.pos);
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }
    }

    #[test]
    fn reads_several_frames_from_one_buffer_and_partial_reads() {
        let mut r = BufReader::new(Cursor::new(b"{\"a\":1}\n{\"b\":2}\n".to_vec()));
        assert_eq!(read_frame(&mut r, 64).unwrap().unwrap(), b"{\"a\":1}");
        assert_eq!(read_frame(&mut r, 64).unwrap().unwrap(), b"{\"b\":2}");
        assert!(read_frame(&mut r, 64).unwrap().is_none());

        let mut r = BufReader::new(Trickle {
            data: b"hello world\nnext\n".to_vec(),
            pos: 0,
            step: 3,
        });
        assert_eq!(read_frame(&mut r, 64).unwrap().unwrap(), b"hello world");
        assert_eq!(read_frame(&mut r, 64).unwrap().unwrap(), b"next");
    }

    #[test]
    fn oversized_and_truncated_frames_fail() {
        let mut r = BufReader::new(Cursor::new(vec![b'x'; 100]));
        assert!(matches!(
            read_frame(&mut r, 10),
            Err(FrameError::TooLarge { limit: 10 })
        ));
        let mut r = BufReader::new(Cursor::new(b"0123456789\n".to_vec()));
        assert_eq!(read_frame(&mut r, 10).unwrap().unwrap(), b"0123456789");
        let mut r = BufReader::new(Cursor::new(b"partial".to_vec()));
        assert!(matches!(read_frame(&mut r, 64), Err(FrameError::Truncated)));
    }
}
