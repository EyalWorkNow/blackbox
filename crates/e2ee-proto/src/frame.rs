//! Plaintext framing inside one Noise transport message.
//!
//! `[type: u8][body]`. The Noise message boundary gives the length, the Noise nonce gives
//! ordering and replay rejection, and the AEAD covers the whole frame.
//! Limits are checked before encryption and again after decryption.

use crate::{AEAD_TAG, E2eeError, NOISE_MAX_MSG, Result};

pub const MAX_FRAME_PLAINTEXT: usize = NOISE_MAX_MSG - AEAD_TAG;
pub const MAX_TERMINAL_BYTES: usize = 16 * 1024;
pub const MAX_CONTROL_BYTES: usize = 4 * 1024;
pub const MAX_CHUNK_BYTES: usize = 32 * 1024;
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_SCREENSHOT_BYTES: u64 = 16 * 1024 * 1024;

pub const T_TERMINAL: u8 = 0x01;
pub const T_CONTROL: u8 = 0x02;
pub const T_FILE_START: u8 = 0x10;
pub const T_FILE_CHUNK: u8 = 0x11;
pub const T_FILE_END: u8 = 0x12;
pub const T_REKEY: u8 = 0x7E;
pub const T_CLOSE: u8 = 0x7F;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    File = 0,
    Screenshot = 1,
}

impl FileKind {
    pub fn limit(self) -> u64 {
        match self {
            FileKind::File => MAX_FILE_BYTES,
            FileKind::Screenshot => MAX_SCREENSHOT_BYTES,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Terminal(Vec<u8>),
    Control(Vec<u8>),
    FileStart {
        file_id: [u8; 16],
        kind: FileKind,
        total_len: u64,
    },
    FileChunk {
        file_id: [u8; 16],
        index: u32,
        data: Vec<u8>,
    },
    FileEnd {
        file_id: [u8; 16],
    },
    Rekey,
    Close,
}

fn check(len: usize, max: usize) -> Result<()> {
    if len > max {
        Err(E2eeError::FrameTooLarge { len, max })
    } else {
        Ok(())
    }
}

impl Frame {
    pub fn type_byte(&self) -> u8 {
        match self {
            Frame::Terminal(_) => T_TERMINAL,
            Frame::Control(_) => T_CONTROL,
            Frame::FileStart { .. } => T_FILE_START,
            Frame::FileChunk { .. } => T_FILE_CHUNK,
            Frame::FileEnd { .. } => T_FILE_END,
            Frame::Rekey => T_REKEY,
            Frame::Close => T_CLOSE,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut v = vec![self.type_byte()];
        match self {
            Frame::Terminal(d) => {
                check(d.len(), MAX_TERMINAL_BYTES)?;
                v.extend_from_slice(d)
            }
            Frame::Control(d) => {
                check(d.len(), MAX_CONTROL_BYTES)?;
                v.extend_from_slice(d)
            }
            Frame::FileStart {
                file_id,
                kind,
                total_len,
            } => {
                if *total_len > kind.limit() {
                    return Err(E2eeError::FrameTooLarge {
                        len: *total_len as usize,
                        max: kind.limit() as usize,
                    });
                }
                v.extend_from_slice(file_id);
                v.push(*kind as u8);
                v.extend_from_slice(&total_len.to_be_bytes());
            }
            Frame::FileChunk { file_id, index, data } => {
                check(data.len(), MAX_CHUNK_BYTES)?;
                v.extend_from_slice(file_id);
                v.extend_from_slice(&index.to_be_bytes());
                v.extend_from_slice(data);
            }
            Frame::FileEnd { file_id } => v.extend_from_slice(file_id),
            Frame::Rekey | Frame::Close => {}
        }
        check(v.len(), MAX_FRAME_PLAINTEXT)?;
        Ok(v)
    }

    pub fn decode(b: &[u8]) -> Result<Frame> {
        check(b.len(), MAX_FRAME_PLAINTEXT)?;
        let (&t, body) = b.split_first().ok_or(E2eeError::FrameMalformed("empty"))?;
        let id = |body: &[u8]| -> Result<[u8; 16]> {
            body.get(..16)
                .and_then(|s| s.try_into().ok())
                .ok_or(E2eeError::FrameMalformed("file id"))
        };
        Ok(match t {
            T_TERMINAL => {
                check(body.len(), MAX_TERMINAL_BYTES)?;
                Frame::Terminal(body.to_vec())
            }
            T_CONTROL => {
                check(body.len(), MAX_CONTROL_BYTES)?;
                Frame::Control(body.to_vec())
            }
            T_FILE_START => {
                if body.len() != 25 {
                    return Err(E2eeError::FrameMalformed("file start length"));
                }
                let kind = match body[16] {
                    0 => FileKind::File,
                    1 => FileKind::Screenshot,
                    _ => return Err(E2eeError::FrameMalformed("file kind")),
                };
                let total_len = u64::from_be_bytes(body[17..25].try_into().unwrap());
                if total_len > kind.limit() {
                    return Err(E2eeError::FrameTooLarge {
                        len: total_len as usize,
                        max: kind.limit() as usize,
                    });
                }
                Frame::FileStart {
                    file_id: id(body)?,
                    kind,
                    total_len,
                }
            }
            T_FILE_CHUNK => {
                if body.len() < 20 {
                    return Err(E2eeError::FrameMalformed("file chunk length"));
                }
                check(body.len() - 20, MAX_CHUNK_BYTES)?;
                Frame::FileChunk {
                    file_id: id(body)?,
                    index: u32::from_be_bytes(body[16..20].try_into().unwrap()),
                    data: body[20..].to_vec(),
                }
            }
            T_FILE_END => {
                if body.len() != 16 {
                    return Err(E2eeError::FrameMalformed("file end length"));
                }
                Frame::FileEnd { file_id: id(body)? }
            }
            T_REKEY if body.is_empty() => Frame::Rekey,
            T_CLOSE if body.is_empty() => Frame::Close,
            _ => return Err(E2eeError::FrameMalformed("unknown type or trailing bytes")),
        })
    }
}

/// Split a file or screenshot into frames.
pub fn file_frames(kind: FileKind, data: &[u8]) -> Result<Vec<Frame>> {
    if data.len() as u64 > kind.limit() {
        return Err(E2eeError::FrameTooLarge {
            len: data.len(),
            max: kind.limit() as usize,
        });
    }
    let file_id = crate::random();
    let mut v = vec![Frame::FileStart {
        file_id,
        kind,
        total_len: data.len() as u64,
    }];
    for (i, c) in data.chunks(MAX_CHUNK_BYTES).enumerate() {
        v.push(Frame::FileChunk {
            file_id,
            index: i as u32,
            data: c.to_vec(),
        });
    }
    v.push(Frame::FileEnd { file_id });
    Ok(v)
}

/// Reassembles one file at a time; rejects out-of-order chunks, id mismatches, and any
/// total that differs from the declared length.
/// (file id, kind, declared length, next chunk index, bytes so far)
type InProgress = ([u8; 16], FileKind, u64, u32, Vec<u8>);

#[derive(Default)]
pub struct FileReceiver {
    current: Option<InProgress>,
}

impl FileReceiver {
    /// Returns `Some((kind, bytes))` when a file completes.
    pub fn accept(&mut self, f: Frame) -> Result<Option<(FileKind, Vec<u8>)>> {
        match f {
            Frame::FileStart {
                file_id,
                kind,
                total_len,
            } => {
                if self.current.is_some() {
                    return Err(E2eeError::Protocol("file already in progress"));
                }
                self.current = Some((file_id, kind, total_len, 0, Vec::new()));
                Ok(None)
            }
            Frame::FileChunk { file_id, index, data } => {
                let (id, _, total, next, buf) = self
                    .current
                    .as_mut()
                    .ok_or(E2eeError::Protocol("chunk without start"))?;
                if *id != file_id || index != *next {
                    return Err(E2eeError::Protocol("chunk id or index out of order"));
                }
                if buf.len() as u64 + data.len() as u64 > *total {
                    return Err(E2eeError::FrameTooLarge {
                        len: buf.len() + data.len(),
                        max: *total as usize,
                    });
                }
                buf.extend_from_slice(&data);
                *next += 1;
                Ok(None)
            }
            Frame::FileEnd { file_id } => {
                let (id, kind, total, _, buf) = self.current.take().ok_or(E2eeError::Protocol("end without start"))?;
                if id != file_id || buf.len() as u64 != total {
                    return Err(E2eeError::Protocol("file id or length mismatch at end"));
                }
                Ok(Some((kind, buf)))
            }
            _ => Err(E2eeError::Protocol("not a file frame")),
        }
    }
}
