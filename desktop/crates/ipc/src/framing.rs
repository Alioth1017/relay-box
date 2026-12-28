//! Length-prefixed UTF-8 JSON framing for privileged helper IPC streams.
//!
//! Wire format: 4-byte big-endian unsigned integer (`u32`) byte length followed
//! immediately by that many UTF-8 JSON bytes. Length `0` and lengths exceeding
//! [`MAX_IPC_FRAME_BYTES`] are rejected **before** allocating any payload buffer.

use std::io::{self, Read, Write};

use serde::de::DeserializeOwned;
use serde::Serialize;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum permitted IPC frame payload size (600 KiB).
pub const MAX_IPC_FRAME_BYTES: usize = 600 * 1024;

/// Errors produced while reading or writing length-prefixed IPC frames.
#[derive(Debug, Error)]
pub enum FramingError {
    #[error("IPC frame length must be greater than zero")]
    EmptyFrame,
    #[error("IPC frame length {len} exceeds maximum {max} bytes")]
    FrameTooLarge { len: usize, max: usize },
    #[error("IPC frame payload is not valid UTF-8: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("IPC JSON codec error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("IPC I/O error: {0}")]
    Io(#[from] io::Error),
}

fn validate_frame_len(len: usize) -> Result<usize, FramingError> {
    if len == 0 {
        return Err(FramingError::EmptyFrame);
    }
    if len > MAX_IPC_FRAME_BYTES {
        return Err(FramingError::FrameTooLarge {
            len,
            max: MAX_IPC_FRAME_BYTES,
        });
    }
    Ok(len)
}

fn validate_outgoing_payload(payload: &[u8]) -> Result<u32, FramingError> {
    let len = validate_frame_len(payload.len())?;
    let _ = std::str::from_utf8(payload)?;
    u32::try_from(len).map_err(|_| FramingError::FrameTooLarge {
        len,
        max: MAX_IPC_FRAME_BYTES,
    })
}

/// Synchronously read one length-prefixed UTF-8 frame.
///
/// Validates the 4-byte BE length header (`1..=MAX_IPC_FRAME_BYTES`) before
/// allocating the payload buffer.
pub fn read_frame_sync<R: Read>(reader: &mut R) -> Result<Vec<u8>, FramingError> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header)?;
    let len = validate_frame_len(u32::from_be_bytes(header) as usize)?;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    let _ = std::str::from_utf8(&buf)?;
    Ok(buf)
}

/// Synchronously write one length-prefixed UTF-8 frame and flush the writer.
pub fn write_frame_sync<W: Write>(writer: &mut W, payload: &[u8]) -> Result<(), FramingError> {
    let len = validate_outgoing_payload(payload)?;
    writer.write_all(&len.to_be_bytes())?;
    writer.write_all(payload)?;
    writer.flush()?;
    Ok(())
}

/// Synchronously serialize `value` as JSON and write it as one framed message.
pub fn write_json_frame_sync<W: Write, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), FramingError> {
    let bytes = serde_json::to_vec(value)?;
    write_frame_sync(writer, &bytes)
}

/// Synchronously read one framed message and deserialize it from JSON.
pub fn read_json_frame_sync<R: Read, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<T, FramingError> {
    let bytes = read_frame_sync(reader)?;
    Ok(serde_json::from_slice(&bytes)?)
}

/// Asynchronously read one length-prefixed UTF-8 frame.
///
/// Validates the 4-byte BE length header (`1..=MAX_IPC_FRAME_BYTES`) before
/// allocating the payload buffer.
pub async fn read_frame<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>, FramingError> {
    let mut header = [0u8; 4];
    reader.read_exact(&mut header).await?;
    let len = validate_frame_len(u32::from_be_bytes(header) as usize)?;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf).await?;
    let _ = std::str::from_utf8(&buf)?;
    Ok(buf)
}

/// Asynchronously write one length-prefixed UTF-8 frame and flush the writer.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<(), FramingError> {
    let len = validate_outgoing_payload(payload)?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Asynchronously serialize `value` as JSON and write it as one framed message.
pub async fn write_json_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<(), FramingError> {
    let bytes = serde_json::to_vec(value)?;
    write_frame(writer, &bytes).await
}

/// Asynchronously read one framed message and deserialize it from JSON.
pub async fn read_json_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<T, FramingError> {
    let bytes = read_frame(reader).await?;
    Ok(serde_json::from_slice(&bytes)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HelperRequest, HelperResponse};
    use std::io::Cursor;

    #[test]
    fn sync_frame_roundtrip_and_header_format() {
        let payload = br#"{"op":"get_status"}"#;
        let mut wire = Vec::new();
        write_frame_sync(&mut wire, payload).expect("write frame");

        assert_eq!(&wire[..4], &(payload.len() as u32).to_be_bytes());
        assert_eq!(&wire[4..], payload);

        let mut cursor = Cursor::new(wire);
        let decoded = read_frame_sync(&mut cursor).expect("read frame");
        assert_eq!(decoded, payload);
    }

    #[test]
    fn sync_rejects_zero_and_oversized_before_alloc() {
        // Zero-length frame header
        let mut zero = Cursor::new(0u32.to_be_bytes());
        assert!(matches!(
            read_frame_sync(&mut zero),
            Err(FramingError::EmptyFrame)
        ));

        // Frame claiming 1 byte above MAX_IPC_FRAME_BYTES with NO body bytes
        let over = (MAX_IPC_FRAME_BYTES as u32) + 1;
        let mut over_cursor = Cursor::new(over.to_be_bytes());
        assert!(matches!(
            read_frame_sync(&mut over_cursor),
            Err(FramingError::FrameTooLarge { len, max })
                if len == MAX_IPC_FRAME_BYTES + 1 && max == MAX_IPC_FRAME_BYTES
        ));

        // Huge u32::MAX frame header must fail immediately without OOM
        let mut huge = Cursor::new(u32::MAX.to_be_bytes());
        assert!(matches!(
            read_frame_sync(&mut huge),
            Err(FramingError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn sync_rejects_invalid_utf8_and_outgoing_violations() {
        let mut bad_utf8 = Vec::new();
        bad_utf8.extend_from_slice(&2u32.to_be_bytes());
        bad_utf8.extend_from_slice(&[0xff, 0xfe]);
        assert!(matches!(
            read_frame_sync(&mut Cursor::new(bad_utf8)),
            Err(FramingError::InvalidUtf8(_))
        ));

        let mut sink = Vec::new();
        assert!(matches!(
            write_frame_sync(&mut sink, b""),
            Err(FramingError::EmptyFrame)
        ));
        let oversized = vec![b'a'; MAX_IPC_FRAME_BYTES + 1];
        assert!(matches!(
            write_frame_sync(&mut sink, &oversized),
            Err(FramingError::FrameTooLarge { .. })
        ));
        assert!(matches!(
            write_frame_sync(&mut sink, &[0xff, 0xfe]),
            Err(FramingError::InvalidUtf8(_))
        ));
        assert!(sink.is_empty());
    }

    #[test]
    fn sync_json_roundtrip_multiple_messages() {
        let mut wire = Vec::new();
        let req = HelperRequest::StartTun {
            config_json: "{\"inbounds\":[]}".to_string(),
        };
        let resp = HelperResponse::Error {
            code: "denied".to_string(),
            message: "peer rejected".to_string(),
        };
        write_json_frame_sync(&mut wire, &req).expect("write req");
        write_json_frame_sync(&mut wire, &resp).expect("write resp");

        let mut cursor = Cursor::new(wire);
        let decoded_req: HelperRequest = read_json_frame_sync(&mut cursor).expect("read req");
        let decoded_resp: HelperResponse = read_json_frame_sync(&mut cursor).expect("read resp");
        assert_eq!(decoded_req, req);
        assert_eq!(decoded_resp, resp);
    }

    #[tokio::test]
    async fn async_frame_and_json_roundtrip_via_duplex() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let req = HelperRequest::GetCapabilities;
        let write_task = tokio::spawn(async move {
            write_json_frame(&mut client, &req).await.expect("write");
        });

        let decoded: HelperRequest = read_json_frame(&mut server).await.expect("read");
        write_task.await.expect("join");
        assert_eq!(decoded, HelperRequest::GetCapabilities);
    }

    #[tokio::test]
    async fn async_rejects_oversized_header_without_allocating() {
        let (mut client, mut server) = tokio::io::duplex(16);
        client
            .write_all(&u32::MAX.to_be_bytes())
            .await
            .expect("write header");
        drop(client);

        let err = read_frame(&mut server).await.expect_err("must reject");
        assert!(matches!(err, FramingError::FrameTooLarge { .. }));
    }

    #[tokio::test]
    async fn async_rejects_truncated_body() {
        let (mut client, mut server) = tokio::io::duplex(32);
        client
            .write_all(&10u32.to_be_bytes())
            .await
            .expect("write header");
        client.write_all(b"abc").await.expect("write partial");
        drop(client);

        let err = read_frame(&mut server).await.expect_err("must fail EOF");
        assert!(matches!(
            err,
            FramingError::Io(ref e) if e.kind() == io::ErrorKind::UnexpectedEof
        ));
    }
}
