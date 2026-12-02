use crate::{
    Code, Command, Endpoint, Listener, Reply, Result,
    protocol::{Outgoing, Response, decode},
};
use std::{future::Future, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);
const RECEIVED: u8 = 0x06;

async fn deadline<T>(f: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::time::timeout(IO_TIMEOUT, f)
        .await
        .map_err(|_| Code::IpcTimeout)?
}
async fn read_frame(s: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    deadline(async {
        let len = s.read_u32().await? as usize;
        if len > MAX_MESSAGE_BYTES {
            return Err(Code::IpcMessageTooLarge);
        }
        let mut buf = vec![0; len];
        s.read_exact(&mut buf).await?;
        Ok(buf)
    })
    .await
}
async fn write_frame(s: &mut (impl AsyncWrite + Unpin), bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(Code::IpcMessageTooLarge);
    }
    deadline(async {
        s.write_u32(bytes.len() as u32).await?;
        s.write_all(bytes).await?;
        Ok(())
    })
    .await
}
/// Handles exactly one client and one request. Authorization and application
/// decisions belong to the supplied handler; invalid input never reaches it.
pub async fn serve_one(
    listener: &Listener,
    handle: impl FnOnce(&Command) -> Result<Reply>,
) -> Result<()> {
    let mut stream = listener.accept().await?;
    let packet = read_frame(&mut stream).await;
    let response = match packet {
        Ok(bytes) => match decode(&bytes) {
            Ok((id, cmd)) => match handle(&cmd) {
                Ok(reply) if cmd.accepts(&reply) => Response::Ok {
                    jsonrpc: "2.0".into(),
                    id,
                    result: reply,
                },
                Ok(_) => Response::error(Some(id), Code::IpcInvalidResponse),
                Err(code) => Response::error(Some(id), code),
            },
            Err((id, c)) => Response::error(id, c),
        },
        Err(c @ (Code::IpcMessageTooLarge | Code::IpcTimeout)) => Response::error(None, c),
        Err(c) => return Err(c),
    };
    let bytes = serde_json::to_vec(&response).map_err(|_| Code::IpcInvalidResponse)?;
    write_frame(&mut stream, &bytes).await?;
    // Prevent premature disconnect on Windows; never flush a named pipe waiting
    // indefinitely for the peer. Cancellation/drop always closes the stream.
    deadline(async {
        if stream.read_u8().await? == RECEIVED {
            Ok(())
        } else {
            Err(Code::IpcInvalidResponse)
        }
    })
    .await
}
/// No retries after sending: a missing reply is not proof that nothing happened.
pub async fn call(endpoint: &Endpoint, id: u64, cmd: &Command) -> Result<Reply> {
    if !cmd.valid() {
        return Err(Code::IpcInvalidParams);
    }
    let bytes = serde_json::to_vec(&Outgoing {
        jsonrpc: "2.0",
        id,
        command: cmd,
    })
    .map_err(|_| Code::IpcInvalidParams)?;
    let mut s = deadline(endpoint.connect()).await?;
    write_frame(&mut s, &bytes).await?;
    let bytes = read_frame(&mut s).await?;
    deadline(async {
        s.write_u8(RECEIVED).await?;
        Ok(())
    })
    .await?;
    if !bytes.trim_ascii_start().starts_with(b"{") {
        return Err(Code::IpcInvalidResponse);
    }
    match serde_json::from_slice::<Response>(&bytes).map_err(|_| Code::IpcInvalidResponse)? {
        Response::Ok {
            jsonrpc,
            id: rid,
            result,
        } if jsonrpc == "2.0" && rid == id && cmd.accepts(&result) => Ok(result),
        Response::Err {
            jsonrpc,
            id: rid,
            error,
        } if jsonrpc == "2.0"
            && (rid == Some(id)
                || (rid.is_none()
                    && matches!(
                        error.data,
                        Code::IpcMessageTooLarge
                            | Code::IpcTimeout
                            | Code::IpcMalformedJson
                            | Code::IpcInvalidRequest
                    )))
            && error.code == error.data.number()
            && error.message == error.data.message() =>
        {
            Err(error.data)
        }
        _ => Err(Code::IpcInvalidResponse),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn bounded_write_times_out_when_peer_does_not_drain() {
        let (mut tx, _rx) = tokio::io::duplex(16);
        assert_eq!(write_frame(&mut tx, &[0; 64]).await, Err(Code::IpcTimeout));
    }
    #[tokio::test]
    async fn receive_limit_applies_to_responses_too() {
        let (mut tx, mut rx) = tokio::io::duplex(16);
        tx.write_u32(u32::MAX).await.unwrap();
        assert_eq!(read_frame(&mut rx).await, Err(Code::IpcMessageTooLarge));
    }
}
