use crate::{Code, Result};
use interprocess::os::windows::{
    named_pipe::{
        PipeListenerOptions,
        pipe_mode::Bytes,
        tokio::{PipeListener, PipeStream},
    },
    security_descriptor::SecurityDescriptor,
};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::windows::named_pipe::{ClientOptions, NamedPipeClient},
};
use widestring::u16cstr;

#[derive(Clone, Debug)]
pub struct Endpoint(String);
impl Endpoint {
    /// Accept a basename, never a UNC path or caller-selected host.
    pub fn new(name: &str) -> Result<Self> {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        {
            return Err(Code::IpcUnsafeEndpoint);
        }
        Ok(Self(format!(r"\\.\pipe\svalinn-{name}")))
    }
    pub async fn connect(&self) -> Result<NamedPipeClient> {
        // Tokio sets SECURITY_IDENTIFICATION rather than allowing impersonation.
        // ERROR_PIPE_BUSY means no connection was made: no decision bytes were sent.
        // Never retry a frame write or a missing response.
        const ERROR_PIPE_BUSY: i32 = 231;
        tokio::time::timeout(crate::IO_TIMEOUT, async {
            loop {
                match ClientOptions::new().open(&self.0) {
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                    }
                    result => return result.map_err(Into::into),
                }
            }
        })
        .await
        .map_err(|_| Code::IpcTimeout)?
    }
}
pub struct Listener(PipeListener<Bytes, Bytes>);
impl Listener {
    pub fn bind(endpoint: &Endpoint) -> Result<Self> {
        // Protected DACL: only the object owner may access this per-user pipe.
        // interprocess claims the first instance exclusively and keeps one live.
        let sd = SecurityDescriptor::deserialize(u16cstr!("D:P(A;;GA;;;OW)"))?;
        Ok(Self(
            PipeListenerOptions::new()
                .path(endpoint.0.as_str())
                .accept_remote(false)
                .security_descriptor(Some(sd))
                .create_tokio_duplex::<Bytes>()?,
        ))
    }
    pub(crate) async fn accept(&self) -> Result<ServerStream> {
        Ok(ServerStream(self.0.accept().await?))
    }
}
// The protocol has its own bounded receipt, so no blocking FlushFileBuffers
// worker should be retained on cancellation or when a peer stops reading.
pub(crate) struct ServerStream(PipeStream<Bytes, Bytes>);
impl Drop for ServerStream {
    fn drop(&mut self) {
        self.0.assume_flushed();
    }
}
impl AsyncRead for ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
