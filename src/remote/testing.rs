//! A server for tests of requests that the server never completes.

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

const CLIENT_PREFACE_LENGTH: usize = 24;
const FRAME_HEADER_LENGTH: usize = 9;
const HEADERS_FRAME: u8 = 1;
/// An HTTP/2 `SETTINGS` frame without settings, which a server must send first.
const EMPTY_SETTINGS: [u8; FRAME_HEADER_LENGTH] = [0, 0, 0, 4, 0, 0, 0, 0, 0];
/// The HPACK encoding of `:status: 200`.
const STATUS_OK: u8 = 0x88;

/// How much of each response a [`StalledServer`] sends.
#[derive(Clone, Copy)]
pub(crate) enum Response {
    /// The server sends nothing.
    Nothing,
    /// The server sends the response headers, and then no message.
    HeadersOnly,
}

/// An HTTP/2 server on the local host that accepts one connection, completes no request, and
/// answers no ping.
pub(crate) struct StalledServer {
    /// The `host:port` of the server.
    pub(crate) address: String,
    /// Receives a value when the first request arrives.
    #[cfg_attr(
        feature = "tui",
        expect(
            dead_code,
            reason = "only a test without the `tui` feature reads the field"
        )
    )]
    pub(crate) request_received: oneshot::Receiver<()>,
}

impl StalledServer {
    /// Starts a server that sends `response` to each request.
    ///
    /// - Preconditions: the caller runs in a tokio runtime.
    /// - Inputs: `response` is the part of each response that the server sends.
    /// - Outputs: the running server.
    /// - Side effects: listens on a free local port, and spawns a task that serves one
    ///   connection until the client closes it. Panics if the server cannot listen.
    pub(crate) async fn start(response: Response) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let (request_tx, request_received) = oneshot::channel();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            serve(stream, response, request_tx).await
        });
        Self {
            address,
            request_received,
        }
    }
}

/// Reads frames from `stream` until the client closes it, and sends `response` to each request.
async fn serve(
    mut stream: TcpStream,
    response: Response,
    request_tx: oneshot::Sender<()>,
) -> std::io::Result<()> {
    let mut request_tx = Some(request_tx);
    stream.write_all(&EMPTY_SETTINGS).await?;
    stream.read_exact(&mut [0; CLIENT_PREFACE_LENGTH]).await?;
    loop {
        let mut header = [0; FRAME_HEADER_LENGTH];
        stream.read_exact(&mut header).await?;
        let [l0, l1, l2, kind, _flags, stream_id @ ..] = header;
        let length = u32::from_be_bytes([0, l0, l1, l2]);
        stream.read_exact(&mut vec![0; length as usize]).await?;

        if kind == HEADERS_FRAME {
            if let Response::HeadersOnly = response {
                const END_HEADERS: u8 = 4;
                let [s0, s1, s2, s3] = stream_id;
                stream
                    .write_all(&[
                        0,
                        0,
                        1,
                        HEADERS_FRAME,
                        END_HEADERS,
                        s0,
                        s1,
                        s2,
                        s3,
                        STATUS_OK,
                    ])
                    .await?;
            }
            if let Some(request_tx) = request_tx.take() {
                // A test that does not wait for the request drops the receiver.
                let _ = request_tx.send(());
            }
        }
    }
}
