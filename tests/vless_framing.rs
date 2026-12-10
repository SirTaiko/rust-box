use mvpn_core::vless::{self, Command};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn request_is_authenticated_before_any_destination_is_read() {
    let (mut client, mut server) = tokio::io::duplex(64);
    client.write_all(&[0; 17]).await.unwrap();
    let err = vless::accept(&mut server, &[[1; 16]]).await.err().unwrap();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
}

#[tokio::test]
async fn client_can_send_before_a_fragmented_response_and_half_close() {
    let (transport, mut peer) = tokio::io::duplex(8);
    let server = async {
        let req = vless::accept(&mut peer, &[[1; 16]]).await.unwrap();
        assert_eq!(
            (req.command, req.host.as_str(), req.port),
            (Command::Tcp, "echo.test", 443)
        );
        let mut data = Vec::new();
        peer.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"start");
        peer.write_all(&[0]).await.unwrap();
        tokio::task::yield_now().await;
        peer.write_all(b"\0after EOF").await.unwrap();
        peer.shutdown().await.unwrap();
    };
    let client = async {
        let mut stream = vless::client(transport, &[1; 16], Command::Tcp, "echo.test", 443)
            .await
            .unwrap();
        stream.write_all(b"start").await.unwrap();
        stream.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await.unwrap();
        assert_eq!(bytes, b"after EOF");
    };
    tokio::join!(server, client);
}

#[tokio::test]
async fn udp_preserves_empty_and_large_datagrams_and_rejects_overflow() {
    let (mut a, mut b) = tokio::io::duplex(13);
    let payload = vec![42; u16::MAX as usize];
    let send = async {
        for packet in [&[][..], payload.as_slice()] {
            vless::write_packet(&mut a, packet).await.unwrap();
        }
        let err = vless::write_packet(&mut a, &vec![0; 65536])
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        a.shutdown().await.unwrap();
    };
    let receive = async {
        assert!(vless::read_packet(&mut b).await.unwrap().is_empty());
        assert_eq!(vless::read_packet(&mut b).await.unwrap(), payload);
        assert!(vless::read_packet(&mut b).await.is_err());
    };
    tokio::join!(send, receive);
}

#[tokio::test]
async fn xudp_amount_is_bounded_and_empty_reply_is_preserved() {
    let mut invalid: &[u8] = &[255, 255];
    assert_eq!(
        vless::reality::read_xudp_from(&mut invalid)
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidData
    );
    let mut empty: &[u8] = &[0, 4, 0, 0, 2, 1, 0, 0];
    assert_eq!(
        vless::reality::read_xudp_from(&mut empty).await.unwrap(),
        (None, Vec::new())
    );
}
