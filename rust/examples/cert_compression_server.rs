use std::io::{Read, Write};
use std::net::TcpListener;

use btls::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, SslAcceptor, SslFiletype, SslMethod, SslVersion,
};

struct BrotliCertificateCompression;

impl CertificateCompressor for BrotliCertificateCompression {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = true;
    const CAN_DECOMPRESS: bool = true;

    fn compress<W>(&self, input: &[u8], output: &mut W) -> std::io::Result<()>
    where
        W: Write,
    {
        let mut compressed = Vec::new();
        {
            let mut writer = brotli::CompressorWriter::new(&mut compressed, 4096, 5, 22);
            writer.write_all(input)?;
        }
        eprintln!("certificate-compressed brotli input={} output={}", input.len(), compressed.len());
        output.write_all(&compressed)
    }

    fn decompress<W>(&self, input: &[u8], output: &mut W) -> std::io::Result<()>
    where
        W: Write,
    {
        let mut reader = brotli::Decompressor::new(input, 4096);
        let mut plain = Vec::new();
        reader.read_to_end(&mut plain)?;
        output.write_all(&plain)
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cert_dir = std::env::args().nth(1).expect("usage: cert_compression_server CERT_DIR");
    let listener = TcpListener::bind("127.0.0.1:0")?;
    println!("listening {}", listener.local_addr()?.port());
    std::io::stdout().flush()?;

    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    acceptor.set_private_key_file(format!("{cert_dir}/self-signed.key"), SslFiletype::PEM)?;
    acceptor.set_certificate_chain_file(format!("{cert_dir}/self-signed.crt"))?;
    acceptor.set_alpn_protos(b"\x08http/1.1")?;
    acceptor.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    acceptor.add_certificate_compression_algorithm(BrotliCertificateCompression)?;
    let acceptor = acceptor.build();

    for stream in listener.incoming() {
        let stream = stream?;
        let context = acceptor.context().to_owned();
        std::thread::spawn(move || {
            let Ok(ssl) = btls::ssl::Ssl::new(&context) else { return };
            let mut tls = match ssl.accept(stream) {
                Ok(tls) => tls,
                Err(error) => {
                    eprintln!("accept-error {error}");
                    return;
                }
            };
            let mut request = Vec::new();
            let mut buf = [0u8; 4096];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") && request.len() < 65536 {
                match tls.read(&mut buf) {
                    Ok(0) => return,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                    Err(_) => return,
                }
            }
            let body = b"cert compression positive control\n";
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = tls.write_all(response.as_bytes());
            let _ = tls.write_all(body);
            let _ = tls.flush();
        });
    }
    Ok(())
}
