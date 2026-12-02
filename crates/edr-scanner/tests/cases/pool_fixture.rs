// Harmless protocol fixture. It never opens a target file.
use std::io::{Read, Write};
pub(super) fn serve() {
    assert!(
        std::env::var_os("PATH").is_none(),
        "worker inherited parent PATH"
    );
    let mut rx = std::io::stdin().lock();
    let mut tx = std::io::stdout().lock();
    let mut header = [0; 4];
    while rx.read_exact(&mut header).is_ok() {
        let n = u32::from_be_bytes(header) as usize;
        assert!(n <= 32);
        let mut buf = vec![0; n];
        rx.read_exact(&mut buf).unwrap();
        if buf == br#""stall""# {
            std::thread::sleep(std::time::Duration::from_secs(100));
        }
        let msg = format!(r#"{{"Err":"{}"}}"#, std::process::id());
        tx.write_all(&(msg.len() as u32).to_be_bytes()).unwrap();
        tx.write_all(msg.as_bytes()).unwrap();
        tx.flush().unwrap();
    }
}
