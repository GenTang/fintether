use std::io::Write;

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(4096);
    let chunk = b"x".repeat(n.min(8 * 1024 * 1024));
    let mut stdout = std::io::stdout().lock();
    let _ = stdout.write_all(&chunk);
}
