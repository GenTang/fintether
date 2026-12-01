use std::io::Write;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out = serde_json::json!({ "argv": args });
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "{}", out);
}
