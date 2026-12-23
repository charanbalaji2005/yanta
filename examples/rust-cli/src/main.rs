fn main() {
    let who = std::env::args().nth(1).unwrap_or_else(|| "world".into());
    println!("Hello, {who}! (rgreet {})", env!("CARGO_PKG_VERSION"));
}
