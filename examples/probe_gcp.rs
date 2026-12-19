//! 临时探针：stdin 每行一个样本文本，输出 detect findings（审计调试用）
use sanitizer::engine::Sanitizer;
use std::io::BufRead;
fn main() {
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let t = line.expect("read");
        let f = Sanitizer::builtin().detect(&t);
        println!("{} 条 -> {:?}  | text: {}", f.len(),
            f.iter().map(|x| (x.rule_id.clone(), x.category.clone())).collect::<Vec<_>>(),
            t.chars().take(50).collect::<String>());
    }
}
