//! Letters the fake mail service has received.

use std::time::Duration;

use serde_json::Value;

use super::env::TestEnv;

/// All letters to this address, the oldest first.
pub async fn letters_to(env: &TestEnv, address: &str) -> Vec<Value> {
    let requests = env.ext_server.received_requests().await.unwrap();
    requests
        .iter()
        .filter(|request| request.url.path() == "/emails")
        .map(|request| request.body_json::<Value>().unwrap())
        .filter(|letter| letter["to"][0].as_str().unwrap().contains(address))
        .collect()
}

/// The newest letter to this address that nobody has read yet. It may still be on its way: most
/// letters are sent after the answer.
pub async fn letter_to(env: &TestEnv, address: &str) -> Value {
    for _ in 0..200 {
        let letters = letters_to(env, address).await;
        let known = env.read_letters.lock().unwrap().get(address).copied();
        if letters.len() > known.unwrap_or(0) {
            let mut read = env.read_letters.lock().unwrap();
            read.insert(address.to_owned(), letters.len());
            return letters.last().unwrap().clone();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("no new letter to {address}");
}

/// The code of a letter.
pub fn code_in(letter: &Value) -> String {
    let text = letter["text"].as_str().unwrap();
    text.lines()
        .find(|line| line.len() == 8 && line.bytes().all(|b| b.is_ascii_digit()))
        .unwrap()
        .to_owned()
}
