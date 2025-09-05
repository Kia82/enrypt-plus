
use ring::rand::{SystemRandom};
use ring::signature::{Ed25519KeyPair, KeyPair, Signature, UnparsedPublicKey, ED25519};
use base64::{engine::general_purpose, Engine as _};
fn main() {
    let rng = SystemRandom::new();
    let private_key = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let key_pair = Ed25519KeyPair::from_pkcs8(private_key.as_ref()).unwrap();

    // Data to sign
    let message = b"kir to sign1";

    //sign the message
    let signature: Signature = key_pair.sign(message);

    let public_key = key_pair.public_key();
    let public_key_bytes = public_key.as_ref();
    let public_key_for_verification = UnparsedPublicKey::new(&ED25519, public_key_bytes);
    
    match public_key_for_verification.verify(message, signature.as_ref()) {
        Ok(_) => println!("signature verified"),
        Err(_) => println!("signature failed")
    }

    let b64 = general_purpose::STANDARD.encode(private_key.as_ref());

    for chunk in b64.as_bytes().chunks(64) {
        println!("{}", String::from_utf8_lossy(chunk))
    }

    let b64Text = general_purpose::STANDARD.encode(signature.as_ref());

    for chunk2 in b64Text.as_bytes().chunks(64) {
        println!("{}", String::from_utf8_lossy(chunk2));
    }





}
