//! Tests against a fake ssh-agent that misbehaves on purpose.

use super::ssh_agent_auth::{AgentClient, MAX_AGENT_MSG_LEN};
use super::{authenticate_via_agent, Challenge};
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::sign::Signer;
use ssh_agent::proto::public_key::{Ed25519PublicKey, PublicKey, RsaPublicKey};
use ssh_agent::proto::{from_bytes, to_bytes, Identity, Message, Signature};
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

/// What the fake agent does with a sign request.
#[derive(Clone)]
enum Reply {
    /// Sign with this key, as this algorithm, using this digest (None = Ed25519).
    Sign(PKey<Private>, &'static str, Option<MessageDigest>),
    /// Send this signature blob as-is.
    Raw(Vec<u8>),
    /// Read the request, then never answer.
    Hang,
    /// Announce a reply of this many bytes, then send nothing.
    HugeLength(u32),
}

fn ed25519() -> PKey<Private> {
    PKey::generate_ed25519().unwrap()
}

fn rsa() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

fn mpint(bytes: Vec<u8>) -> Vec<u8> {
    if bytes.first().map_or(false, |b| b & 0x80 != 0) {
        let mut v = vec![0];
        v.extend(bytes);
        v
    } else {
        bytes
    }
}

fn ssh_pubkey(key: &PKey<Private>) -> PublicKey {
    if let Ok(r) = key.rsa() {
        PublicKey::Rsa(RsaPublicKey { e: mpint(r.e().to_vec()), n: mpint(r.n().to_vec()) })
    } else {
        PublicKey::Ed25519(Ed25519PublicKey { enc_a: key.raw_public_key().unwrap() })
    }
}

fn read_msg(s: &mut UnixStream) -> Option<Message> {
    let len = s.read_u32::<BigEndian>().ok()? as usize;
    let mut buf = vec![0; len];
    s.read_exact(&mut buf).ok()?;
    from_bytes(&buf).ok()
}

fn write_msg(s: &mut UnixStream, m: &Message) {
    let body = to_bytes(m).unwrap();
    s.write_u32::<BigEndian>(body.len() as u32).unwrap();
    s.write_all(&body).unwrap();
}

/// Start a fake agent that lists `listed` and answers sign requests with `reply`.
fn fake_agent(listed: PublicKey, reply: Reply) -> (PathBuf, tempdir::Dir) {
    let dir = tempdir::Dir::new();
    let path = dir.0.join("agent.sock");
    let listener = UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        for conn in listener.incoming() {
            let mut s = match conn { Ok(s) => s, Err(_) => return };
            let (listed, reply) = (listed.clone(), reply.clone());
            thread::spawn(move || {
                while let Some(msg) = read_msg(&mut s) {
                    match msg {
                        Message::RequestIdentities => write_msg(&mut s, &Message::IdentitiesAnswer(vec![Identity {
                            pubkey_blob: to_bytes(&listed).unwrap(),
                            comment: "test".into(),
                        }])),
                        Message::SignRequest(req) => match &reply {
                            Reply::Sign(key, alg, digest) => {
                                let mut signer = match digest {
                                    Some(d) => Signer::new(*d, key).unwrap(),
                                    None => Signer::new_without_digest(key).unwrap(),
                                };
                                let blob = signer.sign_oneshot_to_vec(&req.data).unwrap();
                                let sig = to_bytes(&Signature { algorithm: alg.to_string(), blob }).unwrap();
                                write_msg(&mut s, &Message::SignResponse(sig));
                            }
                            Reply::Raw(sig) => write_msg(&mut s, &Message::SignResponse(sig.clone())),
                            Reply::Hang => thread::sleep(Duration::from_secs(30)),
                            Reply::HugeLength(n) => {
                                s.write_u32::<BigEndian>(*n).unwrap();
                                thread::sleep(Duration::from_secs(30));
                            }
                        },
                        _ => write_msg(&mut s, &Message::Failure),
                    }
                }
            });
        }
    });
    (path, dir)
}

/// Run one authentication of `authorized` against an agent answering with `reply`.
fn auth(authorized: &PKey<Private>, reply: Reply, timeout: Duration) -> Result<(), String> {
    let pubkey = ssh_pubkey(authorized);
    let (path, _dir) = fake_agent(pubkey.clone(), reply);
    let mut agent = AgentClient::with_timeout(path.to_str().unwrap(), timeout);
    let listed = agent.list_identities().map_err(|e| e.to_string())?;
    assert_eq!(listed, vec![pubkey.clone()]);
    authenticate_via_agent(&mut agent, &pubkey, &Challenge::Random, true).map_err(|e| e.to_string())
}

const T: Duration = Duration::from_secs(5);

#[test]
fn control_valid_signatures_pass() {
    let k = ed25519();
    assert!(auth(&k, Reply::Sign(k.clone(), "ssh-ed25519", None), T).is_ok());
    let r = rsa();
    assert!(auth(&r, Reply::Sign(r.clone(), "rsa-sha2-256", Some(MessageDigest::sha256())), T).is_ok());
}

#[test]
fn signature_from_another_key_is_rejected() {
    assert!(auth(&ed25519(), Reply::Sign(ed25519(), "ssh-ed25519", None), T).is_err());
    assert!(auth(&rsa(), Reply::Sign(rsa(), "rsa-sha2-256", Some(MessageDigest::sha256())), T).is_err());
}

#[test]
fn garbage_signatures_are_rejected() {
    let k = ed25519();
    let zeros = to_bytes(&Signature { algorithm: "ssh-ed25519".into(), blob: vec![0; 64] }).unwrap();
    assert!(auth(&k, Reply::Raw(zeros), T).is_err());
    assert!(auth(&k, Reply::Raw(vec![0xde, 0xad, 0xbe, 0xef]), T).is_err());
    assert!(auth(&k, Reply::Raw(vec![]), T).is_err());
}

#[test]
fn rsa_sha1_signature_is_rejected() {
    // Legacy "ssh-rsa" (SHA-1) signatures are refused even from the right key.
    let r = rsa();
    assert!(auth(&r, Reply::Sign(r.clone(), "ssh-rsa", Some(MessageDigest::sha1())), T).is_err());
}

#[test]
fn hanging_agent_times_out() {
    let k = ed25519();
    let start = Instant::now();
    assert!(auth(&k, Reply::Hang, Duration::from_millis(500)).is_err());
    // One timeout, not one per retry.
    assert!(start.elapsed() < Duration::from_secs(2), "took {:?}", start.elapsed());
}

#[test]
fn oversized_reply_is_refused_without_waiting() {
    let k = ed25519();
    let start = Instant::now();
    let err = auth(&k, Reply::HugeLength(0xFFFF_FFF0), T).unwrap_err();
    assert!(err.contains("too long"), "{}", err);
    assert!(start.elapsed() < Duration::from_secs(2), "took {:?}", start.elapsed());
    assert!(auth(&k, Reply::HugeLength(MAX_AGENT_MSG_LEN as u32 + 1), T).is_err());
}

/// Minimal self-deleting temp directory (avoids a new dependency).
mod tempdir {
    pub struct Dir(pub std::path::PathBuf);
    impl Dir {
        pub fn new() -> Dir {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static N: AtomicUsize = AtomicUsize::new(0);
            let p = std::env::temp_dir().join(format!(
                "pam_rssh_test_{}_{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
            std::fs::create_dir_all(&p).unwrap();
            Dir(p)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
}
