use byteorder::{BigEndian, ReadBytesExt};
use log::*;
use multisock::{SocketAddr, Stream};
use ssh_agent::proto;
use ssh_agent::proto::public_key::PublicKey;
use ssh_agent::proto::signature;
use ssh_agent::proto::{from_bytes, to_bytes, Message};

use std::io::{Read, Write};
// use std::mem::size_of;
use std::net::Shutdown;
use std::time::Duration;

use super::error::RsshErr;

type ErrType = Box<dyn std::error::Error>;

pub struct AgentClient<'a> {
    addr: &'a str,
    stream: Option<Stream>,
    timeout: Duration,
}

static NET_RETRY_CNT: u32 = 3;

/// Largest agent reply accepted. Real replies are a few KiB; the cap stops a
/// hostile or broken agent from making sudo allocate gigabytes.
pub const MAX_AGENT_MSG_LEN: usize = 256 * 1024;

/// How long to wait for the agent. Generous, because a sign request may wait
/// for the user to approve it (Touch ID, a security-key touch).
pub const AGENT_TIMEOUT: Duration = Duration::from_secs(60);

impl<'a> AgentClient<'a> {
    pub fn new(addr: &str) -> AgentClient<'_> {
        Self::with_timeout(addr, AGENT_TIMEOUT)
    }

    pub fn with_timeout(addr: &str, timeout: Duration) -> AgentClient<'_> {
        AgentClient { addr, stream: None, timeout }
    }

    fn read_message(stream: &mut Stream) -> Result<Message, ErrType> {
        let length = stream.read_u32::<BigEndian>()? as usize;
        debug!("read_message len={}", length);
        if length > MAX_AGENT_MSG_LEN {
            return Err(RsshErr::AgentMsgTooLongErr(length).into_ptr());
        }
        let mut buffer: Vec<u8> = vec![0; length as usize];
        stream.read_exact(buffer.as_mut_slice())?;
        trace!("Read {} bytes: {:02X?}", buffer.len(), buffer);
        let msg: Message = from_bytes(buffer.as_slice())?;
        Ok(msg)
    }

    fn write_message(stream: &mut Stream, msg: &Message) -> Result<(), ErrType> {
        let mut bytes = to_bytes(&to_bytes(msg)?)?;
        stream.write_all(&mut bytes)?;
        trace!("Written {} bytes: {:02X?}", bytes.len(), bytes);
        Ok(())
    }

    fn connect(&mut self) -> Result<(), ErrType> {
        let addr = if self.addr.starts_with('/') {
            String::from("unix:") + self.addr
        } else {
            String::from(self.addr)
        };
        let sockaddr: SocketAddr = addr.parse()?;
        if let Some(ref mut s) = self.stream {
            let _ = s.shutdown(Shutdown::Both);
            self.stream = None;
        }
        let stream = Stream::connect(&sockaddr)?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        self.stream = Some(stream);
        info!("Connected to {:?}", sockaddr);
        Ok(())
    }

    fn call_agent_once(&mut self, cmd: &Message) -> Result<Message, ErrType> {
        if self.stream.is_none() {
            self.connect()?;
        }
        let sock = self.stream.as_mut().unwrap();
        Self::write_message(sock, cmd)?;
        Self::read_message(sock)
    }

    fn call_agent(&mut self, cmd: &Message, retry: u32) -> Result<Message, ErrType> {
        let mut ret: Result<Message, ErrType> = Err(RsshErr::RetryLT1Err.into_ptr());
        for _i in 0..retry {
            ret = self.call_agent_once(cmd);
            match ret {
                Ok(val) => return Ok(val),
                Err(ref e) => {
                    // The stream may hold half a message now: start afresh.
                    if let Some(s) = self.stream.take() {
                        let _ = s.shutdown(Shutdown::Both);
                    }
                    // An agent that did not answer in time will not do better
                    // on a retry; give up instead of tripling the wait.
                    if let Some(io) = e.downcast_ref::<std::io::Error>() {
                        if matches!(io.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) {
                            break;
                        }
                    }
                }
            }
        }
        ret
    }

    pub fn list_identities(&mut self) -> Result<Vec<PublicKey>, ErrType> {
        let msg = self.call_agent(&Message::RequestIdentities, NET_RETRY_CNT)?;
        if let Message::IdentitiesAnswer(keys) = msg {
            if keys.len() == 0 {
                info!("Please add keys to ssh-agent")
            }
            let mut result = vec![];
            for item in keys {
                debug!(
                    "list_identities: {:02X?} ({})",
                    item.pubkey_blob, item.comment
                );
                if let Ok(pubkey) = from_bytes(&item.pubkey_blob) {
                    result.push(pubkey);
                }
            }
            Ok(result)
        } else {
            Err(RsshErr::InvalidRspErr.into_ptr())
        }
    }

    pub fn sign_data<'b>(
        &mut self,
        data: &'b [u8],
        pubkey: &'b PublicKey,
    ) -> Result<Vec<u8>, ErrType> {
        let mut flags = 0u32;
        match pubkey {
            PublicKey::Rsa(_) => flags = signature::RSA_SHA2_256,
            _ => {}
        }
        let args = proto::SignRequest {
            pubkey_blob: to_bytes(pubkey)?,
            data: data.to_vec(),
            flags,
        };
        let msg = self.call_agent(&Message::SignRequest(args), NET_RETRY_CNT)?;
        if let Message::Failure = msg {
            return Err(RsshErr::AgentFailureErr.into_ptr());
        }
        if let Message::SignResponse(val) = msg {
            // println!("signature payload: {:?}", val);
            // if let Ok(mut file) = std::fs::File::create("sign.bin") {
            //     file.write_all(&val);
            // }
            Ok(val)
        } else {
            Err(RsshErr::InvalidRspErr.into_ptr())
        }
    }
}
