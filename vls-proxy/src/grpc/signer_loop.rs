use async_trait::async_trait;
use backon::{BlockingRetryable, ExponentialBuilder, Retryable};
use log::*;
use lru::LruCache;
use std::num::NonZeroUsize;
use std::process;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use std::time::SystemTime;
use tokio::sync::{mpsc, oneshot};
use tokio::task::spawn_blocking;
use triggered::{Listener, Trigger};

use lightning_signer::bitcoin::hashes::sha256::Hash as Sha256Hash;
use lightning_signer::bitcoin::hashes::Hash;

use super::adapter::{ChannelReply, ChannelRequest, ClientId};
use vls_common::*;
use vls_protocol::serde_bolt::WireString;
use vls_protocol::{
    msgs, msgs::DeBolt as _, msgs::Message, msgs::SerBolt as _, Error as ProtocolError,
};
use vls_protocol_client::{ClientResult as Result, Error, SignerPort};
use vls_protocol_signer::vls_protocol;

use crate::client::Client;
use crate::*;

// The default backon rules retry after 1s then start
// doubling, so this number equates to 1 + 2^(n - 1) seconds
const BACKOFF_RETRY_TIMES: usize = 8;
const PREAPPROVE_CACHE_TTL: Duration = Duration::from_secs(60);
const PREAPPROVE_CACHE_SIZE: usize = 6;

struct PreapprovalCacheEntry {
    tstamp: SystemTime,
    reply_bytes: Vec<u8>,
}

pub struct GrpcSignerPort {
    sender: mpsc::Sender<ChannelRequest>,
    is_ready: Arc<AtomicBool>,
}

// create a Backoff
fn backoff() -> ExponentialBuilder {
    ExponentialBuilder::new().with_max_times(BACKOFF_RETRY_TIMES)
}

#[async_trait]
impl SignerPort for GrpcSignerPort {
    async fn handle_message(&self, message: Vec<u8>) -> Result<Vec<u8>> {
        let result = (|| async {
            let reply_rx = self.send_request(message.clone()).await?;
            // Wait for the signer reply
            // Can fail if the adapter shut down
            let reply = reply_rx.await.map_err(|_| Error::Transport)?;
            if let Some(err_text) = reply.error {
                // Permanent signer refusal: fail THIS call with the refusal
                // text. Returning the (empty) `reply` as Ok parse-panicked
                // the async chain front (NodePortFront's TipInfo/BlockChunk/
                // AddBlock) and killed the follower task without a restart
                // (issue #17).
                error!("signer permanent error: {}", err_text);
                return Err(Error::Protocol(ProtocolError::Io(format!(
                    "vls signer error: {}",
                    err_text
                ))));
            }
            if reply.is_temporary_failure {
                // Retry with backoff
                info!("temporary error, retrying");
                return Err(Error::TransportTransient);
            }

            Ok(reply.reply)
        })
        .retry(backoff())
        .when(|e| *e == Error::TransportTransient)
        .await
        .map_err(|e| {
            error!("signer retry failed: {:?}", e);
            e
        })?;
        Ok(result)
    }

    fn is_ready(&self) -> bool {
        self.is_ready.load(Ordering::Relaxed)
    }
}

impl GrpcSignerPort {
    pub fn new(sender: mpsc::Sender<ChannelRequest>) -> Self {
        GrpcSignerPort { sender, is_ready: Arc::new(AtomicBool::new(false)) }
    }

    pub(crate) fn set_ready(&self) {
        info!("setting is_ready true");
        self.is_ready.store(true, Ordering::Relaxed);
    }

    async fn send_request(&self, message: Vec<u8>) -> Result<oneshot::Receiver<ChannelReply>> {
        let (reply_rx, request) = Self::prepare_request(message, None);

        // Send a request to the gRPC handler to send to signer
        // This can fail if gRPC adapter shut down
        self.sender.send(request).await.map_err(|_| ProtocolError::Eof)?;

        Ok(reply_rx)
    }

    // Send a blocking request to the signer with an optional client_id
    // for use in [`SignerLoop`]
    fn send_request_blocking(
        &self,
        message: Vec<u8>,
        client_id: Option<ClientId>,
    ) -> Result<oneshot::Receiver<ChannelReply>> {
        let (reply_rx, request) = Self::prepare_request(message, client_id);

        // Send a request to the gRPC handler to send to signer
        // This can fail if gRPC adapter shut down
        self.sender.blocking_send(request).map_err(|_| ProtocolError::Eof)?;

        Ok(reply_rx)
    }

    fn prepare_request(
        message: Vec<u8>,
        client_id: Option<ClientId>,
    ) -> (oneshot::Receiver<ChannelReply>, ChannelRequest) {
        // Create a one-shot channel to receive the reply
        let (reply_tx, reply_rx) = oneshot::channel();

        let request = ChannelRequest { client_id, message, reply_tx };
        (reply_rx, request)
    }
}

/// A cache of the init message from the node, in case the signer reconnects
#[derive(Clone)]
pub struct InitMessageCache {
    /// The HsmdInit or HsmdInit2 message from node
    pub init_message: Option<Vec<u8>>,
}

impl InitMessageCache {
    /// Create a new cache
    pub fn new() -> Self {
        Self { init_message: None }
    }
}

/// Implement the hsmd UNIX fd protocol.
/// This doesn't actually perform the signing - the hsmd packets are transported via gRPC to the
/// real signer.
pub struct SignerLoop<C: 'static + Client> {
    client: C,
    log_prefix: String,
    signer_port: Arc<GrpcSignerPort>,
    client_id: Option<ClientId>,
    shutdown_trigger: Option<Trigger>,
    shutdown_signal: Option<Listener>,
    preapproval_cache: LruCache<Sha256Hash, PreapprovalCacheEntry>,
    init_message_cache: Arc<Mutex<InitMessageCache>>,
}

impl<C: 'static + Client> SignerLoop<C> {
    /// Create a loop for the root (lightningd) connection, but doesn't start it yet
    pub fn new(
        client: C,
        signer_port: Arc<GrpcSignerPort>,
        shutdown_trigger: Trigger,
        shutdown_signal: Listener,
        init_message_cache: Arc<Mutex<InitMessageCache>>,
    ) -> Self {
        let log_prefix = format!("{}/{}/{}", std::process::id(), client.id(), 0);
        let preapproval_cache = LruCache::new(NonZeroUsize::new(PREAPPROVE_CACHE_SIZE).unwrap());
        Self {
            client,
            log_prefix,
            signer_port,
            client_id: None,
            shutdown_trigger: Some(shutdown_trigger),
            shutdown_signal: Some(shutdown_signal),
            preapproval_cache,
            init_message_cache,
        }
    }

    // Create a loop for a non-root connection
    fn new_for_client(client: C, signer_port: Arc<GrpcSignerPort>, client_id: ClientId) -> Self {
        let log_prefix = format!("{}/{}/{}", std::process::id(), client.id(), client_id.dbid);
        let preapproval_cache = LruCache::new(NonZeroUsize::new(PREAPPROVE_CACHE_SIZE).unwrap());
        Self {
            client,
            log_prefix,
            signer_port,
            client_id: Some(client_id),
            shutdown_trigger: None,
            shutdown_signal: None,
            preapproval_cache,
            init_message_cache: Arc::new(Mutex::new(InitMessageCache::new())),
        }
    }

    fn is_root(&self) -> bool {
        self.client_id.is_none()
    }

    /// The init message cache
    pub fn init_message_cache(&self) -> Arc<Mutex<InitMessageCache>> {
        self.init_message_cache.clone()
    }

    /// Start the read loop
    pub fn start(&mut self) {
        info!("read loop {}: start", self.log_prefix);
        if let Some(shutdown_signal) = self.shutdown_signal.as_ref() {
            // TODO exit more cleanly
            // Right now there's no clean way to stop the UNIX fd reader loop so just be
            // aggressive here and exit when it's time to shutdown
            let shutdown_signal_clone = shutdown_signal.clone();
            let log_prefix_clone = self.log_prefix.clone();
            tokio::spawn(async move {
                info!("read loop {} waiting for shutdown", log_prefix_clone);
                tokio::select! {
                    _ = shutdown_signal_clone => {
                        info!("read loop {} saw shutdown, calling exit", log_prefix_clone);
                        process::exit(0);
                    }
                }
            });
        }
        match self.do_loop() {
            Ok(()) => info!("read loop {} done", self.log_prefix),
            Err(Error::Protocol(ProtocolError::Eof)) => {
                info!("read loop {} saw EOF; ending", self.log_prefix)
            }
            Err(e) => error!("read loop {} saw error {:?}; ending", self.log_prefix, e),
        }
        if let Some(trigger) = self.shutdown_trigger.as_ref() {
            warn!("read loop {} terminated; triggering shutdown", self.log_prefix);
            trigger.trigger();
        }
    }

    fn do_loop(&mut self) -> Result<()> {
        loop {
            let raw_msg = self.client.read_raw()?;
            let msg = msgs::from_vec(raw_msg.clone())?;
            log_request!(msg);
            match msg {
                Message::ClientHsmFd(m) => {
                    self.client.write(msgs::ClientHsmFdReply {}).unwrap();
                    let new_client = self.client.new_client();
                    info!("new client {} -> {}", self.log_prefix, new_client.id());
                    let peer_id = m.peer_id.0;
                    let client_id = ClientId { peer_id, dbid: m.dbid };
                    let mut new_loop =
                        SignerLoop::new_for_client(new_client, self.signer_port.clone(), client_id);
                    spawn_blocking(move || new_loop.start());
                }
                Message::PreapproveInvoice(_) | Message::PreapproveKeysend(_) => {
                    let now = SystemTime::now();
                    let req_hash = Sha256Hash::hash(&raw_msg);
                    if let Some(entry) = self.preapproval_cache.get(&req_hash) {
                        let age = now.duration_since(entry.tstamp).expect("age");
                        if age < PREAPPROVE_CACHE_TTL {
                            debug!("{} found in preapproval cache", self.log_prefix);
                            let reply = entry.reply_bytes.clone();
                            log_reply!(reply, self);
                            self.client.write_vec(reply)?;
                            continue;
                        }
                    }
                    let reply_bytes = self.do_proxy_msg(raw_msg, false)?;
                    let reply = msgs::from_vec(reply_bytes.clone()).expect("parse reply failed");
                    // Did we just witness an approval?
                    match reply {
                        Message::PreapproveKeysendReply(pkr) =>
                            if pkr.result == true {
                                debug!("{} adding keysend to preapproval cache", self.log_prefix);
                                self.preapproval_cache.put(
                                    req_hash,
                                    PreapprovalCacheEntry { tstamp: now, reply_bytes },
                                );
                            },
                        Message::PreapproveInvoiceReply(pir) =>
                            if pir.result == true {
                                debug!("{} adding invoice to preapproval cache", self.log_prefix);
                                self.preapproval_cache.put(
                                    req_hash,
                                    PreapprovalCacheEntry { tstamp: now, reply_bytes },
                                );
                            },
                        _ => {} // allow future out-of-band reply types
                    }
                }
                #[cfg(feature = "developer")]
                Message::HsmdDevPreinit2(_) => {
                    if !self.is_root() {
                        error!(
                            "read loop {}: unexpected HsmdDevPreinit2 on non-root connection",
                            self.log_prefix
                        );
                        return Err(Error::Protocol(ProtocolError::UnexpectedType(
                            msgs::HsmdDevPreinit2::TYPE,
                        )));
                    }
                    _ = self.do_proxy_msg(raw_msg, /*ONEWAY*/ true)?;
                }
                // Explicit v1 dev-preinit (wire type 90) handling: without
                // this arm the message falls through to the generic
                // unknown-type path and surfaces as a bogus
                // HsmdInitReplyFailure(error_code = 99) — a dirty signal on
                // the permanent-error channel for a message that is not a
                // channel request at all. Preinit is oneway by nature.
                #[cfg(feature = "developer")]
                Message::HsmdDevPreinit(_) => {
                    if !self.is_root() {
                        error!(
                            "read loop {}: unexpected HsmdDevPreinit on non-root connection",
                            self.log_prefix
                        );
                        return Err(Error::Protocol(ProtocolError::UnexpectedType(
                            msgs::HsmdDevPreinit::TYPE,
                        )));
                    }
                    _ = self.do_proxy_msg(raw_msg, /*ONEWAY*/ true)?;
                }
                Message::HsmdInit(mut m) => {
                    if !self.is_root() {
                        error!(
                            "read loop {}: unexpected HsmdInit on non-root connection",
                            self.log_prefix
                        );
                        return Err(Error::Protocol(ProtocolError::UnexpectedType(
                            msgs::HsmdInit::TYPE,
                        )));
                    }
                    let raw_reply = self.do_proxy_msg(raw_msg, false)?;
                    // decode the reply and extract the protocol version
                    let reply = msgs::from_vec(raw_reply)?;
                    // we expect a HsmdInitReply
                    let init_reply = match reply {
                        Message::HsmdInitReplyV4(m) => m,
                        x => {
                            error!(
                                "read loop {}: unexpected reply to HsmdInit {:?}",
                                self.log_prefix, x
                            );
                            return Err(Error::Protocol(ProtocolError::UnexpectedType(0)));
                        }
                    };

                    // We will only accept the version that was negotiated
                    m.hsm_wire_max_version = init_reply.hsm_version;
                    m.hsm_wire_min_version = init_reply.hsm_version;

                    let mut init_message_cache = self.init_message_cache.lock().unwrap();
                    if init_message_cache.init_message.is_some() {
                        error!("read loop {}: unexpected duplicate HsmdInit", self.log_prefix);
                        return Err(Error::Protocol(ProtocolError::UnexpectedType(
                            msgs::HsmdInit::TYPE,
                        )));
                    }
                    init_message_cache.init_message = Some(m.as_vec());

                    // The signer is not ready for requests until the HsmdInit
                    // has been handled.
                    self.signer_port.set_ready();
                }
                Message::HsmdInit2(m) => {
                    if !self.is_root() {
                        error!(
                            "read loop {}: unexpected HsmdInit on non-root connection",
                            self.log_prefix
                        );
                        return Err(Error::Protocol(ProtocolError::UnexpectedType(
                            msgs::HsmdInit2::TYPE,
                        )));
                    }
                    self.do_proxy_msg(raw_msg, false)?;

                    // TODO HsmdInit2 does not have version negotiation
                    let mut init_message_cache = self.init_message_cache.lock().unwrap();
                    if init_message_cache.init_message.is_some() {
                        error!("read loop {}: unexpected duplicate HsmdInit", self.log_prefix);
                        return Err(Error::Protocol(ProtocolError::UnexpectedType(
                            msgs::HsmdInit2::TYPE,
                        )));
                    }
                    init_message_cache.init_message = Some(m.as_vec());
                }
                _ => {
                    self.do_proxy_msg(raw_msg, false)?;
                }
            }
        }
    }

    // Proxy the request to the signer, return the result to the node.
    // Returns the last response for caching
    fn do_proxy_msg(&mut self, raw_msg: Vec<u8>, is_oneway: bool) -> Result<Vec<u8>> {
        let result = self.handle_message(raw_msg, is_oneway);
        if let Err(ref err) = result {
            log_error!(err, self);
        }
        let reply = result?;
        if is_oneway {
            debug!("oneway sent {}", self.log_prefix);
        } else {
            log_reply!(reply, self);
            self.client.write_vec(reply.clone())?;
            debug!("replied {}", self.log_prefix);
        }
        Ok(reply)
    }

    fn handle_message(&mut self, message: Vec<u8>, is_oneway: bool) -> Result<Vec<u8>> {
        #[cfg(feature = "splice_trace")]
        let __tapped = crate::trace_tap::tap_request(&message, &self.log_prefix);
        let result = (|| {
            info!(
                "read loop {}: request {}{}",
                self.log_prefix,
                msgs::message_name_from_vec(&message),
                if is_oneway { " (oneway)" } else { "" }
            );
            let reply_rx = self.send_request(message.clone())?;
            if is_oneway {
                Ok(vec![])
            } else {
                // Wait for the signer reply
                // Can fail if the adapter shut down
                let reply = reply_rx.blocking_recv().map_err(|_| Error::Transport)?;
                if let Some(err_text) = reply.error {
                    // Permanent signer refusal: fail THIS request loudly, no
                    // retry. Retrying here wedged the node (the empty-message
                    // backoff loop sat on channeld's hsmd fd until the STFU
                    // timeout; the signpsbt RPC hung for minutes).
                    return Ok(signer_error_reply(&message, &err_text));
                }
                if reply.is_temporary_failure
                    // An empty signer reply is a broken vlsd round-trip, not a
                    // protocol answer — forwarded raw it parses as nothing
                    // ("Bad setup_channel_reply") and kills the node (the crash5
                    // flake: a 54s hang then an empty message). Retry it instead.
                    || reply.reply.len() < 2
                {
                    // Retry with backoff
                    info!("read loop {}: temporary error, retrying", self.log_prefix);
                    return Err(Error::TransportTransient);
                };
                info!(
                    "read loop {}: reply {}",
                    self.log_prefix,
                    msgs::message_name_from_vec(&reply.reply)
                );
                Ok(reply.reply)
            }
        })
        .retry(backoff())
        .when(|e| *e == Error::TransportTransient)
        .call()
        .map_err(|e| {
            error!("read loop {}: signer retry failed: {:?}", self.log_prefix, e);
            e
        })?;
        #[cfg(feature = "splice_trace")]
        crate::trace_tap::tap_response(__tapped, &self.log_prefix, &result);
        Ok(result)
    }

    fn send_request(&mut self, message: Vec<u8>) -> Result<oneshot::Receiver<ChannelReply>> {
        self.signer_port.send_request_blocking(message, self.client_id.clone())
    }
}

/// Map a permanent signer refusal to an hsmd wire reply that fails the
/// pending request loudly.
///
/// CLN hsmd clients parse replies strictly by the expected per-request type.
/// `hsmd_init_reply_failure` (115) is never a valid reply for a channel or
/// wallet request, so the client's fromwire check fails on it and the
/// request dies with the refusal text embedded in the surfaced hex:
/// channeld `status_failed(STATUS_FAIL_HSM_IO, "Bad <reply> ...")` (the
/// channel fails, the node lives), lightningd RPC paths `command_fail`
/// (e.g. signpsbt's "HSM gave bad sign_withdrawal_reply ..."). For
/// HsmdInit itself this type is the literal expected failure reply.
/// Preapprovals have a real refusal semantic and become declines.
pub(crate) fn signer_error_reply(request: &[u8], error_text: &str) -> Vec<u8> {
    let message_type = if request.len() < 2 {
        0
    } else {
        u16::from_be_bytes([request[0], request[1]])
    };
    match message_type {
        t if t == msgs::PreapproveInvoice::TYPE => {
            msgs::PreapproveInvoiceReply { result: false }.as_vec()
        }
        t if t == msgs::PreapproveKeysend::TYPE => {
            msgs::PreapproveKeysendReply { result: false }.as_vec()
        }
        t => msgs::HsmdInitReplyFailure {
            error_code: t as u32,
            error_message: WireString(format!("vls signer error: {}", error_text).into_bytes()),
        }
        .as_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_bytes(message_type: u16) -> Vec<u8> {
        message_type.to_be_bytes().to_vec()
    }

    #[test]
    fn permanent_error_maps_to_init_reply_failure() {
        let reply = signer_error_reply(
            &request_bytes(msgs::SignWithdrawal::TYPE),
            "policy failure: validate_commitment_tx: no",
        );
        match msgs::from_vec(reply).unwrap() {
            Message::HsmdInitReplyFailure(m) => {
                assert_eq!(m.error_code, msgs::SignWithdrawal::TYPE as u32);
                let text = String::from_utf8(m.error_message.0).unwrap();
                assert!(text.starts_with("vls signer error: policy failure"));
            }
            other => panic!("expected HsmdInitReplyFailure, got {:?}", other),
        }
    }

    #[test]
    fn permanent_error_on_channel_request_carries_request_type() {
        let reply = signer_error_reply(
            &request_bytes(msgs::SignCommitmentTx::TYPE),
            "policy-commitment-initial-funding-value",
        );
        match msgs::from_vec(reply).unwrap() {
            Message::HsmdInitReplyFailure(m) => {
                assert_eq!(m.error_code, msgs::SignCommitmentTx::TYPE as u32);
            }
            other => panic!("expected HsmdInitReplyFailure, got {:?}", other),
        }
    }

    #[test]
    fn preapproval_errors_become_declines() {
        for request_type in [msgs::PreapproveInvoice::TYPE, msgs::PreapproveKeysend::TYPE] {
            let reply = signer_error_reply(&request_bytes(request_type), "policy-routing-balanced");
            let parsed = msgs::from_vec(reply).unwrap();
            match parsed {
                Message::PreapproveInvoiceReply(m) => assert!(!m.result),
                Message::PreapproveKeysendReply(m) => assert!(!m.result),
                other => panic!("expected a preapproval decline, got {:?}", other),
            }
        }
    }

    #[test]
    fn init_failure_reply_is_the_literal_expected_shape_for_init() {
        let reply = signer_error_reply(&request_bytes(msgs::HsmdInit::TYPE), "signer unavailable");
        match msgs::from_vec(reply).unwrap() {
            Message::HsmdInitReplyFailure(m) => {
                assert_eq!(m.error_code, msgs::HsmdInit::TYPE as u32);
                assert!(String::from_utf8(m.error_message.0).unwrap().contains("signer unavailable"));
            }
            other => panic!("expected HsmdInitReplyFailure, got {:?}", other),
        }
    }

    #[tokio::test]
    async fn signer_port_permanent_error_fails_the_call() {
        let (tx, mut rx) = mpsc::channel(1);
        let port = GrpcSignerPort::new(tx);
        let request = msgs::NodeInfo {}.as_vec();

        let responder = tokio::spawn(async move {
            let creq = rx.recv().await.expect("request arrives");
            if creq
                .reply_tx
                .send(ChannelReply {
                    reply: vec![],
                    is_temporary_failure: false,
                    error: Some("persistence unavailable".to_string()),
                })
                .is_err()
            {
                panic!("reply receiver gone before delivery");
            }
        });

        // A permanent refusal must surface as Err carrying the refusal
        // text; the old Ok(empty) return parse-panicked the chain front
        // (issue #17).
        match port.handle_message(request).await {
            Err(Error::Protocol(ProtocolError::Io(text))) => {
                assert!(text.contains("persistence unavailable"), "text: {}", text);
            }
            other => panic!("expected permanent-refusal Err, got {:?}", other),
        }
        responder.await.expect("responder finished");
    }

}
