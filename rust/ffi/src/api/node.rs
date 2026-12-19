//! The Monero node, reached through Dart.
//!
//! The wallet and the signing code talk to the node with
//! `monero-daemon-rpc`, which needs a [`HttpTransport`]. Here each POST is
//! handed to a Dart callback, so requests go through the app's own HTTP client
//! and therefore through Tor when the app uses it. Rust never opens a socket.
//!
//! Digest authentication (nodes with a login) is done here, following
//! `monero-simple-request-rpc`: Dart only sends the `Authorization` header it
//! is given and reports the `WWW-Authenticate` header it receives.

use std::{
  future::Future,
  sync::{Arc, Mutex},
};

use digest_auth::{AuthContext, WwwAuthenticateHeader};
use flutter_rust_bridge::DartFnFuture;
use monero_daemon_rpc::{HttpTransport, MoneroDaemon};
use monero_wallet::interface::{InterfaceError, ProvidesBlockchainMeta as _};
use rand_core::{OsRng, RngCore as _};
use zeroize::Zeroizing;

use super::error::{ErrorKind, MultisigError};

/// One POST to the node.
pub struct NodeRequest {
  /// The path without the leading slash, for example `json_rpc` or
  /// `get_blocks.bin`.
  pub route: String,
  /// The request body: JSON or Monero's binary encoding.
  pub body: Vec<u8>,
  /// The `Authorization` header to send, if any.
  pub authorization: Option<String>,
  /// Stop reading and fail beyond this many bytes, if set.
  pub max_response_bytes: Option<u64>,
}

/// The node's answer, or why there is none.
pub struct NodeResponse {
  /// The HTTP status; 0 when `error` is set.
  pub status: u16,
  /// The `WWW-Authenticate` header, if any.
  pub www_authenticate: Option<String>,
  /// The full response body.
  pub body: Vec<u8>,
  /// Set when the request failed before a response (network, Tor, timeout).
  pub error: Option<String>,
}

/// A login for a node that requires one.
pub struct NodeLogin {
  /// The user name.
  pub username: String,
  /// The password.
  pub password: String,
}

type Post = dyn Fn(NodeRequest) -> DartFnFuture<NodeResponse> + Send + Sync;

struct Login {
  username: String,
  password: Zeroizing<String>,
  /// The current challenge and the last client nonce used with it.
  challenge: Mutex<Option<(WwwAuthenticateHeader, u64)>>,
}

/// Sends every request through the Dart callback.
#[derive(Clone)]
pub(crate) struct DartTransport {
  post: Arc<Post>,
  login: Option<Arc<Login>>,
}

impl DartTransport {
  pub(crate) fn new(
    post: impl Fn(NodeRequest) -> DartFnFuture<NodeResponse> + Send + Sync + 'static,
    login: Option<NodeLogin>,
  ) -> DartTransport {
    DartTransport {
      post: Arc::new(post),
      login: login.map(|login| {
        Arc::new(Login {
          username: login.username,
          password: Zeroizing::new(login.password),
          challenge: Mutex::new(None),
        })
      }),
    }
  }

  /// Connects: `monero-daemon-rpc` sends its first request here.
  pub(crate) async fn connect(self) -> Result<MoneroDaemon<DartTransport>, MultisigError> {
    MoneroDaemon::new(self).await.map_err(node_error)
  }

  async fn send(
    &self,
    route: &str,
    body: &[u8],
    authorization: Option<String>,
    limit: Option<usize>,
  ) -> Result<NodeResponse, InterfaceError> {
    let response = (self.post)(NodeRequest {
      route: route.to_owned(),
      body: body.to_vec(),
      authorization,
      max_response_bytes: limit.map(|limit| u64::try_from(limit).unwrap_or(u64::MAX)),
    })
    .await;
    if let Some(error) = response.error {
      return Err(InterfaceError::InterfaceError(error));
    }
    if limit.is_some_and(|limit| response.body.len() > limit) {
      return Err(InterfaceError::InvalidInterface(
        "response too large".to_owned(),
      ));
    }
    Ok(response)
  }

  /// The `Authorization` header for `route` under the current challenge.
  fn authorize(login: &Login, route: &str) -> Result<Option<String>, InterfaceError> {
    let mut challenge = login
      .challenge
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((header, cnonce)) = challenge.as_mut() else {
      return Ok(None);
    };
    *cnonce += 1;
    let mut context = AuthContext::new_post::<_, _, _, &[u8]>(
      login.username.as_str(),
      login.password.as_str(),
      "/".to_owned() + route,
      None,
    );
    context.set_custom_cnonce(hex(&cnonce.to_le_bytes()));
    header
      .respond(&context)
      .map(|answer| Some(answer.to_header_string()))
      .map_err(|_| {
        InterfaceError::InvalidInterface("cannot answer the digest challenge".to_owned())
      })
  }

  fn remember_challenge(login: &Login, response: &NodeResponse) -> Result<(), InterfaceError> {
    let header = response
      .www_authenticate
      .as_deref()
      .ok_or_else(|| InterfaceError::InvalidInterface("no digest challenge".to_owned()))?;
    // digest_auth 0.3.1 slices by character index and panics on non-ASCII
    // input: only plain, short challenges reach it.
    if !header.is_ascii() || header.len() > 1024 {
      return Err(InterfaceError::InvalidInterface(
        "invalid digest challenge".to_owned(),
      ));
    }
    let parsed = WwwAuthenticateHeader::parse(header)
      .map_err(|_| InterfaceError::InvalidInterface("invalid digest challenge".to_owned()))?;
    // Without qop=auth (RFC 2069) the answer ignores the client nonce, and a
    // node repeating its challenge could precompute answers for a password
    // dictionary. monerod always offers qop=auth.
    if !parsed
      .qop
      .as_ref()
      .is_some_and(|qops| qops.contains(&digest_auth::Qop::AUTH))
    {
      return Err(InterfaceError::InvalidInterface(
        "the node's digest challenge does not offer qop=auth".to_owned(),
      ));
    }
    *login
      .challenge
      .lock()
      .unwrap_or_else(std::sync::PoisonError::into_inner) =
      // With qop=auth, a random client nonce keeps every answer fresh even
      // when the node repeats its challenge.
      Some((parsed, OsRng.next_u64() >> 1));
    Ok(())
  }
}

impl HttpTransport for DartTransport {
  fn post(
    &self,
    route: &str,
    body: Vec<u8>,
    response_size_limit: Option<usize>,
  ) -> impl Send + Future<Output = Result<Vec<u8>, InterfaceError>> {
    let this = self.clone();
    let route = route.to_owned();
    async move {
      let Some(login) = this.login.clone() else {
        return Ok(
          this
            .send(&route, &body, None, response_size_limit)
            .await?
            .body,
        );
      };
      // As monero-simple-request-rpc: obtain a challenge when there is none,
      // answer it, and on a stale challenge or an error start over once.
      for attempt in 0..2 {
        let has_challenge = login
          .challenge
          .lock()
          .unwrap_or_else(std::sync::PoisonError::into_inner)
          .is_some();
        if !has_challenge {
          let first = this.send(&route, &body, None, response_size_limit).await?;
          if first.status != 401 {
            return Ok(first.body);
          }
          DartTransport::remember_challenge(&login, &first)?;
        }
        let authorization = DartTransport::authorize(&login, &route)?;
        let response = this
          .send(&route, &body, authorization, response_size_limit)
          .await;
        let retry = match &response {
          Err(_) => true,
          Ok(response) => {
            response.status == 401
              && response
                .www_authenticate
                .as_deref()
                .is_some_and(|h| h.contains("stale"))
          }
        };
        if retry {
          *login
            .challenge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
          if attempt == 0 {
            continue;
          }
        }
        let response = response?;
        if response.status == 401 {
          return Err(InterfaceError::InterfaceError(
            "the node refused the login".to_owned(),
          ));
        }
        return Ok(response.body);
      }
      Err(InterfaceError::InterfaceError(
        "the node refused the login".to_owned(),
      ))
    }
  }
}

fn hex(bytes: &[u8]) -> String {
  use std::fmt::Write as _;
  bytes
    .iter()
    .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
      let _ = write!(out, "{byte:02x}");
      out
    })
}

/// The number of blocks on the node's chain, for a new group's restore height.
///
/// Goes through the same transport as the wallet, so a node with a login is
/// asked with its login.
pub async fn node_chain_height(
  node: impl Fn(NodeRequest) -> DartFnFuture<NodeResponse> + Send + Sync + 'static,
  login: Option<NodeLogin>,
) -> Result<u64, MultisigError> {
  let daemon = DartTransport::new(node, login).connect().await?;
  let latest = daemon.latest_block_number().await.map_err(node_error)?;
  u64::try_from(latest)
    .ok()
    .and_then(|latest| latest.checked_add(1))
    .ok_or_else(|| node_error("the node reported an impossible height"))
}

pub(crate) fn node_error(error: impl std::fmt::Display) -> MultisigError {
  MultisigError::new(ErrorKind::Node, error.to_string())
}
