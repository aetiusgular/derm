//! A server that derm is signed in to: its tools, a call, and the renewal.

use std::sync::Arc;
use std::time::Duration;

use rmcp::model::{CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation};
use rmcp::service::{NotificationContext, RoleClient, RunningService, ServiceError};
use rmcp::transport::auth::{AuthClient, AuthorizationManager};
use rmcp::transport::streamable_http_client::{
    StreamableHttpClientTransport, StreamableHttpClientTransportConfig,
};
use rmcp::ClientHandler;
use rmcp::ServiceExt;
use serde_json::Value;

use crate::fault::Fault;
use crate::keep::{renewal, Keep, Store};
use crate::server::Server;
use crate::sign_in::all_safe;
use crate::{identity, tls};

/// How long a connection, a list or a renewal may take.
const LIMIT: Duration = Duration::from_secs(60);
/// The most pages of a list that are read.
const MAX_PAGES: usize = 50;

/// The answer of a tool.
#[derive(Clone, Debug)]
pub struct Called {
    /// MCP's result, as the server gave it.
    pub result: Value,
    /// The tool says that it failed.
    pub failed: bool,
}

/// What derm is to a server, and whom it tells that the tools changed.
struct Me {
    config: ClientConfig,
    changed: Box<dyn Fn() + Send + Sync>,
}

impl ClientHandler for Me {
    fn get_info(&self) -> ClientConfig {
        self.config.clone()
    }
    async fn on_tool_list_changed(&self, _: NotificationContext<RoleClient>) {
        let _ = &self.changed;
    }
}

/// A server with a sign-in that is kept.
pub struct Remote {
    store: Store,
    auth: AuthClient<reqwest::Client>,
    running: RunningService<RoleClient, Me>,
}

async fn within<T>(
    step: &'static str,
    limit: Duration,
    what: impl std::future::Future<Output = Result<T, Fault>>,
) -> Result<T, Fault> {
    let late = |_| Fault::unreached(step, "the server did not answer in time");
    tokio::time::timeout(limit, what).await.map_err(late)?
}

/// Waits for `what` up to [`LIMIT`]; it goes on by itself after that.
async fn to_its_end(
    step: &'static str,
    what: impl std::future::Future<Output = Result<(), Fault>> + Send + 'static,
) -> Result<(), Fault> {
    let task = async { Ok::<_, ()>(what.await) };
    let ended = async {
        task.await
            .unwrap_or_else(|_| Err(Fault::new(step, "it did not work")))
    };
    within(step, LIMIT, ended).await
}

impl Remote {
    /// Connects to `server` with the sign-in that is kept.
    pub async fn open(server: &Server, keep: Arc<dyn Keep>) -> Result<Remote, Fault> {
        Remote::open_and_tell(server, keep, || {}).await
    }

    /// The same; `changed` is called each time the server says that its tools changed.
    pub async fn open_and_tell(
        server: &Server,
        keep: Arc<dyn Keep>,
        changed: impl Fn() + Send + Sync + 'static,
    ) -> Result<Remote, Fault> {
        tls();
        let read = "reading the sign-in";
        let store = Store::new(keep, server.clone());
        let kept = store.kept().map_err(|e| Fault::new(read, e))?;
        let Some(signed) = kept.map(|k| k.signed) else {
            return Err(Fault::again(read, "there is none"));
        };
        let (Some(issuer), true) = (signed.issuer, signed.token_response.is_some()) else {
            return Err(Fault::again(read, "a new sign-in is needed"));
        };
        let find = "finding the sign-in server";
        let auth = within(find, LIMIT, async {
            let told = |e| Fault::auth(find, &e);
            let mut manager = AuthorizationManager::new(server.url().clone())
                .await
                .map_err(told)?;
            manager.set_credential_store(store.clone());
            // Only with the server that gave it.
            manager.set_expected_issuer(issuer).map_err(told)?;
            let found = manager.resolve_metadata().await.map_err(told)?;
            all_safe(server, &found.metadata).map_err(|e| Fault::new(find, e))?;
            manager.set_metadata(found.metadata);
            match manager.initialize_from_store().await {
                Ok(true) => Ok(manager),
                Ok(false) => Err(Fault::again(find, "a new sign-in is needed")),
                Err(e) => Err(told(e)),
            }
        })
        .await?;
        let connect = "connecting to the tool's server";
        // It goes where it was meant to go: no redirect is followed.
        let http = reqwest::Client::builder()
            .pool_max_idle_per_host(0)
            .connect_timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| Fault::new(connect, "this machine gives no TLS"))?;
        let auth = AuthClient::new(http, auth);
        let me = Implementation::new(identity::NAME, env!("CARGO_PKG_VERSION"));
        let me = Me {
            config: ClientConfig::new(ClientCapabilities::default(), me),
            changed: Box::new(changed),
        };
        let config = StreamableHttpClientTransportConfig::with_uri(server.url().as_str());
        let transport = StreamableHttpClientTransport::with_client(auth.clone(), config);
        let running = within(connect, LIMIT, async {
            let connected = me.serve(transport).await;
            // The SDK's error may hold the server's answer.
            connected.map_err(|_| Fault::new(connect, "it gave no answer that MCP knows"))
        })
        .await;
        match running {
            Ok(running) => Ok(Remote {
                store,
                auth,
                running,
            }),
            Err(e) => Err(why(&store, e)),
        }
    }

    /// Whether the connection still stands, as far as this side knows.
    pub fn is_open(&self) -> bool {
        !self.running.is_closed() && !self.running.is_transport_closed()
    }

    /// Renews the sign-in if it is due. Done before a call, so that no renewal is cut off
    /// with the call: a server that has renewed one takes the old one no more.
    pub async fn ready(&self) -> Result<(), Fault> {
        let step = "renewing the sign-in";
        let auth = self.auth.clone();
        let due = async move {
            let manager = auth.auth_manager.lock().await;
            let token = manager.get_access_token().await;
            token.map(|_| ()).map_err(|e| Fault::auth(step, &e))
        };
        to_its_end(step, due).await
    }

    /// Renews the sign-in now, whether it is due or not.
    pub async fn renew(&self) -> Result<(), Fault> {
        let step = "renewing the sign-in";
        let (auth, store) = (self.auth.clone(), self.store.clone());
        let now = async move {
            let manager = auth.auth_manager.lock().await;
            let kept = store.kept().map_err(|e| Fault::new(step, e))?;
            if kept.is_none_or(|k| renewal(&k.signed).is_none()) {
                return Err(Fault::again(
                    step,
                    "the server gave nothing to renew it with",
                ));
            }
            let renewed = manager.refresh_token().await;
            renewed.map(|_| ()).map_err(|e| Fault::auth(step, &e))
        };
        to_its_end(step, now).await
    }

    /// The tools, of all pages, each as MCP's `tools/list` gives one.
    pub async fn tools(&self) -> Result<Vec<Value>, Fault> {
        let step = "listing the tools";
        let listed = within(step, LIMIT, async {
            let all = self.running.list_all_tools_with_max_pages(MAX_PAGES).await;
            all.map_err(|e| told(step, &e))
        });
        let listed = listed.await.map_err(|e| why(&self.store, e))?;
        let tools = listed.items.iter().map(serde_json::to_value);
        Ok(tools.filter_map(Result::ok).collect())
    }

    /// Calls `tool`, once, within `limit`.
    pub async fn call(
        &self,
        tool: &str,
        arguments: Value,
        limit: Duration,
    ) -> Result<Called, Fault> {
        let step = "calling the tool";
        let mut call = CallToolRequestParams::new(tool.to_string());
        call.arguments = match arguments {
            Value::Object(o) => Some(o),
            Value::Null => None,
            _ => return Err(Fault::new(step, "its arguments are no object")),
        };
        let called = within(step, limit, async {
            let called = self.running.call_tool(call).await;
            called.map_err(|e| told(step, &e))
        });
        let called = called.await.map_err(|e| why(&self.store, e))?;
        let failed = called.is_error == Some(true);
        let result = serde_json::to_value(called)
            .map_err(|_| Fault::new(step, "its result could not be read"))?;
        Ok(Called { result, failed })
    }

    /// Ends the connection.
    pub async fn close(self) {
        let _ = tokio::time::timeout(Duration::from_secs(5), self.running.cancel()).await;
    }
}

/// `fault`, or that the sign-in is at its end, where the store knows it by now.
fn why(store: &Store, fault: Fault) -> Fault {
    match store.kept() {
        Ok(Some(k)) if k.signed.token_response.is_none() => {
            Fault::again(fault.step, "a new sign-in is needed")
        }
        _ => fault,
    }
}

fn told(step: &'static str, e: &ServiceError) -> Fault {
    let why = match e {
        ServiceError::McpError(e) => format!("the server gave an error ({})", e.code.0),
        ServiceError::TransportClosed => "the connection ended".into(),
        ServiceError::ListPaginationExceeded { .. } => "the list has no end".into(),
        _ => "the server's answer could not be used".to_string(),
    };
    Fault::new(step, why)
}
