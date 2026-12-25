//! The remote servers that a person signed in to: a [`Source`] for each, and the sign-in,
//! the list and the removal behind `derm tools`.
//!
//! A server is one of the person's tools for as long as there is a sign-in to it; nothing
//! else says which they are. Only this process reads or writes a sign-in (`derm-remote`),
//! and none leaves it: `derm tools` gets the page for the browser, a name and a state.
//!
//! **One slow server holds up no other.** Each server's list is read in the background, at
//! the daemon's start, when the server says that it changed and after a fault. A chat gets
//! what is there; only for the first moments of a daemon does it wait for a list.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use derm_remote::{identity, sign_in, sign_out, there_is, Fault, Keep, Remote, Server};
use serde_json::{json, Value};
use tokio::runtime::Runtime;

use super::{held, Source};

/// How long the person has in the browser.
const IN_THE_BROWSER: Duration = Duration::from_secs(5 * 60);
/// How long the page for the browser may take to be known.
const PAGE_LIMIT: Duration = Duration::from_secs(90);
/// How long after the daemon's start, or after a sign-in, a first list is waited for.
const FIRST_LIST: Duration = Duration::from_secs(5);
/// The least time between two lists of one server.
const GAP: Duration = Duration::from_secs(1);
/// How soon a server that gave no list is asked again, at first and at most.
const AGAIN: Duration = Duration::from_secs(5);
const AGAIN_MOST: Duration = Duration::from_secs(5 * 60);

/// A number that no list had before, of whatever server.
fn another() -> u64 {
    static N: AtomicU64 = AtomicU64::new(1);
    N.fetch_add(1, Ordering::SeqCst)
}

/// One server with a sign-in.
struct One {
    server: Server,
    keep: Arc<dyn Keep>,
    rt: tokio::runtime::Handle,
    remote: tokio::sync::Mutex<Option<Arc<Remote>>>,
    /// The tools as last read, `None` before the first time.
    tools: Mutex<Option<Vec<Value>>>,
    /// Another one with each list in `tools`.
    changed: AtomicU64,
    /// How often the list was asked for to the end, whatever came of it.
    tried: tokio::sync::watch::Sender<u64>,
    /// The list is to be read again.
    again: Arc<tokio::sync::Notify>,
    began: tokio::time::Instant,
    /// Why it does not work now, where it does not.
    trouble: Mutex<Option<Fault>>,
}

impl One {
    /// Starts to read its list, for as long as somebody holds the result.
    fn start(server: Server, keep: Arc<dyn Keep>, rt: &tokio::runtime::Handle) -> Arc<One> {
        let one = Arc::new(One {
            server,
            keep,
            rt: rt.clone(),
            remote: tokio::sync::Mutex::default(),
            tools: Mutex::default(),
            changed: AtomicU64::new(another()),
            tried: tokio::sync::watch::Sender::new(0),
            again: Arc::default(),
            began: tokio::time::Instant::now(),
            trouble: Mutex::default(),
        });
        rt.spawn(One::reads(Arc::downgrade(&one), one.again.clone()));
        one
    }

    /// Reads the list, and again when it is told to or, after a fault, some time later.
    async fn reads(one: Weak<One>, again: Arc<tokio::sync::Notify>) {
        let mut waits = Duration::ZERO;
        loop {
            let Some(its) = one.upgrade() else {
                return;
            };
            let listed = async { its.connected().await?.tools().await }.await;
            waits = match &listed {
                // One at its end is of no use before the person signs in again.
                Err(e) if !e.sign_in_again => (waits * 2).clamp(AGAIN, AGAIN_MOST),
                _ => Duration::ZERO,
            };
            if let Err(e) = &listed {
                eprintln!("derm-daemon: no list of {}'s tools: {e}", its.server.name());
            }
            if let Ok(tools) = its.went(listed).await {
                *held(&its.tools) = Some(tools);
                its.changed.store(another(), Ordering::SeqCst);
            }
            its.tried.send_modify(|n| *n += 1);
            drop(its);
            // Looks now and then whether anybody still holds it.
            let until = tokio::time::Instant::now() + waits;
            loop {
                let due = !waits.is_zero() && until <= tokio::time::Instant::now();
                if due || one.strong_count() == 0 {
                    break;
                }
                let most = tokio::time::Instant::now() + AGAIN;
                let next = if waits.is_zero() {
                    most
                } else {
                    until.min(most)
                };
                if tokio::time::timeout_at(next, again.notified())
                    .await
                    .is_ok()
                {
                    // A server that says so all the time is not asked all the time.
                    tokio::time::sleep(GAP).await;
                    break;
                }
            }
        }
    }

    /// Waits for the first list, or the first fault, up to `limit`.
    async fn tried_once(&self, limit: tokio::time::Instant) {
        let mut tried = self.tried.subscribe();
        let _ = tokio::time::timeout_at(limit, tried.wait_for(|n| *n > 0)).await;
    }

    /// The connection, made anew where there is none that stands, with a sign-in that is
    /// not due.
    async fn connected(&self) -> Result<Arc<Remote>, Fault> {
        let mut place = self.remote.lock().await;
        if let Some(remote) = place.as_ref().filter(|r| r.is_open()) {
            remote.ready().await?;
            return Ok(remote.clone());
        }
        *place = None;
        let again = self.again.clone();
        let tell = move || again.notify_one();
        let remote = Remote::open_and_tell(&self.server, self.keep.clone(), tell).await?;
        remote.ready().await?;
        let remote = Arc::new(remote);
        *place = Some(remote.clone());
        Ok(remote)
    }

    /// Notes how the server is, and says a fault as the agent and the person read it.
    async fn went<T>(&self, how: Result<T, Fault>) -> Result<T, String> {
        *held(&self.trouble) = how.as_ref().err().cloned();
        if let Err(e) = &how {
            if e.unreached || e.sign_in_again {
                // The next one starts from what is kept.
                *self.remote.lock().await = None;
            }
        }
        how.map_err(|e| self.said(&e))
    }

    fn said(&self, e: &Fault) -> String {
        match e.sign_in_again {
            true => format!(
                "{e}. Sign in again: derm tools signin {}",
                self.server.name()
            ),
            false => e.to_string(),
        }
    }

    fn state(&self) -> Value {
        let trouble = held(&self.trouble).clone();
        let kept = there_is(&self.server, &self.keep);
        let state = match (kept, trouble) {
            (Err(why), _) => why,
            (Ok(None | Some(false)), _) => "needs a new sign-in".into(),
            (_, Some(e)) if e.sign_in_again => "needs a new sign-in".into(),
            (_, Some(e)) => e.to_string(),
            (_, None) => "signed in".into(),
        };
        json!({"name": self.server.name(), "server": self.server.url().host_str(), "state": state})
    }
}

impl Source for One {
    fn server(&self) -> &str {
        self.server.name()
    }

    /// What was read last. Some agents take a list only at a chat's start, so in the first
    /// moments of a daemon it waits for the first one.
    fn list(&self) -> Result<Vec<Value>, String> {
        if held(&self.tools).is_none() {
            self.rt.block_on(self.tried_once(self.began + FIRST_LIST));
        }
        let trouble = || held(&self.trouble).as_ref().map(|e| self.said(e));
        let tools = held(&self.tools).clone();
        tools.ok_or_else(|| trouble().unwrap_or("its list is not there yet".into()))
    }

    fn call(&self, tool: &str, arguments: Value, limit: Duration) -> Result<Value, String> {
        let until = tokio::time::Instant::now() + limit;
        self.rt.block_on(async {
            let connected = tokio::time::timeout_at(until, self.connected()).await;
            let Ok(connected) = connected else {
                return Err("the server did not answer in time; the call was not made".into());
            };
            let remote = match connected {
                Ok(remote) => remote,
                fault => {
                    self.again.notify_one();
                    return self.went(fault).await.map(|_| Value::Null);
                }
            };
            let left = until.saturating_duration_since(tokio::time::Instant::now());
            match remote.call(tool, arguments, left).await {
                Ok(called) => {
                    *held(&self.trouble) = None;
                    Ok(called.result)
                }
                Err(e) if e.sign_in_again => self.went(Err(e)).await,
                Err(e) => {
                    // Its no to one call says nothing of the server. After silence the
                    // list is read again, which shows how the server is.
                    if e.unreached || !remote.is_open() {
                        *self.remote.lock().await = None;
                        self.again.notify_one();
                    }
                    Err(self.said(&e))
                }
            }
        })
    }

    fn changed(&self) -> u64 {
        self.changed.load(Ordering::SeqCst)
    }
}

/// A sign-in under way.
struct Under {
    id: String,
    task: tokio::task::JoinHandle<()>,
    ended: tokio::sync::watch::Receiver<Option<Result<(), String>>>,
}

struct Inner {
    keep: Arc<dyn Keep>,
    all: Mutex<Vec<Arc<One>>>,
    under: Mutex<HashMap<String, Under>>,
    /// A sign-in begins, or a removal goes on, one at a time.
    turn: Mutex<()>,
}

impl Inner {
    /// Offers the tools of `server`, in place of what was there under its name.
    fn add(&self, server: &Server, rt: &tokio::runtime::Handle) -> Arc<One> {
        let one = One::start(server.clone(), self.keep.clone(), rt);
        let mut all = held(&self.all);
        all.retain(|o| o.server.name() != server.name());
        all.push(one.clone());
        all.sort_by(|a, b| a.server.name().cmp(b.server.name()));
        one
    }
}

/// The servers derm can sign in to, and those it is signed in to.
pub struct Remotes {
    rt: Runtime,
    known: Vec<Server>,
    inner: Arc<Inner>,
}

impl Remotes {
    /// `known`: the servers that can be added. Those with a sign-in in `keep` are there at
    /// once, and so is one whose sign-in cannot be read now.
    pub fn new(known: Vec<Server>, keep: Arc<dyn Keep>) -> Result<Remotes, String> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("derm-daemon-tools")
            .enable_all()
            .build()
            .map_err(|e| format!("no threads for the tools: {e}"))?;
        let there = known.iter().filter(|s| there_is(s, &keep) != Ok(None));
        let one = |s: &Server| One::start(s.clone(), keep.clone(), rt.handle());
        let all = Mutex::new(there.map(one).collect());
        let inner = Arc::new(Inner {
            keep,
            all,
            under: Mutex::default(),
            turn: Mutex::default(),
        });
        Ok(Remotes { rt, known, inner })
    }

    pub(super) fn sources(&self) -> Vec<Arc<dyn Source>> {
        let all = held(&self.inner.all);
        all.iter().map(|o| o.clone() as Arc<dyn Source>).collect()
    }

    fn known(&self, name: &str) -> Result<Server, String> {
        let server = self.known.iter().find(|s| s.name() == name);
        server.cloned().ok_or_else(|| {
            let names: Vec<&str> = self.known.iter().map(Server::name).collect();
            format!("derm knows no such tool; it knows {}", names.join(", "))
        })
    }

    /// Ends a sign-in to `server` that is under way. What it had kept by then counts.
    fn end(&self, server: &Server) {
        let Some(old) = held(&self.inner.under).remove(server.name()) else {
            return;
        };
        old.task.abort();
        let _ = self.rt.block_on(old.task);
        let there = held(&self.inner.all)
            .iter()
            .any(|o| o.server.name() == server.name());
        if !there && there_is(server, &self.inner.keep) != Ok(None) {
            self.inner.add(server, self.rt.handle());
        }
    }

    /// Starts a sign-in to `name`, in place of one that is under way: the page for the
    /// browser, and the sign-in's id for [`Remotes::signed`].
    pub(super) fn sign_in(&self, name: &str) -> Result<Value, String> {
        let server = self.known(name)?;
        let id = uuid::Uuid::new_v4().to_string();
        let (tell_page, page) = std::sync::mpsc::channel();
        let (tell_end, ended) = tokio::sync::watch::channel(None);
        let turn = held(&self.inner.turn);
        self.end(&server);
        let mut under = held(&self.inner.under);
        let (inner, its, rt) = (self.inner.clone(), id.clone(), self.rt.handle().clone());
        let task = self.rt.spawn(async move {
            let shown = tell_page.clone();
            let open = move |page: &str| {
                let page = Ok(page.to_string());
                shown.send(page).map_err(|_| "nobody waits".to_string())
            };
            let keep = inner.keep.clone();
            let done = sign_in(&server, keep, identity::DOCUMENT, open, IN_THE_BROWSER);
            let done = done.await.map(|_| ()).map_err(|e| e.to_string());
            if done.is_ok() {
                // Under this lock a removal or a newer sign-in has ended this task, or
                // has not begun.
                let one = {
                    let under = held(&inner.under);
                    let still = under.get(server.name()).is_some_and(|u| u.id == its);
                    still.then(|| inner.add(&server, &rt))
                };
                if let Some(one) = one {
                    one.tried_once(tokio::time::Instant::now() + FIRST_LIST)
                        .await;
                }
            }
            if let Err(why) = &done {
                let _ = tell_page.send(Err(why.clone()));
            }
            let _ = tell_end.send(Some(done));
        });
        let new = Under {
            id: id.clone(),
            task,
            ended,
        };
        under.insert(name.to_string(), new);
        drop(under);
        drop(turn);
        match page.recv_timeout(PAGE_LIMIT) {
            Ok(page) => Ok(json!({"page": page?, "id": id})),
            Err(_) => Err("the sign-in was ended, or the server took too long".into()),
        }
    }

    /// Waits for the end of the sign-in `id` to `name`.
    pub(super) fn signed(&self, name: &str, id: &str) -> Result<Value, String> {
        let ended = {
            let under = held(&self.inner.under);
            let its = under.get(name).filter(|u| u.id == id);
            its.map(|u| u.ended.clone())
        };
        let mut ended = ended.ok_or("no such sign-in is under way")?;
        self.rt.block_on(async {
            let end = ended.wait_for(Option::is_some).await;
            let end = end.map(|e| e.clone().expect("some"));
            end.unwrap_or_else(|_| Err("another sign-in or a removal ended this one".into()))
        })?;
        Ok(json!({"name": name}))
    }

    /// Each tool with a sign-in, and how it is.
    pub(super) fn added(&self) -> Value {
        let all: Vec<Arc<One>> = held(&self.inner.all).clone();
        let known: Vec<&str> = self.known.iter().map(Server::name).collect();
        json!({"tools": all.iter().map(|o| o.state()).collect::<Vec<_>>(), "known": known})
    }

    /// Ends the tool and deletes its sign-in. Whether there was one.
    pub(super) fn remove(&self, name: &str) -> Result<Value, String> {
        let server = self.known(name)?;
        let _turn = held(&self.inner.turn);
        self.end(&server);
        let was = self.rt.block_on(sign_out(&server, &self.inner.keep))?;
        held(&self.inner.all).retain(|o| o.server.name() != name);
        Ok(json!({"name": name, "was": was}))
    }
}
