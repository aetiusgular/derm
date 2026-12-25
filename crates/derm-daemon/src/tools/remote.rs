//! The remote servers that a person signed in to: a [`Source`] for each, and the sign-in,
//! the list and the removal behind `derm tools`.
//!
//! A server is one of the person's tools for as long as there is a sign-in to it; nothing
//! else says which they are. Only this process reads or writes a sign-in (`derm-remote`),
//! and none leaves it: `derm tools` gets the page for the browser, a name and a state.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use derm_remote::{identity, sign_in, sign_out, there_is, Fault, Keep, Remote, Server};
use serde_json::{json, Value};
use tokio::runtime::Runtime;

use super::{held, Source};

/// How long the person has in the browser.
const IN_THE_BROWSER: Duration = Duration::from_secs(5 * 60);
/// How long the page for the browser may take to be known.
const PAGE_LIMIT: Duration = Duration::from_secs(90);
/// How soon a server that gave no list is asked again, at first and at most.
const AGAIN: Duration = Duration::from_secs(5);
const AGAIN_MOST: Duration = Duration::from_secs(5 * 60);

/// A number that no list had before, of whatever server.
fn another() -> u64 {
    static N: AtomicU64 = AtomicU64::new(1);
    N.fetch_add(1, Ordering::SeqCst)
}

/// When a list is asked for again.
#[derive(Default)]
struct Later {
    at: Option<Instant>,
    waits: Duration,
}

impl Later {
    /// After an attempt that ended like `how`. A sign-in at its end is not tried again.
    fn after<T>(&mut self, how: &Result<T, Fault>) {
        match how {
            Err(e) if !e.sign_in_again => {
                self.waits = (self.waits * 2).clamp(AGAIN, AGAIN_MOST);
                self.at = Some(Instant::now() + self.waits);
            }
            _ => *self = Later::default(),
        }
    }
}

/// One server with a sign-in.
struct One {
    server: Server,
    keep: Arc<dyn Keep>,
    rt: tokio::runtime::Handle,
    remote: tokio::sync::Mutex<Option<Arc<Remote>>>,
    changed: Arc<AtomicU64>,
    later: Mutex<Later>,
    /// Why it does not work now, where it does not.
    trouble: Mutex<Option<Fault>>,
}

impl One {
    fn new(server: Server, keep: Arc<dyn Keep>, rt: tokio::runtime::Handle) -> One {
        One {
            server,
            keep,
            rt,
            remote: tokio::sync::Mutex::default(),
            changed: Arc::new(AtomicU64::new(another())),
            later: Mutex::default(),
            trouble: Mutex::default(),
        }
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
        let changed = self.changed.clone();
        let tell = move || changed.store(another(), Ordering::SeqCst);
        let remote = Remote::open_and_tell(&self.server, self.keep.clone(), tell).await?;
        remote.ready().await?;
        let remote = Arc::new(remote);
        *place = Some(remote.clone());
        Ok(remote)
    }

    /// Notes how it went, and says a fault as the agent and the person read it.
    async fn went<T>(&self, how: Result<T, Fault>) -> Result<T, String> {
        let how = how.map_err(|e| {
            let said = match e.sign_in_again {
                true => format!(
                    "{e}. Sign in again: derm tools signin {}",
                    self.server.name()
                ),
                false => e.to_string(),
            };
            (e, said)
        });
        *held(&self.trouble) = how.as_ref().err().map(|(e, _)| e.clone());
        if how
            .as_ref()
            .is_err_and(|(e, _)| e.unreached || e.sign_in_again)
        {
            // The next one starts from what is kept.
            *self.remote.lock().await = None;
        }
        how.map_err(|(_, said)| said)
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

    fn list(&self) -> Result<Vec<Value>, String> {
        self.rt.block_on(async {
            let listed = async { self.connected().await?.tools().await }.await;
            held(&self.later).after(&listed);
            self.went(listed).await
        })
    }

    fn call(&self, tool: &str, arguments: Value, limit: Duration) -> Result<Value, String> {
        self.rt.block_on(async {
            let called = async {
                let remote = self.connected().await?;
                Ok(remote.call(tool, arguments, limit).await?.result)
            };
            let called = called.await;
            self.went(called).await
        })
    }

    fn changed(&self) -> u64 {
        let mut later = held(&self.later);
        if later.at.is_some_and(|at| at <= Instant::now()) {
            later.at = None;
            self.changed.store(another(), Ordering::SeqCst);
        }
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
        let one = |s: &Server| Arc::new(One::new(s.clone(), keep.clone(), rt.handle().clone()));
        let all = Mutex::new(there.map(one).collect());
        let inner = Arc::new(Inner {
            keep,
            all,
            under: Mutex::default(),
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

    /// Starts a sign-in to `name`, in place of one that is under way: the page for the
    /// browser, and the sign-in's id for [`Remotes::signed`].
    pub(super) fn sign_in(&self, name: &str) -> Result<Value, String> {
        let server = self.known(name)?;
        let id = uuid::Uuid::new_v4().to_string();
        let (tell_page, page) = std::sync::mpsc::channel();
        let (tell_end, ended) = tokio::sync::watch::channel(None);
        let mut under = held(&self.inner.under);
        if let Some(old) = under.remove(name) {
            old.task.abort();
        }
        let (inner, its, rt) = (self.inner.clone(), id.clone(), self.rt.handle().clone());
        let task = self.rt.spawn(async move {
            let shown = tell_page.clone();
            let open = move |page: &str| {
                let page = Ok(page.to_string());
                shown.send(page).map_err(|_| "nobody waits".to_string())
            };
            let keep = inner.keep.clone();
            let done = sign_in(
                &server,
                keep.clone(),
                identity::DOCUMENT,
                open,
                IN_THE_BROWSER,
            );
            let done = done.await.map(|_| ()).map_err(|e| e.to_string());
            if done.is_ok() {
                // Under this lock a removal or a newer sign-in has ended this task, or
                // has not begun.
                let under = held(&inner.under);
                if under.get(server.name()).is_some_and(|u| u.id == its) {
                    let mut all = held(&inner.all);
                    all.retain(|o| o.server.name() != server.name());
                    all.push(Arc::new(One::new(server.clone(), keep, rt)));
                    all.sort_by(|a, b| a.server.name().cmp(b.server.name()));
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
        let old = held(&self.inner.under).remove(name);
        if let Some(old) = old {
            old.task.abort();
            // Until it is over it could still keep what it was given.
            let _ = self.rt.block_on(old.task);
        }
        let was = self.rt.block_on(sign_out(&server, &self.inner.keep))?;
        held(&self.inner.all).retain(|o| o.server.name() != name);
        Ok(json!({"name": name, "was": was}))
    }
}
