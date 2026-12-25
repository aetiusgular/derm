//! A sign-in against stand-in servers on this machine: what it asks, what it refuses, what
//! it keeps and what it shows.

#[allow(dead_code)]
mod stand_in;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use derm_remote::{sign_in, sign_out, there_is, Fault, Keep, Remote, Server, Signed};
use serde_json::{json, Value};
use stand_in::{visit, Like, Pair};

/// A place in memory.
#[derive(Default)]
struct Mem {
    all: Mutex<HashMap<String, Vec<u8>>>,
    /// So many writes fail from now on.
    fails: Mutex<u32>,
}

impl Keep for Mem {
    fn load(&self, name: &str) -> Result<Option<Vec<u8>>, String> {
        Ok(self.all.lock().unwrap().get(name).cloned())
    }
    fn save(&self, name: &str, what: &[u8]) -> Result<(), String> {
        let mut fails = self.fails.lock().unwrap();
        if *fails > 0 {
            *fails -= 1;
            return Err("the place is full".into());
        }
        self.all.lock().unwrap().insert(name.into(), what.into());
        Ok(())
    }
    fn remove(&self, name: &str) -> Result<bool, String> {
        Ok(self.all.lock().unwrap().remove(name).is_some())
    }
}

fn run<T>(what: impl std::future::Future<Output = T>) -> T {
    let mut rt = tokio::runtime::Builder::new_multi_thread();
    let rt = rt.worker_threads(2).enable_all().build();
    rt.unwrap().block_on(what)
}

/// What is kept for the tool.
fn text(keep: &Mem) -> String {
    let what = keep.load("tool").unwrap().unwrap_or_default();
    String::from_utf8(what).unwrap()
}

const LIMIT: Duration = Duration::from_secs(20);

fn there(pair: &Pair) -> Server {
    Server::new("tool", &pair.url()).unwrap()
}

fn signed(pair: &Pair, keep: &Arc<Mem>, document: Option<&str>) -> Result<Signed, Fault> {
    let open = |page: &str| {
        visit(&pair.allow(page));
        Ok(())
    };
    run(sign_in(&there(pair), keep.clone(), document, open, LIMIT))
}

/// Two stand-ins and a sign-in between them.
fn start(like: Like) -> (Pair, Arc<Mem>) {
    let (pair, keep) = (Pair::start(like), Arc::new(Mem::default()));
    signed(&pair, &keep, None).unwrap();
    (pair, keep)
}

async fn refused(server: &Server, keep: &Arc<Mem>) -> Fault {
    let remote = Remote::open(server, keep.clone()).await;
    remote.err().expect("it was opened")
}

/// Nothing that can be shown holds a token, a code or a server's own words.
fn shows_nothing(pair: &Pair, e: &Fault) {
    let shown = format!("{e} {e:?}");
    let more = ["secret words".to_string(), "dummy".to_string()];
    for secret in pair.secrets().iter().chain(&more) {
        assert!(!shown.contains(secret), "{shown}");
    }
}

fn state(good: &str) -> &str {
    let after = good.split("state=").nth(1).unwrap();
    after.split('&').next().unwrap()
}

#[test]
fn a_sign_in_is_kept_and_a_new_process_lists_and_calls_with_it() {
    let (pair, keep) = (Pair::start(Like::default()), Arc::new(Mem::default()));
    let done = signed(&pair, &keep, None).unwrap();
    assert_eq!(done.from, pair.signin);
    assert!(done.renews && !done.by_document);
    assert_eq!(done.lasts, Some(Duration::from_secs(3600)));
    assert_eq!(
        pair.asked("POST /register derm"),
        1,
        "{:#?}",
        pair.requests()
    );
    // What the server says of the person is not kept.
    assert!(text(&keep).contains("dummy-access-1"));
    assert!(!text(&keep).contains("person@"));

    run(async {
        let remote = Remote::open(&there(&pair), keep.clone()).await.unwrap();
        let tools = remote.tools().await.unwrap();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["read_a", "read_b", "write_c"]);
        let good = remote.call("read_a", json!({"q": 1}), LIMIT).await.unwrap();
        assert!(!good.failed && good.result["content"][0]["text"] == "private words");
        let bad = remote.call("read_b", Value::Null, LIMIT).await.unwrap();
        assert!(bad.failed);
        remote.close().await;
    });
}

#[test]
fn derm_is_known_by_its_document_where_a_server_takes_one() {
    let document = "https://derm.example/client.json";
    let like = Like {
        document: true,
        ..Like::default()
    };
    let (pair, keep) = (Pair::start(like), Arc::new(Mem::default()));
    let done = signed(&pair, &keep, Some(document)).unwrap();
    assert!(done.by_document && text(&keep).contains(document));
    assert_eq!(pair.asked("/register"), 0);

    // One that knows only registration gets a registration.
    let (pair, keep) = (Pair::start(Like::default()), Arc::new(Mem::default()));
    let done = signed(&pair, &keep, Some(document)).unwrap();
    assert!(!done.by_document);
    assert_eq!(pair.asked("/register"), 1);

    // One that takes neither: no browser opens.
    let like = Like {
        registration: false,
        ..Like::default()
    };
    let (pair, keep) = (Pair::start(like), Arc::new(Mem::default()));
    let open = |_: &str| panic!("a browser was opened");
    let e = run(sign_in(&there(&pair), keep, None, open, LIMIT)).unwrap_err();
    assert_eq!(e.step, "registering derm with the sign-in server");
}

/// The public document (`tests/derm.json` is a copy of what is served) names itself by the
/// address that derm gives, and only what derm does.
#[test]
fn derms_document_is_the_one_it_names() {
    let at = derm_remote::identity::DOCUMENT.expect("derm has a document");
    let url = reqwest::Url::parse(at).unwrap();
    assert!(url.scheme() == "https" && url.path().len() > 1 && url.fragment().is_none());
    let text = include_str!("derm.json");
    let document: Value = serde_json::from_str(text).unwrap();
    assert_eq!(document["client_id"], at);
    assert_eq!(document["client_name"], derm_remote::identity::NAME);
    assert_eq!(
        document["redirect_uris"],
        json!(["http://127.0.0.1/callback"])
    );
    assert_eq!(document["token_endpoint_auth_method"], "none");
    let (pair, keep) = (Pair::start(Like::default()), Arc::new(Mem::default()));
    let open = |page: &str| {
        let back = pair.allow(page);
        let mut back = reqwest::Url::parse(&back).unwrap();
        // A server leaves the port of this machine's own address out (RFC 8252, 7.3).
        back.set_port(None).unwrap();
        back.set_query(None);
        assert_eq!(document["redirect_uris"][0], back.as_str());
        Err("enough".to_string())
    };
    let _ = run(sign_in(&there(&pair), keep, None, open, LIMIT));
}

#[test]
fn a_renewal_keeps_the_new_pair_and_uses_it() {
    for rotates in [true, false] {
        let (pair, keep) = start(Like {
            rotates,
            ..Like::default()
        });
        run(async {
            for n in 2..=3 {
                let remote = Remote::open(&there(&pair), keep.clone()).await.unwrap();
                pair.ends_all();
                remote.renew().await.unwrap();
                let kept = text(&keep);
                assert!(kept.contains(&format!("dummy-access-{n}")), "{kept}");
                let renewal = format!("dummy-renewal-{}", if rotates { n } else { 1 });
                assert!(kept.contains(&renewal), "{kept}");
                assert_eq!(remote.tools().await.unwrap().len(), 3);
                remote.close().await;
            }
        });
    }
}

#[test]
fn a_sign_in_at_its_end_is_renewed_by_itself() {
    let (pair, keep) = start(Like {
        lasts: 1,
        ..Like::default()
    });
    pair.like.lock().unwrap().lasts = 3600;
    std::thread::sleep(Duration::from_millis(1200));
    run(async {
        let remote = Remote::open(&there(&pair), keep.clone()).await.unwrap();
        assert_eq!(remote.tools().await.unwrap().len(), 3);
        assert_eq!(pair.asked("refresh_token"), 1);
        // Ended at the server before its time: the same.
        pair.ends_all();
        assert!(
            !remote
                .call("read_a", Value::Null, LIMIT)
                .await
                .unwrap()
                .failed
        );
        assert_eq!(pair.asked("refresh_token"), 2);
    });
    assert!(text(&keep).contains("dummy-renewal-3"));
}

#[test]
fn a_refused_renewal_asks_for_a_new_sign_in_and_is_not_tried_again() {
    let (pair, keep) = start(Like {
        refuses_renewal: true,
        ..Like::default()
    });
    run(async {
        let remote = Remote::open(&there(&pair), keep.clone()).await.unwrap();
        let e = remote.renew().await.unwrap_err();
        assert!(e.sign_in_again && e.why.contains("invalid_grant"), "{e}");
        shows_nothing(&pair, &e);
        let e = remote.renew().await.unwrap_err();
        assert!(e.sign_in_again, "{e}");
        let e = refused(&there(&pair), &keep).await;
        assert!(e.sign_in_again, "{e}");
    });
    assert_eq!(pair.asked("refresh_token"), 1);
}

#[test]
fn a_sign_in_server_that_is_unwell_ends_no_sign_in() {
    let (pair, keep) = start(Like::default());
    let before = text(&keep);
    pair.like.lock().unwrap().unwell = true;
    run(async {
        let remote = Remote::open(&there(&pair), keep.clone()).await.unwrap();
        let e = remote.renew().await.unwrap_err();
        assert!(!e.sign_in_again, "{e}");
        shows_nothing(&pair, &e);
        assert_eq!(text(&keep), before);
        pair.like.lock().unwrap().unwell = false;
        remote.renew().await.unwrap();
    });
}

#[test]
fn a_renewal_that_cannot_be_kept_at_once_is_not_lost() {
    let (pair, keep) = start(Like::default());
    run(async {
        let remote = Remote::open(&there(&pair), keep.clone()).await.unwrap();
        *keep.fails.lock().unwrap() = 2;
        remote.renew().await.unwrap();
        assert!(text(&keep).contains("dummy-renewal-2"));
        *keep.fails.lock().unwrap() = 9;
        let e = remote.renew().await.unwrap_err();
        assert_eq!(e.why, "the place is full");
    });
}

#[test]
fn an_answer_that_names_another_sign_in_server_gives_no_code_away() {
    for iss in [Some("https://other.example"), None] {
        let (pair, keep) = (Pair::start(Like::default()), Arc::new(Mem::default()));
        let open = |page: &str| {
            let mut back = reqwest::Url::parse(&pair.allow(page)).unwrap();
            let its: Vec<(String, String)> = back.query_pairs().into_owned().collect();
            let its = its.into_iter().filter(|(k, _)| k != "iss");
            let other = iss.map(|i| ("iss".to_string(), i.to_string()));
            let its: Vec<_> = its.chain(other).collect();
            back.query_pairs_mut().clear().extend_pairs(its);
            visit(back.as_str());
            Ok(())
        };
        let e = run(sign_in(&there(&pair), keep.clone(), None, open, LIMIT)).unwrap_err();
        assert_eq!(e.step, "taking the sign-in", "{e}");
        assert!(e.why.contains("name"), "{e}");
        shows_nothing(&pair, &e);
        assert_eq!(pair.asked("/token"), 0);
        assert_eq!(text(&keep), "");
    }
}

#[test]
fn only_the_answer_to_this_sign_in_counts() {
    let (pair, keep) = (Pair::start(Like::default()), Arc::new(Mem::default()));
    let others = Mutex::new(Vec::new());
    let open = |page: &str| {
        let good = pair.allow(page);
        let (back, state) = (good.split('?').next().unwrap(), state(&good));
        // An idle connection, as browsers open one, holds nothing up.
        let port = reqwest::Url::parse(&good).unwrap().port().unwrap();
        let idle = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        std::mem::forget(idle);
        for bad in [
            format!("{back}?code=x&state=other"),
            format!("{back}?code=x"),
            format!("{back}?error=access_denied&state=other"),
            format!("{back}?code=x&state={state}&state=other"),
            format!("{back}?code=x&code=y&state={state}"),
            format!("{back}?state={state}"),
            format!("{}?code=x&state={state}", back.replace("callback", "other")),
        ] {
            others.lock().unwrap().push(visit(&bad));
        }
        std::thread::sleep(Duration::from_millis(400));
        visit(&good);
        Ok(())
    };
    run(sign_in(&there(&pair), keep.clone(), None, open, LIMIT)).unwrap();
    for other in others.into_inner().unwrap() {
        assert!(other.join().unwrap().starts_with("HTTP/1.1 404"));
    }
    assert!(text(&keep).contains("dummy-access-1"));
}

#[test]
fn no_answer_and_a_no_end_the_wait_and_keep_what_was_there() {
    let (pair, keep) = start(Like::default());
    let before = text(&keep);
    let begun = std::time::Instant::now();
    let limit = Duration::from_secs(2);
    let none = |_: &str| Ok(());
    let e = run(sign_in(&there(&pair), keep.clone(), None, none, limit)).unwrap_err();
    assert_eq!(
        e.to_string(),
        "waiting for the browser: no answer within 2 seconds"
    );
    assert!(begun.elapsed() < Duration::from_secs(10));

    let open = |page: &str| {
        let good = pair.allow(page);
        let (back, state) = (good.split('?').next().unwrap(), state(&good));
        let more = "error_description=secret%20words";
        visit(&format!("{back}?error=access_denied&{more}&state={state}"));
        Ok(())
    };
    let e = run(sign_in(&there(&pair), keep.clone(), None, open, LIMIT)).unwrap_err();
    assert_eq!(e.why, "it was not allowed on the server's page");
    let open = |_: &str| Err("no browser".to_string());
    let e = run(sign_in(&there(&pair), keep.clone(), None, open, LIMIT)).unwrap_err();
    assert_eq!(e.to_string(), "opening the browser: no browser");
    assert_eq!(text(&keep), before);
}

#[test]
fn a_sign_in_goes_only_to_the_server_it_is_for() {
    let (pair, keep) = start(Like::default());
    let other = Pair::start(Like::default());
    run(async {
        // The same name at another address, as a changed file would have it.
        let e = refused(&there(&other), &keep).await;
        assert_eq!(e.why, "the sign-in that is kept is for another address");
        assert!(other.requests().is_empty());

        // The server names another sign-in server than the one that gave it.
        let moved = text(&keep).replace(&pair.signin, &other.signin);
        keep.save("tool", moved.as_bytes()).unwrap();
        let e = refused(&there(&pair), &keep).await;
        assert_eq!(e.why, "the answer names another sign-in server");
        assert_eq!((text(&keep), other.asked("/token")), (moved, 0));

        keep.save("tool", b"{\"v\":1,\"url\":\"dummy-access-1\"}")
            .unwrap();
        let e = refused(&there(&pair), &keep).await;
        assert_eq!(e.why, "the sign-in that is kept cannot be read");
        keep.remove("tool").unwrap();
        assert!(refused(&there(&pair), &keep).await.sign_in_again);
    });
}

/// What is kept once `act` has run in the middle of a renewal.
fn in_a_renewal(act: impl FnOnce(&Pair, &Arc<Mem>) + Send + 'static) -> (Pair, Arc<Mem>) {
    let (pair, keep) = start(Like::default());
    pair.like.lock().unwrap().renews_in = 1000;
    std::thread::scope(|s| {
        s.spawn(|| {
            run(async {
                let remote = Remote::open(&there(&pair), keep.clone()).await.unwrap();
                let _ = remote.renew().await;
            })
        });
        while pair.asked("refresh_token") == 0 {
            std::thread::sleep(Duration::from_millis(10));
        }
        act(&pair, &keep);
    });
    (pair, keep)
}

#[test]
fn a_renewal_under_way_puts_nothing_back_over_a_removal_or_a_new_sign_in() {
    let (pair, keep) = in_a_renewal(|pair, keep| {
        let place: Arc<dyn Keep> = keep.clone();
        assert!(run(sign_out(&there(pair), &place)).unwrap());
    });
    assert_eq!(text(&keep), "");
    let place: Arc<dyn Keep> = keep.clone();
    assert_eq!(there_is(&there(&pair), &place), Ok(None));

    let (pair, keep) = in_a_renewal(|pair, keep| {
        signed(pair, keep, None).unwrap();
    });
    assert!(text(&keep).contains("dummy-client-2"), "{}", text(&keep));
    let place: Arc<dyn Keep> = keep.clone();
    assert_eq!(there_is(&there(&pair), &place), Ok(Some(true)));
}

#[test]
fn a_renewal_goes_on_where_nobody_waits_for_it_any_more() {
    let (pair, keep) = start(Like::default());
    pair.like.lock().unwrap().renews_in = 500;
    run(async {
        let remote = Remote::open(&there(&pair), keep.clone()).await.unwrap();
        let waits = Duration::from_millis(200);
        assert!(tokio::time::timeout(waits, remote.renew()).await.is_err());
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(text(&keep).contains("dummy-renewal-2"));
    });
}

#[test]
fn a_server_tells_that_its_tools_changed() {
    let (pair, keep) = start(Like::default());
    let told = Arc::new(Mutex::new(0));
    let count = told.clone();
    run(async {
        let tell = move || *count.lock().unwrap() += 1;
        let remote = Remote::open_and_tell(&there(&pair), keep, tell).await;
        let remote = remote.unwrap();
        assert!(remote.is_open());
        remote.ready().await.unwrap();
        let done = remote.call("write_c", Value::Null, LIMIT).await.unwrap();
        assert!(!done.failed);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(*told.lock().unwrap(), 1);
    });
}

#[test]
fn a_sign_in_is_sent_to_no_address_that_others_can_read() {
    let open_to_all = Some("http://a.test/token");
    let (pair, keep) = (Pair::start(Like::default()), Arc::new(Mem::default()));
    pair.like.lock().unwrap().token_at = open_to_all;
    let e = signed(&pair, &keep, None).unwrap_err();
    assert_eq!(e.why, "the sign-in server's address is not https");
    // The same where it says so only after the sign-in.
    let (pair, keep) = start(Like::default());
    pair.like.lock().unwrap().token_at = open_to_all;
    let e = run(refused(&there(&pair), &keep));
    assert_eq!(e.why, "the sign-in server's address is not https");
}

/// The SDK's own log lines hold codes and what servers wrote. They are left out of the
/// program, so that no reader of logs can be given them.
#[test]
fn the_sdk_writes_no_log() {
    let most = tracing::level_filters::STATIC_MAX_LEVEL;
    assert_eq!(most, tracing::level_filters::LevelFilter::OFF);
}

#[test]
fn what_is_no_name_and_no_safe_address_is_refused() {
    for name in ["", "A", "a__b", "_a", "a_", "a-b", "a/b", "../a"] {
        assert!(Server::new(name, "https://a.test").is_err(), "{name}");
    }
    for url in [
        "http://a.test/mcp",
        "http://localhost.a.test/",
        "ftp://a.test/",
        "https://me:pw@a.test/",
        "https://a.test/#x",
        "file:///a",
        "a.test",
    ] {
        assert!(Server::new("a", url).is_err(), "{url}");
    }
    for (name, url) in derm_remote::KNOWN {
        let known = derm_remote::known(name).unwrap();
        assert_eq!(known, Server::new(name, url).unwrap());
    }
}

#[cfg(unix)]
#[test]
fn a_folder_keeps_a_sign_in_from_others() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    let unique = format!(
        "derm-remote-{}-{}",
        std::process::id(),
        unique.unwrap().as_nanos()
    );
    let top = std::env::temp_dir().join(unique);
    let (dir, file) = (top.join("in"), top.join("in/a.signin"));
    let mode = |p| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let set = |p, m| std::fs::set_permissions(p, PermissionsExt::from_mode(m)).unwrap();
    let keep = derm_remote::Folder::new(&dir).unwrap();
    assert_eq!(keep.load("a").unwrap(), None);
    keep.save("a", b"one").unwrap();
    std::fs::write(dir.join("a.new"), "cut off").unwrap();
    keep.save("a", b"two").unwrap();
    assert_eq!(keep.load("a").unwrap().unwrap(), b"two");
    assert_eq!((mode(&dir), mode(&file)), (0o700, 0o600));
    assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
    // Open to others, or a link to another file: refused.
    set(&file, 0o644);
    assert!(keep.load("a").is_err());
    std::fs::write(top.join("other"), "x").unwrap();
    symlink(top.join("other"), dir.join("b.signin")).unwrap();
    assert!(keep.load("b").is_err());
    assert!(keep.remove("a").unwrap() && !keep.remove("a").unwrap());
    set(&dir, 0o755);
    assert!(derm_remote::Folder::new(&dir).is_err());
    std::fs::remove_file(dir.join("b.signin")).unwrap();
    std::fs::remove_file(top.join("other")).unwrap();
    std::fs::remove_dir(&dir).unwrap();
    std::fs::remove_dir(&top).unwrap();
}

/// The program for the try on a Mac, against the stand-ins: its last line, and that it
/// shows no token, no code and nothing that a tool or a server wrote.
#[cfg(all(unix, not(target_os = "macos")))]
#[test]
fn the_program_for_a_try_says_how_it_went_and_shows_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let exe = std::env::current_exe().unwrap();
    let exe = exe
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples/signin_try");
    let top = std::env::temp_dir().join(format!("derm-signin-try-{}", std::process::id()));
    std::fs::create_dir(&top).unwrap();
    let (browser, page) = (top.join("browser"), top.join("page"));
    let script = format!("#!/bin/sh\nprintf %s \"$1\" > {}\n", page.display());
    std::fs::write(&browser, script).unwrap();
    std::fs::set_permissions(&browser, PermissionsExt::from_mode(0o755)).unwrap();
    let try_it = |pair: &Pair, verb: &str, tool: &str| {
        let mut run = std::process::Command::new(&exe);
        run.args([verb, "exa"])
            .env("SIGNIN_TRY_FOLDER", top.join("kept"));
        run.env("SIGNIN_TRY_AT", pair.url())
            .env("SIGNIN_TRY_TOOL", tool);
        run.env("SIGNIN_TRY_BROWSER", &browser);
        let mut run = run.stdout(std::process::Stdio::piped()).spawn().unwrap();
        while verb != "check" && verb != "remove" && run.try_wait().unwrap().is_none() {
            let there = std::fs::read_to_string(&page).unwrap_or_default();
            if there.contains("&state=") || there.contains("?") && there.contains("state=") {
                std::fs::remove_file(&page).unwrap();
                visit(&pair.allow(&there));
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let out = run.wait_with_output().unwrap();
        let out = String::from_utf8(out.stdout).unwrap();
        for secret in pair
            .secrets()
            .iter()
            .map(String::as_str)
            .chain(["words", "state="])
        {
            assert!(!out.contains(secret), "{out}");
        }
        // Of the sign-in server only its host, not its own text.
        assert!(!out.contains("http://"), "{out}");
        out
    };
    let ends = |out: &str, with: &str| {
        let last = out.lines().last().unwrap();
        assert!(last.starts_with(with), "{out}");
    };
    let pair = Pair::start(Like::default());
    ends(
        &try_it(&pair, "check", "read_a"),
        "SIGN-IN TRY FAIL: check exa, reading the sign-in: there is none",
    );
    let out = try_it(&pair, "add", "");
    ends(&out, "SIGN-IN TRY PASS: add exa");
    // Before the browser opens, since a click cannot be taken back.
    let warned = out.find("press Deny").expect("no warning");
    assert!(warned < out.find("Your browser opens").unwrap(), "{out}");
    assert!(out.contains("Signed in by 127.0.0.1."), "{out}");
    let out = try_it(&pair, "check", "read_a");
    ends(&out, "SIGN-IN TRY PASS: check exa");
    assert!(out.contains("3 tools: read_a, read_b, write_c."), "{out}");
    assert_eq!(pair.asked("refresh_token"), 1);
    ends(
        &try_it(&pair, "check", "read_b"),
        "SIGN-IN TRY FAIL: check exa, calling read_b",
    );
    ends(
        &try_it(&pair, "check", "write_c"),
        "SIGN-IN TRY COULD NOT TELL: check exa, calling write_c",
    );
    ends(
        &try_it(&pair, "check", "gone"),
        "SIGN-IN TRY COULD NOT TELL: check exa, calling gone",
    );
    assert_eq!(pair.asked("tools/call"), 2);
    pair.like.lock().unwrap().says_nothing = true;
    ends(
        &try_it(&pair, "check", "read_a"),
        "SIGN-IN TRY FAIL: check exa, calling read_a: it answered nothing",
    );
    pair.like.lock().unwrap().says_nothing = false;
    pair.like.lock().unwrap().refuses_renewal = true;
    let out = try_it(&pair, "check", "read_a");
    ends(&out, "SIGN-IN TRY FAIL: check exa");
    assert!(out.contains("(invalid_grant)"), "{out}");
    for said in ["Deleted.", "There was none."] {
        let out = try_it(&pair, "remove", "");
        ends(&out, "SIGN-IN TRY PASS: remove exa");
        assert!(out.contains(said), "{out}");
    }
    // As whom it asks is said before the browser opens.
    let like = Like {
        document: true,
        ..Like::default()
    };
    let pair = Pair::start(like);
    for (verb, who) in [("add", "its document"), ("register", "a registration")] {
        let out = try_it(&pair, verb, "");
        ends(&out, &format!("SIGN-IN TRY PASS: {verb} exa"));
        let said = out.find(&format!("derm is known there by {who}"));
        assert!(said < out.find("Signed in by") && said.is_some(), "{out}");
    }
    assert_eq!(pair.asked("/register"), 1);
    try_it(&pair, "remove", "");
    std::fs::remove_dir(top.join("kept")).unwrap();
    std::fs::remove_file(&browser).unwrap();
    std::fs::remove_dir(&top).unwrap();
}
