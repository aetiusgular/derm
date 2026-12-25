use super::*;

/// What a command asked the daemon, opened and said, with these answers of the daemon's.
fn run(words: &[&str], answers: &[Value], opens: bool) -> (Vec<Value>, Vec<String>, String) {
    let (mut asked, mut answers) = (Vec::new(), answers.iter());
    let opened = std::cell::RefCell::new(Vec::new());
    let mut out = Vec::new();
    let mut ask = |line: Value, _: Duration| {
        asked.push(line);
        match answers.next().expect("it asked too often") {
            Value::String(no) => Err(no.clone()),
            yes => Ok(yes.clone()),
        }
    };
    let open = |page: &str| {
        opened.borrow_mut().push(page.to_string());
        opens
    };
    let world = World {
        ask: &mut ask,
        open: &open,
        out: &mut out,
    };
    let end = go(words, world);
    let mut out = String::from_utf8(out).unwrap();
    if let Err(why) = end {
        out += &format!("ERROR {why}");
    }
    (asked, opened.into_inner(), out)
}

fn has(names: &[&str]) -> Value {
    let one = |n: &&str| json!({"name": n, "server": "mcp.test", "state": "signed in"});
    json!({"tools": names.iter().map(one).collect::<Vec<_>>(), "known": ["exa", "vercel"]})
}

const PAGE: &str = "https://sign.test/authorize?state=s";

fn begun() -> Value {
    json!({"page": PAGE, "id": "i1", "first": "Never allow another program."})
}

#[test]
fn a_tool_is_added_in_the_browser_after_the_warning() {
    let (asked, opened, out) = run(&["add", "exa"], &[has(&[]), begun(), json!({})], true);
    let ops: Vec<&str> = asked.iter().map(|a| a["op"].as_str().unwrap()).collect();
    assert_eq!(ops, ["tools.added", "tools.signin", "tools.signed"]);
    assert_eq!(
        (&asked[2]["name"], &asked[2]["id"]),
        (&json!("exa"), &json!("i1"))
    );
    assert_eq!(opened, [PAGE]);
    let warned = out.find("Never allow").unwrap();
    assert!(warned < out.find("Your browser opens").unwrap(), "{out}");
    assert!(
        out.contains("Signed in to exa.") && !out.contains(PAGE),
        "{out}"
    );
}

#[test]
fn a_tool_that_is_there_is_signed_in_to_again_only_when_asked() {
    let (asked, opened, out) = run(&["add", "exa"], &[has(&["exa"])], true);
    assert_eq!((asked.len(), opened.len()), (1, 0));
    assert!(out.contains("derm tools signin exa"), "{out}");
    let (asked, _, _) = run(&["signin", "exa"], &[begun(), json!({})], true);
    assert_eq!(asked[0]["op"], "tools.signin");
}

#[test]
fn where_no_browser_opens_the_page_is_shown_and_a_no_is_said() {
    let no = json!("the daemon refused: waiting for the browser: no answer");
    let (_, _, out) = run(&["signin", "exa"], &[begun(), no], false);
    assert!(out.contains(PAGE), "{out}");
    assert!(
        out.ends_with("no answer") && !out.contains("Signed in"),
        "{out}"
    );
}

#[test]
fn the_list_and_a_removal_say_what_is() {
    let (_, _, out) = run(&["list"], &[has(&["exa"])], true);
    assert_eq!(
        out,
        "exa  mcp.test  signed in\nderm tools add can add: vercel\n"
    );
    let (asked, _, out) = run(&["remove", "exa"], &[json!({"was": true})], true);
    assert_eq!(asked, [json!({"op": "tools.remove", "name": "exa"})]);
    assert!(out.contains("deleted"), "{out}");
    let (_, _, out) = run(&["remove", "exa"], &[json!({"was": false})], true);
    assert!(out.starts_with("ERROR"), "{out}");
}

#[test]
fn other_words_are_a_usage_error() {
    let words = |v: &[&str]| v.iter().map(|w| w.to_string()).collect::<Vec<_>>();
    for bad in [
        &[][..],
        &["add"],
        &["list", "x"],
        &["add", "a", "b"],
        &["x"],
        &["list", "--x"],
    ] {
        assert_eq!(main(&words(bad)), 2, "{bad:?}");
    }
    assert_eq!(main(&words(&["--help"])), 0);
}
