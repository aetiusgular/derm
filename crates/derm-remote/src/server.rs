//! Which server a tool's name stands for.

use reqwest::Url;

/// The tools that derm knows by name, at the address where each asks for a sign-in.
pub const KNOWN: &[(&str, &str)] = &[
    ("context7", "https://mcp.context7.com/mcp/oauth"),
    ("exa", "https://mcp.exa.ai/mcp?login"),
    ("granola", "https://mcp.granola.ai/mcp"),
    ("hugging_face", "https://huggingface.co/mcp?login"),
    ("vercel", "https://mcp.vercel.com"),
];

/// A remote MCP server under the name its tools have in derm.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    name: String,
    url: Url,
}

impl Server {
    /// `name`: lower-case letters, digits and single `_`, a letter or a digit at both
    /// ends. `url`: `https`, or `http` on this machine's own address.
    pub fn new(name: &str, url: &str) -> Result<Server, String> {
        let end = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
        let good = name.len() <= 64
            && name.starts_with(end)
            && name.ends_with(end)
            && !name.contains("__")
            && name.chars().all(|c| end(c) || c == '_');
        if !good {
            return Err("a tool's name is lower-case letters, digits and single `_`".into());
        }
        let url = Url::parse(url).map_err(|_| "that is no address".to_string())?;
        if !safe(&url) {
            return Err("the address has to start with https://".into());
        }
        if !url.username().is_empty() || url.password().is_some() || url.fragment().is_some() {
            return Err("the address may hold no user, no password and no `#`".into());
        }
        let name = name.to_string();
        Ok(Server { name, url })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn url(&self) -> &Url {
        &self.url
    }
}

/// Whether what is sent there cannot be read on the way.
pub(crate) fn safe(url: &Url) -> bool {
    match url.scheme() {
        "https" => url.has_host(),
        "http" => matches!(url.host_str(), Some("127.0.0.1" | "[::1]")),
        _ => false,
    }
}

/// The server that derm knows as `name`.
pub fn known(name: &str) -> Option<Server> {
    let (name, url) = KNOWN.iter().find(|(n, _)| *n == name)?;
    Server::new(name, url).ok()
}
