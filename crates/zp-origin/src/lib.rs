//! Which logins belong to a web page (`docs/spec/extension.md` §5).
//!
//! The browser extension tells the vault daemon the origin of the page it is
//! about to fill. The daemon, not the extension, decides which logins match:
//! the same scheme, host and port ([`Match::Exact`]), or the same registrable
//! domain under the public suffix list, private section included
//! ([`Match::Site`]). Hosts are compared in their ASCII (Punycode) form, so a
//! look-alike domain never matches the domain it imitates.
//!
//! Nothing here reaches the network: the public suffix list is compiled in.

use std::net::IpAddr;

use url::{Host, Url};

/// The origin of a web page: what a browser reports as `URL.origin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    https: bool,
    host: String,
    port: u16,
}

/// Why an origin was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OriginError {
    /// Not of the form `scheme://host[:port]`.
    Malformed,
    /// A scheme other than `https` or `http`.
    Scheme,
}

impl core::fmt::Display for OriginError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            OriginError::Malformed => {
                f.write_str("the origin is not of the form scheme://host[:port]")
            }
            OriginError::Scheme => f.write_str("only https and http pages can be filled"),
        }
    }
}

impl std::error::Error for OriginError {}

/// How well a login matches a page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Match {
    /// The same registrable domain, another host.
    Site,
    /// The same scheme (or an upgrade from `http` to `https`), host and port.
    Exact,
}

impl Match {
    /// The word for it in the extension's messages.
    pub fn name(self) -> &'static str {
        match self {
            Match::Exact => "exact",
            Match::Site => "site",
        }
    }
}

impl Origin {
    /// Reads a page's origin as the browser gives it: `scheme://host[:port]`,
    /// nothing after it (a trailing `/` is tolerated).
    pub fn parse(text: &str) -> Result<Self, OriginError> {
        let url = Url::parse(text).map_err(|_| OriginError::Malformed)?;
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err(OriginError::Scheme),
        };
        let bare = url.path() == "/" && url.query().is_none() && url.fragment().is_none();
        if !bare || !url.username().is_empty() || url.password().is_some() {
            return Err(OriginError::Malformed);
        }
        Self::of(&url, https).ok_or(OriginError::Malformed)
    }

    /// The origin of a URL, as an AI agent names the page it wants to sign in
    /// to (`docs/spec/broker.md` §3.2): what follows the host and port is left
    /// out, and a URL without a scheme is taken as `https`. A URL with a user
    /// name or password in it is refused.
    pub fn of_url(text: &str) -> Result<Self, OriginError> {
        let text = text.trim();
        let with_scheme = if text.contains("://") {
            text.to_owned()
        } else {
            format!("https://{text}")
        };
        let url = Url::parse(&with_scheme).map_err(|_| OriginError::Malformed)?;
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err(OriginError::Scheme),
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err(OriginError::Malformed);
        }
        Self::of(&url, https).ok_or(OriginError::Malformed)
    }

    fn of(url: &Url, https: bool) -> Option<Self> {
        let host = match url.host()? {
            Host::Domain(domain) => domain.trim_end_matches('.').to_ascii_lowercase(),
            Host::Ipv4(address) => address.to_string(),
            Host::Ipv6(address) => format!("[{address}]"),
        };
        if host.is_empty() {
            return None;
        }
        Some(Self {
            https,
            host,
            port: url.port_or_known_default()?,
        })
    }

    /// The host, in ASCII.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Whether the page is served over `https`.
    pub fn is_https(&self) -> bool {
        self.https
    }

    /// The WebAuthn relying party identifier a page of this origin may use
    /// (`docs/spec/passkey.md` §8): `requested`, or the host if it is empty,
    /// when it is the host itself or a parent domain of it that is not a
    /// public suffix (private section included, as browsers do). Only for
    /// `https` pages, and for `http://localhost`, a secure context too; never
    /// for an IP address. `None` if the page may not use it.
    pub fn relying_party_id(&self, requested: &str) -> Option<String> {
        if self.host == "localhost" {
            let local = requested.is_empty() || requested.eq_ignore_ascii_case("localhost");
            return local.then(|| "localhost".to_owned());
        }
        if !self.https || !self.is_domain() {
            return None;
        }
        let rp_id = if requested.is_empty() {
            self.host.clone()
        } else {
            domain_name(requested)?
        };
        let site = self.site()?;
        let below = |parent: &str| {
            self.host
                .strip_suffix(parent)
                .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
        };
        // The relying party is the host or one of its parents, and the site
        // (the registrable domain) is that or one of its parents in turn: so
        // the relying party is never a public suffix.
        (below(&rp_id) && rp_id.ends_with(site) && rp_id.len() >= site.len()).then_some(rp_id)
    }

    /// The registrable domain of the host (eTLD+1), if the host is a domain
    /// name below a public suffix.
    pub fn site(&self) -> Option<&str> {
        if !self.is_domain() {
            return None;
        }
        psl::domain_str(&self.host)
    }

    /// Whether the host is a domain name with a dot (not an IP address, not
    /// `localhost` or another single label).
    fn is_domain(&self) -> bool {
        let bare = self.host.trim_start_matches('[').trim_end_matches(']');
        self.host.contains('.') && bare.parse::<IpAddr>().is_err()
    }

    /// Whether `other` belongs to the same site as this origin: the same
    /// registrable domain, or the same host where there is none. For the
    /// frames of one page (`docs/spec/extension.md` §7).
    pub fn same_site(&self, other: &Origin) -> bool {
        match (self.site(), other.site()) {
            (Some(mine), Some(theirs)) => mine == theirs,
            _ => self.host == other.host,
        }
    }

    /// How well the URL a login was saved with matches this page, if at all.
    /// A URL without a scheme is taken as `https`.
    pub fn matches(&self, saved: &str) -> Option<Match> {
        let saved = saved.trim();
        if saved.is_empty() {
            return None;
        }
        let with_scheme = if saved.contains("://") {
            saved.to_owned()
        } else {
            format!("https://{saved}")
        };
        let url = Url::parse(&with_scheme).ok()?;
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        let login = Self::of(&url, https)?;
        // A login saved for https is never filled into an http page; one
        // saved for http may be filled into the https page of its host.
        if login.https && !self.https {
            return None;
        }
        let ports_agree = if login.https == self.https {
            login.port == self.port
        } else {
            // An upgrade from http to https: the default ports of both.
            login.port == 80 && self.port == 443
        };
        if !ports_agree {
            return None;
        }
        if login.host == self.host {
            return Some(Match::Exact);
        }
        match (self.site(), login.site()) {
            (Some(page), Some(saved)) if page == saved => Some(Match::Site),
            _ => None,
        }
    }

    /// The best match among the URLs of one login.
    pub fn best_match<'a>(&self, urls: impl IntoIterator<Item = &'a str>) -> Option<Match> {
        urls.into_iter().filter_map(|url| self.matches(url)).max()
    }
}

/// The address of a page that ZeroPass opens to sign in for an AI agent
/// (`docs/spec/broker.md` §7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageAddress {
    /// Its origin.
    pub origin: Origin,
    /// Its path, from the `/` after the host and port on, as the URL spells
    /// it (percent-encoded); `/` for none.
    pub path: String,
    /// The whole address, as it is to be opened.
    pub url: String,
}

impl PageAddress {
    /// Reads the address of a web page: `https` or `http`, a URL without a
    /// scheme taken as `https`. A URL with a user name or password in it is
    /// refused. The fragment is left out, and the query too unless
    /// `keep_query`.
    pub fn parse(text: &str, keep_query: bool) -> Result<Self, OriginError> {
        let text = text.trim();
        let with_scheme = if text.contains("://") {
            text.to_owned()
        } else {
            format!("https://{text}")
        };
        let mut url = Url::parse(&with_scheme).map_err(|_| OriginError::Malformed)?;
        let https = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return Err(OriginError::Scheme),
        };
        if !url.username().is_empty() || url.password().is_some() {
            return Err(OriginError::Malformed);
        }
        let origin = Origin::of(&url, https).ok_or(OriginError::Malformed)?;
        url.set_fragment(None);
        if !keep_query {
            url.set_query(None);
        }
        Ok(Self {
            origin,
            path: url.path().to_owned(),
            url: url.into(),
        })
    }
}

/// A bare domain name as a page names it (for example a relying party
/// identifier), in the ASCII form a browser compares: lower case, Punycode
/// for international names. `None` for anything else: a port, a path,
/// credentials, an address, a trailing dot.
fn domain_name(text: &str) -> Option<String> {
    let bare = !text.is_empty()
        && !text.ends_with('.')
        && !text.chars().any(|c| {
            c.is_whitespace() || matches!(c, '/' | '\\' | ':' | '@' | '?' | '#' | '[' | ']' | '%')
        });
    if !bare {
        return None;
    }
    let url = Url::parse(&format!("https://{text}/")).ok()?;
    match url.host()? {
        Host::Domain(domain) if !domain.is_empty() => Some(domain.to_ascii_lowercase()),
        _ => None,
    }
}

impl core::fmt::Display for Origin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let scheme = if self.https { "https" } else { "http" };
        let default = if self.https { 443 } else { 80 };
        if self.port == default {
            write!(f, "{scheme}://{}", self.host)
        } else {
            write!(f, "{scheme}://{}:{}", self.host, self.port)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(origin: &str) -> Origin {
        Origin::parse(origin).unwrap()
    }

    #[test]
    fn only_bare_web_origins_are_accepted() {
        assert_eq!(page("https://Example.COM").host(), "example.com");
        assert_eq!(
            page("https://example.com/").to_string(),
            "https://example.com"
        );
        assert_eq!(
            page("http://example.com:8080").to_string(),
            "http://example.com:8080"
        );
        for bad in [
            "",
            "example.com",
            "https://example.com/login",
            "https://example.com/?a=1",
            "https://user@example.com",
            "https://",
        ] {
            assert_eq!(Origin::parse(bad), Err(OriginError::Malformed), "{bad:?}");
        }
        for scheme in [
            "ftp://example.com",
            "chrome-extension://abc",
            "file:///C:/x",
            "javascript:alert(1)",
        ] {
            assert!(Origin::parse(scheme).is_err(), "{scheme:?}");
        }
    }

    #[test]
    fn the_same_host_matches_exactly() {
        let bank = page("https://bank.example.com");
        assert_eq!(
            bank.matches("https://bank.example.com/login?next=/"),
            Some(Match::Exact)
        );
        assert_eq!(bank.matches("bank.example.com"), Some(Match::Exact));
        assert_eq!(bank.matches("HTTPS://BANK.EXAMPLE.COM"), Some(Match::Exact));
        assert_eq!(
            bank.matches("https://bank.example.com:443/"),
            Some(Match::Exact)
        );
    }

    #[test]
    fn another_host_of_the_same_registrable_domain_matches_the_site() {
        let login = page("https://login.example.co.uk");
        assert_eq!(
            login.matches("https://www.example.co.uk"),
            Some(Match::Site)
        );
        assert_eq!(login.matches("https://example.co.uk"), Some(Match::Site));
        // co.uk is a public suffix: another registrable domain.
        assert_eq!(login.matches("https://other.co.uk"), None);
    }

    #[test]
    fn look_alike_and_embedded_domains_do_not_match() {
        let real = page("https://example.com");
        // A Cyrillic "е" in place of the first Latin "e": in Punycode,
        // another domain.
        let unicode = "https://\u{0435}xample.com";
        let ascii = Url::parse(unicode).unwrap();
        let homograph = page(&format!("https://{}", ascii.host_str().unwrap()));
        assert!(homograph.host().starts_with("xn--"), "{}", homograph.host());
        assert_eq!(homograph.matches("https://example.com"), None);
        assert_eq!(real.matches(unicode), None);
        // The Unicode form of its own domain does match it.
        assert_eq!(homograph.matches(unicode), Some(Match::Exact));
        for evil in [
            "https://example.com.evil.net",
            "https://examp1e.com",
            "https://evil-example.com",
            "https://example.co",
        ] {
            assert_eq!(page(evil).matches("https://example.com"), None, "{evil}");
        }
    }

    #[test]
    fn https_is_never_downgraded_but_http_may_be_upgraded() {
        assert_eq!(
            page("http://example.com").matches("https://example.com"),
            None
        );
        assert_eq!(
            page("http://www.example.com").matches("https://example.com"),
            None
        );
        assert_eq!(
            page("https://example.com").matches("http://example.com"),
            Some(Match::Exact)
        );
        assert_eq!(
            page("http://example.com").matches("http://example.com"),
            Some(Match::Exact)
        );
    }

    #[test]
    fn ports_must_agree() {
        assert_eq!(
            page("https://example.com:8443").matches("https://example.com"),
            None
        );
        assert_eq!(
            page("https://example.com:8443").matches("https://example.com:8443/x"),
            Some(Match::Exact)
        );
        assert_eq!(
            page("https://example.com").matches("https://example.com:8443"),
            None
        );
    }

    #[test]
    fn users_of_shared_hosting_are_different_sites() {
        let alice = page("https://alice.github.io");
        assert_eq!(alice.matches("https://bob.github.io"), None);
        assert_eq!(
            alice.matches("https://alice.github.io/repo"),
            Some(Match::Exact)
        );
        // A public suffix itself is no site.
        assert_eq!(page("https://github.io").site(), None);
        assert_eq!(
            page("https://github.io").matches("https://alice.github.io"),
            None
        );
        assert_eq!(
            page("https://x.blogspot.com").matches("https://y.blogspot.com"),
            None
        );
    }

    #[test]
    fn addresses_and_single_labels_match_exactly_only() {
        assert_eq!(
            page("http://192.168.1.1").matches("http://192.168.1.1/admin"),
            Some(Match::Exact)
        );
        assert_eq!(
            page("http://192.168.1.1").matches("http://192.168.1.2"),
            None
        );
        assert_eq!(
            page("http://localhost:3000").matches("http://localhost:3000"),
            Some(Match::Exact)
        );
        assert_eq!(page("http://router").matches("http://other"), None);
        assert_eq!(
            page("https://[::1]").matches("https://[::1]/"),
            Some(Match::Exact)
        );
        assert_eq!(page("http://192.168.1.1").site(), None);
    }

    #[test]
    fn unreadable_saved_urls_match_nothing() {
        let example = page("https://example.com");
        for bad in [
            "",
            "   ",
            "ftp://example.com",
            "https://",
            "not a url at all",
        ] {
            assert_eq!(example.matches(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_best_of_several_urls_counts() {
        let login = page("https://login.example.com");
        assert_eq!(
            login.best_match([
                "https://other.org",
                "https://www.example.com",
                "https://login.example.com"
            ]),
            Some(Match::Exact)
        );
        assert_eq!(
            login.best_match(["https://www.example.com"]),
            Some(Match::Site)
        );
        assert_eq!(login.best_match(["https://other.org"]), None);
    }

    #[test]
    fn frames_of_one_site_are_recognised() {
        let top = page("https://www.example.com");
        assert!(top.same_site(&page("https://login.example.com")));
        assert!(!top.same_site(&page("https://evil.net")));
        assert!(!page("https://alice.github.io").same_site(&page("https://bob.github.io")));
        assert!(page("http://localhost:1").same_site(&page("http://localhost:2")));
    }

    #[test]
    fn a_page_may_use_its_host_or_a_parent_below_the_public_suffix_as_relying_party() {
        let login = page("https://login.example.co.uk");
        let rp = |origin: &Origin, requested: &str| origin.relying_party_id(requested);
        assert_eq!(rp(&login, "").as_deref(), Some("login.example.co.uk"));
        assert_eq!(
            rp(&login, "login.example.co.uk").as_deref(),
            Some("login.example.co.uk")
        );
        assert_eq!(
            rp(&login, "example.co.uk").as_deref(),
            Some("example.co.uk")
        );
        assert_eq!(
            rp(&login, "EXAMPLE.co.uk").as_deref(),
            Some("example.co.uk")
        );
        // Not a public suffix, not another site, not a child, not a lookalike.
        for refused in [
            "co.uk",
            "uk",
            "other.co.uk",
            "evil.login.example.co.uk",
            "gin.example.co.uk",
            "xample.co.uk",
            "example.co.uk.evil.net",
        ] {
            assert_eq!(rp(&login, refused), None, "{refused}");
        }
        // Anything but a bare domain name.
        for malformed in [
            "example.co.uk.",
            "example.co.uk:443",
            "https://example.co.uk",
            "example.co.uk/",
            "user@example.co.uk",
            " example.co.uk",
            "exam%70le.co.uk",
        ] {
            assert_eq!(rp(&login, malformed), None, "{malformed}");
        }
        // Users of shared hosting are not each other's relying party.
        let alice = page("https://alice.github.io");
        assert_eq!(rp(&alice, "").as_deref(), Some("alice.github.io"));
        assert_eq!(rp(&alice, "github.io"), None);
        // International names in their ASCII form.
        let idn = page("https://login.xn--bcher-kva.de");
        assert_eq!(rp(&idn, "BÜCHER.de").as_deref(), Some("xn--bcher-kva.de"));
    }

    #[test]
    fn relying_parties_need_a_secure_page_with_a_domain_name() {
        assert_eq!(page("http://example.com").relying_party_id(""), None);
        assert_eq!(page("https://192.0.2.1").relying_party_id(""), None);
        assert_eq!(
            page("https://192.0.2.1").relying_party_id("192.0.2.1"),
            None
        );
        assert_eq!(page("https://[::1]").relying_party_id(""), None);
        assert_eq!(page("https://intranet").relying_party_id(""), None);
        // A secure context for testing.
        let local = page("http://localhost:8080");
        assert_eq!(local.relying_party_id("").as_deref(), Some("localhost"));
        assert_eq!(
            local.relying_party_id("localhost").as_deref(),
            Some("localhost")
        );
        assert_eq!(local.relying_party_id("example.com"), None);
        assert!(page("https://example.com").is_https());
        assert!(!local.is_https());
    }

    #[test]
    fn the_origin_of_a_url_leaves_out_the_rest() {
        let origin = |url: &str| Origin::of_url(url).map(|origin| origin.to_string());
        assert_eq!(
            origin("https://GitHub.com/login?return_to=%2F#top").unwrap(),
            "https://github.com"
        );
        assert_eq!(
            origin(" http://localhost:8080/sign-in ").unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(origin("github.com/login").unwrap(), "https://github.com");
        assert_eq!(
            origin("https://bücher.example/").unwrap(),
            "https://xn--bcher-kva.example"
        );
        assert_eq!(
            origin("https://alice:secret@github.com/"),
            Err(OriginError::Malformed)
        );
        assert_eq!(origin("ftp://example.com/"), Err(OriginError::Scheme));
        assert_eq!(
            origin("androidapp://com.example.app"),
            Err(OriginError::Scheme)
        );
        assert!(origin("javascript:alert(1)").is_err());
        assert!(origin("").is_err());
    }

    #[test]
    fn a_page_address_loses_what_it_need_not_carry() {
        let page = PageAddress::parse("https://GitHub.com/login?return_to=%2Fsettings#top", false)
            .unwrap();
        assert_eq!(page.origin.to_string(), "https://github.com");
        assert_eq!(page.path, "/login");
        assert_eq!(page.url, "https://github.com/login");
        let kept = PageAddress::parse("https://github.com/login?next=/a#x", true).unwrap();
        assert_eq!(kept.url, "https://github.com/login?next=/a");
        let bare = PageAddress::parse("example.com", false).unwrap();
        assert_eq!(
            (bare.path.as_str(), bare.url.as_str()),
            ("/", "https://example.com/")
        );
        let local = PageAddress::parse("http://localhost:8080/sign-in", false).unwrap();
        assert_eq!(local.origin.to_string(), "http://localhost:8080");
        assert_eq!(
            PageAddress::parse("https://alice:secret@github.com/login", false),
            Err(OriginError::Malformed)
        );
        assert_eq!(
            PageAddress::parse("ftp://example.com/", false),
            Err(OriginError::Scheme)
        );
        assert!(PageAddress::parse("javascript:alert(1)", false).is_err());
    }
}
