//! Runs a credential-type component the way lid-credentials' `typehost` does (contract §1.1–§1.3,
//! §1.5, §2), so the type's tests cross the real boundary:
//!
//! - **Linker:** only `lid:credential-type/host`; a component importing anything else is refused
//!   when it is loaded (`instantiate_pre`).
//! - **Engine:** Cranelift, the on-demand allocator (not pooling), epoch interruption with a 1 ms
//!   ticker, `max_wasm_stack` 512 KiB.
//! - **Per call:** a fresh `Store` from the `InstancePre`; `StoreLimits` of 64 MiB memory with
//!   `trap_on_grow_failure`, and instances, tables and memories at one above what the component
//!   needs (measured at load); deadlines of 50 ms (`apply`, `on-response`) and 10 s (`command`,
//!   `refresh`) of wasm time: waits in `http-request` don't count.
//! - **`http-request`** (only in `command` and `refresh`): https, port 443, a DNS name (no IP
//!   literal, no internal name, no user info, no fragment) resolving to a public address, and
//!   for a `bound-hosts` type (0.2.0, contract §2): in a command on a new credential, any such
//!   host; in `refresh` and a command on an existing credential, only the apply host (the host
//!   of the `bound-hosts` field) and the stored fetch hosts; no forbidden header (amendment 3.3), at most 8 per
//!   call, a 64 KiB request body, a 1 MiB answer, no redirects followed. The network is a fake
//!   ([`Net`]). An `open-url` step's URL must be https, at most 8 KiB. `random-bytes` gives at most 64.
//! - **Caps on what comes back:** headers from `apply` (declared in the metadata, never a
//!   forbidden header of amendment 3.3; 16 KiB), `state` 64 KiB, a continuation 16 KiB, the log
//!   4 KiB per call; values in 256 KiB.
//!
//! This is a test harness: typehost itself is lid-credentials'. Keep the two in step.

use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail};
use wasmtime::{
    Config, Engine, InstanceAllocationStrategy, Store, StoreLimits, StoreLimitsBuilder, Strategy, Trap, UpdateDeadline,
    component::{Component, HasSelf, Linker},
};

pub mod bindings {
    wasmtime::component::bindgen!({ path: "../wit/0.2.0", world: "credential-type" });
}

pub use bindings::lid::credential_type::host::{HttpReq, HttpResp};
use bindings::lid::credential_type::{host, types};
pub use types::{
    AppliesTo, Callback, CommandDef, Delivery, ErrorKind, Field, FieldKind, OnResponseResult, OpenUrlStep, Refreshed,
    Request, ResponseMeta, Step, StepError, Stored, TypeMetadata,
};

pub const MEMORY: usize = 64 << 20;
pub const STACK: usize = 512 << 10;
pub const TICK: Duration = Duration::from_millis(1);
pub const FAST_DEADLINE_MS: u64 = 50;
pub const SLOW_DEADLINE_MS: u64 = 10_000;
pub const MAX_REQUESTS: usize = 8;
pub const MAX_REQUEST_BODY: usize = 64 << 10;
pub const MAX_RESPONSE_BODY: usize = 1 << 20;
pub const MAX_VALUES: usize = 256 << 10;
pub const MAX_STATE: usize = 64 << 10;
pub const MAX_HEADERS: usize = 16 << 10;
pub const MAX_CONTINUATION: usize = 16 << 10;
pub const MAX_LOG: usize = 4 << 10;
pub const MAX_OPEN_URL: usize = 8 << 10;
pub const MAX_FETCH_HOSTS: usize = 4;
/// With the prefixes `proxy-`, `x-forwarded-` and `x-lid-` ([`forbidden_header`]).
pub const FORBIDDEN_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "upgrade",
    "te",
    "trailer",
    "expect",
    "keep-alive",
    "cookie",
    "forwarded",
    "x-real-ip",
];

/// Answers a request that passed the host's checks.
pub type Responder = Box<dyn FnMut(&HttpReq) -> Result<HttpResp, String> + Send>;

/// The fake network a `command` or `refresh` gets.
pub struct Net {
    pub respond: Responder,
    /// Name resolution (the `SafeResolver`'s view): default, a public address.
    pub resolve: Box<dyn Fn(&str) -> IpAddr + Send>,
    /// `random-bytes`: default, a counter (deterministic, all different).
    pub random: Box<dyn FnMut(u32) -> Vec<u8> + Send>,
}

impl Net {
    pub fn new(respond: impl FnMut(&HttpReq) -> Result<HttpResp, String> + Send + 'static) -> Self {
        Net {
            respond: Box::new(respond),
            resolve: Box::new(|_| IpAddr::from([52, 94, 236, 248])),
            random: Box::new(|len| {
                // A counter shared by every call: deterministic, and no two calls alike.
                static COUNTER: AtomicU64 = AtomicU64::new(0);
                let n = COUNTER.fetch_add(1, Ordering::Relaxed) as u8;
                (0..len).map(|i| n.wrapping_mul(31).wrapping_add(i as u8)).collect()
            }),
        }
    }
}

/// What a call saw besides its result.
#[derive(Debug, Default)]
pub struct Trace {
    /// Requests the type made (the refused ones too), with the host's refusal if any.
    pub requests: Vec<(HttpReq, Option<String>)>,
    pub logs: Vec<String>,
}

pub struct HostState {
    limits: StoreLimits,
    now: u64,
    policy: Policy,
    net: Option<Net>,
    trace: Trace,
    log_bytes: usize,
    ticks: Arc<AtomicU64>,
    started: u64,
    paused: u64,
    budget: u64,
}

impl types::Host for HostState {}

impl host::Host for HostState {
    fn http_request(&mut self, req: HttpReq) -> Result<HttpResp, String> {
        let entered = self.ticks.load(Ordering::Relaxed);
        let res = self.http(&req);
        self.trace.requests.push((req, res.as_ref().err().cloned()));
        // Waiting on the network is not wasm time.
        self.paused += self.ticks.load(Ordering::Relaxed) - entered;
        res
    }

    fn now(&mut self) -> u64 {
        self.now
    }

    fn random_bytes(&mut self, n: u32) -> Vec<u8> {
        match self.net.as_mut() {
            Some(net) if n <= 64 => (net.random)(n),
            // Without a net (apply, metadata) the host still has a CSPRNG; a fixed fake here.
            None if n <= 64 => vec![7; n as usize],
            // The host traps the call; a test of ours that asks for more should fail loudly.
            _ => panic!("random-bytes: n over 64 traps the call"),
        }
    }

    fn log(&mut self, line: String) {
        let room = MAX_LOG.saturating_sub(self.log_bytes);
        let mut end = line.len().min(room);
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        self.log_bytes += end;
        if end > 0 {
            self.trace.logs.push(line[..end].to_string());
        }
    }
}

/// A destination address the forward and typehost refuse (§1.5): private, loopback,
/// link-local (metadata), CGNAT, ULA, unspecified, multicast, documentation.
pub fn non_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_unspecified()
                || v.is_broadcast()
                || v.is_multicast()
                || v.is_documentation()
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || o[0] == 0
                || o[0] >= 240
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || v.to_ipv4_mapped().is_some_and(|m| non_public(IpAddr::V4(m)))
        }
    }
}

/// Whether `host` matches one of the type's host patterns (contract amendment 3.1): a full
/// host name in which a `*` label matches exactly one DNS label (`[a-z0-9-]{1,63}`). The host
/// must be lower-case, without a trailing dot, and not an IP literal.
pub fn matches_pattern(host: &str, patterns: &[String]) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if host.ends_with('.') || host.parse::<IpAddr>().is_ok() || !host.split('.').all(label) {
        return false;
    }
    patterns.iter().any(|p| {
        let (hl, pl): (Vec<&str>, Vec<&str>) = (host.split('.').collect(), p.split('.').collect());
        hl.len() == pl.len() && hl.iter().zip(&pl).all(|(h, p)| *p == "*" || h == p)
    })
}

/// A header a type may never set, in `apply` or `http-request` (contract amendment 3.3).
pub fn forbidden_header(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    FORBIDDEN_HEADERS.contains(&n.as_str()) || ["proxy-", "x-forwarded-", "x-lid-"].iter().any(|p| n.starts_with(p))
}

/// Which hosts a call's `http-request` may reach.
#[derive(Clone, Debug)]
pub enum Policy {
    /// A type without `bound-hosts`: its host patterns (0.1.0).
    Patterns(Vec<String>),
    /// A `bound-hosts` type, in a command on a new credential: any public https DNS name.
    AnyHost,
    /// A `bound-hosts` type, in `refresh` or a command on an existing credential: only these.
    Hosts(Vec<String>),
}

/// A DNS name the host accepts for a bound host: lower-case labels, no IP literal, no internal
/// name (lid-credentials `policy::is_forbidden_name`).
pub fn dns_name_ok(h: &str) -> bool {
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let suffix = |s: &str| h == s || h.ends_with(&format!(".{s}"));
    h.len() <= 253
        && h.split('.').all(label)
        && h.contains('.')
        && !h.parse::<IpAddr>().is_ok()
        && !["localhost", "local", "internal", "svc", "cluster.local", "arpa"]
            .iter()
            .any(|s| suffix(s))
}

/// The host's checks on one `http-request` (§1.5), before anything is sent.
pub fn check_request(req: &HttpReq, policy: &Policy, resolve: &dyn Fn(&str) -> IpAddr) -> Result<(), String> {
    let url = url::Url::parse(&req.url).map_err(|_| "refused: not a URL".to_string())?;
    if url.scheme() != "https" {
        return Err("refused: not https".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("refused: user info".into());
    }
    if url.fragment().is_some() {
        return Err("refused: fragment".into());
    }
    if url.port().is_some_and(|p| p != 443) {
        return Err("refused: port".into());
    }
    let host = match url.host() {
        Some(url::Host::Domain(d)) => d.to_ascii_lowercase(),
        _ => return Err("refused: not a DNS name".into()),
    };
    let allowed = match policy {
        Policy::Patterns(p) => matches_pattern(&host, p),
        Policy::AnyHost => dns_name_ok(&host),
        Policy::Hosts(h) => dns_name_ok(&host) && h.contains(&host),
    };
    if !allowed {
        return Err("refused: host not allowed for this call".into());
    }
    if non_public(resolve(&host)) {
        return Err("refused: address not public".into());
    }
    if req.body.len() > MAX_REQUEST_BODY {
        return Err("refused: request body too large".into());
    }
    if !matches!(
        req.method.as_str(),
        "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "PATCH"
    ) {
        return Err("refused: method".into());
    }
    for (k, v) in &req.headers {
        if k.is_empty()
            || !k.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            || v.bytes().any(|b| b == b'\r' || b == b'\n')
        {
            return Err("refused: header".into());
        }
        if forbidden_header(k) {
            return Err("refused: header".into());
        }
    }
    Ok(())
}

impl HostState {
    fn http(&mut self, req: &HttpReq) -> Result<HttpResp, String> {
        let Some(net) = self.net.as_mut() else {
            return Err("refused: no network in this call".into());
        };
        if self.trace.requests.len() >= MAX_REQUESTS {
            return Err("refused: too many requests".into());
        }
        check_request(req, &self.policy, &*net.resolve)?;
        let resp = (net.respond)(req)?;
        if resp.body.len() > MAX_RESPONSE_BODY {
            return Err("response too large".into());
        }
        Ok(resp)
    }
}

struct Ticker {
    ticks: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Ticker {
    fn start(engine: &Engine) -> Ticker {
        let ticks = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let (e, t, s) = (engine.weak(), ticks.clone(), stop.clone());
        let thread = thread::spawn(move || {
            while !s.load(Ordering::Relaxed) {
                thread::sleep(TICK);
                let Some(engine) = e.upgrade() else { return };
                engine.increment_epoch();
                t.fetch_add(1, Ordering::Relaxed);
            }
        });
        Ticker {
            ticks,
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Ticker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Instances, tables and memories the component needs (each limit is set one above).
#[derive(Clone, Copy, Debug)]
pub struct Needs {
    pub instances: usize,
    pub tables: usize,
    pub memories: usize,
}

pub fn engine() -> Result<Engine> {
    let mut c = Config::new();
    c.strategy(Strategy::Cranelift)
        .wasm_component_model(true)
        .epoch_interruption(true)
        .max_wasm_stack(STACK)
        .allocation_strategy(InstanceAllocationStrategy::OnDemand);
    Ok(Engine::new(&c)?)
}

pub struct Harness {
    engine: Engine,
    pre: bindings::CredentialTypePre<HostState>,
    needs: Needs,
    patterns: Vec<String>,
    /// The `bound-hosts` field's name, for a type that has one.
    bound: Option<String>,
    /// The names of the type's `secret` fields: the only names a stored secret may have.
    secret_fields: Vec<String>,
    headers: Vec<String>,
    ticker: Ticker,
}

/// The outcome of a call that trapped, timed out or broke a cap: what typehost maps to
/// `type_failed`.
pub type CallResult<T> = Result<(T, Trace)>;

impl Harness {
    pub fn load(path: &std::path::Path) -> Result<Harness> {
        let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
        Harness::from_bytes(&bytes)
    }

    /// Loads a component (binary or text). Refused when it imports anything but the host
    /// interface.
    pub fn from_bytes(bytes: &[u8]) -> Result<Harness> {
        let engine = engine()?;
        let component = Component::new(&engine, bytes)?;
        let mut linker = Linker::<HostState>::new(&engine);
        bindings::CredentialType::add_to_linker::<HostState, HasSelf<HostState>>(&mut linker, |s| s)?;
        let pre = linker
            .instantiate_pre(&component)
            .map_err(anyhow::Error::from)
            .context("the component's imports are not all satisfied by the host interface")?;
        let pre = bindings::CredentialTypePre::new(pre)?;
        let ticker = Ticker::start(&engine);
        let mut h = Harness {
            engine,
            pre,
            needs: Needs {
                instances: 1000,
                tables: 1000,
                memories: 1000,
            },
            patterns: Vec::new(),
            bound: None,
            secret_fields: Vec::new(),
            headers: Vec::new(),
            ticker,
        };
        h.needs = h.probe()?;
        let (meta, _) = h.metadata()?;
        h.patterns = meta.host_patterns.clone();
        h.bound = meta.bound_hosts.clone();
        h.secret_fields = meta
            .fields
            .iter()
            .filter(|f| matches!(f.kind, FieldKind::Secret))
            .map(|f| f.name.clone())
            .collect();
        h.headers = meta.headers.clone();
        Ok(h)
    }

    pub fn needs(&self) -> Needs {
        self.needs
    }

    /// The least of each limit with which the component instantiates.
    fn probe(&self) -> Result<Needs> {
        let least = |f: &dyn Fn(usize) -> Needs| -> Result<usize> {
            (1..=64)
                .find(|&n| {
                    self.instantiate_with(f(n), FAST_DEADLINE_MS, None, 0, Policy::AnyHost)
                        .is_ok()
                })
                .ok_or_else(|| anyhow!("the component needs too much"))
        };
        let big = 1000;
        Ok(Needs {
            instances: least(&|n| Needs {
                instances: n,
                tables: big,
                memories: big,
            })?,
            tables: least(&|n| Needs {
                instances: big,
                tables: n,
                memories: big,
            })?,
            memories: least(&|n| Needs {
                instances: big,
                tables: big,
                memories: n,
            })?,
        })
    }

    /// What `http-request` may reach in a call: a type without `bound-hosts`, its patterns; with it,
    /// any host in a command on a new credential, else the apply host and the stored fetch hosts.
    fn policy(&self, existing: Option<&Stored>) -> Policy {
        let Some(field) = &self.bound else {
            return Policy::Patterns(self.patterns.clone());
        };
        let Some(s) = existing else {
            return Policy::AnyHost;
        };
        let mut hosts = s.fetch_hosts.clone();
        let apply = s
            .fields
            .iter()
            .find(|(k, _)| k == field)
            .and_then(|(_, v)| url::Url::parse(v).ok())
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase));
        hosts.extend(apply);
        Policy::Hosts(hosts)
    }

    fn store(&self, needs: Needs, deadline_ms: u64, net: Option<Net>, now: u64, policy: Policy) -> Store<HostState> {
        new_store(&self.engine, &self.ticker, needs, deadline_ms, net, now, policy)
    }

    fn instantiate_with(
        &self,
        needs: Needs,
        deadline_ms: u64,
        net: Option<Net>,
        now: u64,
        policy: Policy,
    ) -> Result<(Store<HostState>, bindings::CredentialType)> {
        let mut store = self.store(needs, deadline_ms, net, now, policy);
        let inst = self.pre.instantiate(&mut store)?;
        Ok((store, inst))
    }

    fn instantiate(
        &self,
        deadline_ms: u64,
        net: Option<Net>,
        now: u64,
        policy: Policy,
    ) -> Result<(Store<HostState>, bindings::CredentialType)> {
        let n = self.needs;
        self.instantiate_with(
            Needs {
                instances: n.instances + 1,
                tables: n.tables + 1,
                memories: n.memories + 1,
            },
            deadline_ms,
            net,
            now,
            policy,
        )
    }

    pub fn metadata(&self) -> CallResult<TypeMetadata> {
        let (mut store, inst) = self.instantiate(FAST_DEADLINE_MS, None, 0, Policy::Patterns(vec![]))?;
        let m = inst.call_metadata(&mut store)?;
        Ok((m, store.into_data().trace))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn command(
        &self,
        net: Net,
        now: u64,
        name: &str,
        input: &[(String, String)],
        existing: Option<&Stored>,
        continuation: Option<&[u8]>,
        callback: Option<&Callback>,
    ) -> CallResult<Step> {
        let size =
            values_size(input) + existing.map_or(0, stored_size) + continuation.map_or(0, <[u8]>::len) + name.len();
        if size > MAX_VALUES || continuation.is_some_and(|c| c.len() > MAX_CONTINUATION) {
            bail!("refused: values over the cap");
        }
        let (mut store, inst) = self.instantiate(SLOW_DEADLINE_MS, Some(net), now, self.policy(existing))?;
        let step = inst.call_command(&mut store, name, &input.to_vec(), existing, continuation, callback)?;
        match &step {
            Step::Store(s) => self.check_stored(s, existing)?,
            Step::OpenUrl(o) if o.continuation.len() > MAX_CONTINUATION => bail!("continuation over the cap"),
            Step::OpenUrl(o) if o.url.len() > MAX_OPEN_URL || !shown_url_ok(&o.url) => {
                bail!("open-url refused: the URL is not https, a DNS name on 443, or is over 8 KiB")
            }
            Step::Form((_, c)) if c.len() > MAX_CONTINUATION => bail!("continuation over the cap"),
            Step::DeviceCode(_) | Step::Pending(_) => bail!("the type returned a step this harness does not run"),
            _ => {}
        }
        Ok((step, store.into_data().trace))
    }

    pub fn refresh(&self, net: Net, now: u64, current: &Stored) -> CallResult<Refreshed> {
        if stored_size(current) > MAX_VALUES {
            bail!("refused: values over the cap");
        }
        let (mut store, inst) = self.instantiate(SLOW_DEADLINE_MS, Some(net), now, self.policy(Some(current)))?;
        let r = inst.call_refresh(&mut store, current)?;
        if let Refreshed::New(s) = &r {
            self.check_stored(s, Some(current))?;
        }
        Ok((r, store.into_data().trace))
    }

    /// `apply`, then the host's checks on the headers (§1.4): an undeclared or forbidden header,
    /// or too many bytes, fails the call.
    pub fn apply(
        &self,
        now: u64,
        req: &Request,
        current: &Stored,
    ) -> CallResult<Result<Vec<(String, String)>, String>> {
        if stored_size(current) + req.url.len() > MAX_VALUES {
            bail!("refused: values over the cap");
        }
        let (mut store, inst) = self.instantiate(FAST_DEADLINE_MS, None, now, Policy::Hosts(vec![]))?;
        let r = inst.call_apply(&mut store, req, current)?;
        if let Ok(headers) = &r {
            let size: usize = headers.iter().map(|(k, v)| k.len() + v.len()).sum();
            if size > MAX_HEADERS {
                bail!("apply returned too many header bytes");
            }
            for (k, v) in headers {
                if forbidden_header(k) || !self.headers.contains(k) {
                    bail!("apply set a header it may not set: {k}");
                }
                if v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
                    bail!("apply set a header value with a line break");
                }
            }
        }
        Ok((r, store.into_data().trace))
    }

    pub fn on_response(&self, meta: &ResponseMeta) -> CallResult<OnResponseResult> {
        let (mut store, inst) = self.instantiate(FAST_DEADLINE_MS, None, 0, Policy::Hosts(vec![]))?;
        let r = inst.call_on_response(&mut store, meta)?;
        Ok((r, store.into_data().trace))
    }
}

#[allow(clippy::too_many_arguments)]
fn new_store(
    engine: &Engine,
    ticker: &Ticker,
    needs: Needs,
    deadline_ms: u64,
    net: Option<Net>,
    now: u64,
    policy: Policy,
) -> Store<HostState> {
    let limits = StoreLimitsBuilder::new()
        .memory_size(MEMORY)
        .instances(needs.instances)
        .tables(needs.tables)
        .memories(needs.memories)
        .trap_on_grow_failure(true)
        .build();
    let started = ticker.ticks.load(Ordering::Relaxed);
    let mut store = Store::new(
        engine,
        HostState {
            limits,
            now,
            policy,
            net,
            trace: Trace::default(),
            log_bytes: 0,
            ticks: ticker.ticks.clone(),
            started,
            paused: 0,
            budget: deadline_ms,
        },
    );
    store.limiter(|s| &mut s.limits);
    store.set_epoch_deadline(deadline_ms);
    store.epoch_deadline_callback(|ctx| {
        let s = ctx.data();
        let used = s.ticks.load(Ordering::Relaxed).saturating_sub(s.started + s.paused);
        if used >= s.budget {
            Err(Trap::Interrupt.into())
        } else {
            Ok(UpdateDeadline::Continue(s.budget - used))
        }
    });
    store
}

/// Any component, linked and limited as a type is, for tests of the limits themselves: call an
/// export that takes and returns nothing.
pub struct Raw {
    engine: Engine,
    pre: wasmtime::component::InstancePre<HostState>,
    ticker: Ticker,
}

impl Raw {
    pub fn from_bytes(bytes: &[u8]) -> Result<Raw> {
        let engine = engine()?;
        let component = Component::new(&engine, bytes)?;
        let mut linker = Linker::<HostState>::new(&engine);
        bindings::CredentialType::add_to_linker::<HostState, HasSelf<HostState>>(&mut linker, |s| s)?;
        let pre = linker.instantiate_pre(&component)?;
        let ticker = Ticker::start(&engine);
        Ok(Raw { engine, pre, ticker })
    }

    /// Calls `export` with a deadline of `deadline_ms` of wasm time and the type limits (one
    /// instance, table and memory above `needs`).
    pub fn call(&self, export: &str, deadline_ms: u64, needs: Needs) -> Result<()> {
        let n = Needs {
            instances: needs.instances + 1,
            tables: needs.tables + 1,
            memories: needs.memories + 1,
        };
        let mut store = new_store(
            &self.engine,
            &self.ticker,
            n,
            deadline_ms,
            None,
            0,
            Policy::Patterns(Vec::new()),
        );
        let inst = self.pre.instantiate(&mut store)?;
        let f = inst.get_typed_func::<(), ()>(&mut store, export)?;
        f.call(&mut store, ())?;
        Ok(())
    }
}

/// A URL shown to the user (`open-url`): https, a DNS name on 443, no user info.
pub fn shown_url_ok(u: &str) -> bool {
    url::Url::parse(u).is_ok_and(|u| {
        u.scheme() == "https"
            && u.username().is_empty()
            && u.password().is_none()
            && u.port().is_none()
            && matches!(u.host(), Some(url::Host::Domain(d)) if dns_name_ok(d))
    })
}

fn values_size(v: &[(String, String)]) -> usize {
    v.iter().map(|(k, v)| k.len() + v.len()).sum()
}

fn stored_size(s: &Stored) -> usize {
    values_size(&s.secrets) + values_size(&s.fields) + s.state.len()
}

/// The host name of a `url` field's value, for a value that is https with a DNS host.
fn apply_host(field: &str, fields: &[(String, String)]) -> Option<String> {
    let v = &fields.iter().find(|(k, _)| k == field)?.1;
    let u = url::Url::parse(v).ok()?;
    match u.host() {
        Some(url::Host::Domain(d)) if u.scheme() == "https" && dns_name_ok(d) => Some(d.to_ascii_lowercase()),
        _ => None,
    }
}

impl Harness {
    /// The host's checks on a stored value a type returned (lid-credentials `engine.rs`
    /// `check_stored`): the caps; each secret under the name of a declared `secret` field, once;
    /// no shown field under a secret field's name or holding a secret's value; at most 4 DNS names
    /// as fetch hosts (only for a `bound-hosts` type); and for a `bound-hosts` type: the bound
    /// field is a valid `url`, and with an existing credential (`refresh`, `sign_in_again`) the
    /// apply host and the fetch hosts are the existing ones.
    pub fn check_stored(&self, s: &Stored, existing: Option<&Stored>) -> Result<()> {
        if s.state.len() > MAX_STATE {
            bail!("state over the cap");
        }
        if stored_size(s) > MAX_VALUES {
            bail!("stored values over the cap");
        }
        let mut names: Vec<&str> = Vec::new();
        for (k, _) in &s.secrets {
            if !self.secret_fields.contains(k) || names.contains(&k.as_str()) {
                bail!("a secret under a name that is not a secret field: {k}");
            }
            names.push(k);
        }
        for (k, v) in &s.fields {
            if self.secret_fields.contains(k) || names.contains(&k.as_str()) {
                bail!("a shown field under a secret's name: {k}");
            }
            names.push(k);
            if v.len() > 4096
                || s.secrets
                    .iter()
                    .any(|(_, sv)| !sv.is_empty() && v.contains(sv.as_str()))
            {
                bail!("a shown field carries a secret: {k}");
            }
        }
        if s.fetch_hosts.len() > MAX_FETCH_HOSTS
            || !s.fetch_hosts.iter().all(|h| dns_name_ok(h))
            || (self.bound.is_none() && !s.fetch_hosts.is_empty())
        {
            bail!("fetch hosts refused: at most 4 DNS names, only for a bound-hosts type");
        }
        if let Some(bound) = &self.bound {
            let host = apply_host(bound, &s.fields).context("the bound url field is missing or invalid")?;
            if let Some(e) = existing {
                if apply_host(bound, &e.fields).is_none_or(|h| h != host) {
                    bail!("the apply host changed");
                }
                let (mut a, mut b) = (s.fetch_hosts.clone(), e.fetch_hosts.clone());
                a.sort();
                b.sort();
                if a != b {
                    bail!("the fetch hosts changed");
                }
            }
        }
        Ok(())
    }
}

/// What the host shows the user of a type's error (§1.7): every secret (and its base64 and
/// URL-encoded forms) replaced, printable characters only, at most 500.
pub fn user_message(message: &str, secrets: &[&str]) -> String {
    let mut m = message.to_string();
    for s in secrets.iter().filter(|s| s.len() >= 4) {
        for form in [s.to_string(), b64(s.as_bytes()), url_encode(s)] {
            m = m.replace(&form, "[redacted]");
        }
    }
    m.chars().filter(|c| !c.is_control()).take(500).collect()
}

fn b64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in input.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        s.push(T[(n >> 18) as usize & 63] as char);
        s.push(T[(n >> 12) as usize & 63] as char);
        s.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        s.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    s
}

fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

/// The component under test: `$LID_MCP_OAUTH_WASM`, or `dist/mcp-oauth.wasm` (`scripts/build.sh`).
pub fn component_path() -> std::path::PathBuf {
    match std::env::var_os("LID_MCP_OAUTH_WASM") {
        Some(p) => p.into(),
        None => std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../dist/mcp-oauth.wasm"),
    }
}
