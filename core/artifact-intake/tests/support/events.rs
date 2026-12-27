//! Synthetic EVTX records whose values are typed template substitutions, as Windows writes them,
//! and a workspace to parse and export them in.

use super::{enroll, evtx_with, inline_name, staff, AT, EVENT_TIME};
use hideeyesaw_artifact_intake::custody::read_chain;
use hideeyesaw_artifact_intake::normalize::{
    EvtxParseResult, ExportError, ExportFormat, ExportReceipt, ExportRequest, Normalizer,
    ParseConfig, ParseRequest, ParserLimits,
};
use hideeyesaw_policy::{AuthError, AuthorizationServices, SubjectType};
use hideeyesaw_vault::ChainOfCustodyEvent;
use tempfile::TempDir;

/// A typed value.
#[derive(Clone)]
pub struct V(pub u8, pub Vec<u8>);

pub fn text(value: &str) -> V {
    V(
        0x01,
        value.encode_utf16().flat_map(u16::to_le_bytes).collect(),
    )
}

pub fn u16v(value: u16) -> V {
    V(0x06, value.to_le_bytes().to_vec())
}

pub const NULL: V = V(0x00, Vec::new());

/// An XML element.
#[derive(Clone, Default)]
pub struct El {
    name: String,
    attributes: Vec<(String, V)>,
    values: Vec<V>,
    children: Vec<El>,
}

pub fn el(name: &str) -> El {
    El {
        name: name.into(),
        ..El::default()
    }
}

impl El {
    pub fn at(mut self, name: &str, value: V) -> Self {
        self.attributes.push((name.into(), value));
        self
    }

    pub fn val(mut self, value: V) -> Self {
        self.values.push(value);
        self
    }

    pub fn add(mut self, child: El) -> Self {
        self.children.push(child);
        self
    }

    fn write(&self, out: &mut Vec<u8>, values: &mut Vec<V>) {
        let mut substitute = |out: &mut Vec<u8>, value: &V| {
            out.push(0x0d);
            out.extend(u16::try_from(values.len()).unwrap().to_le_bytes());
            out.push(value.0);
            values.push(value.clone());
        };
        let plain = self.attributes.is_empty();
        out.push(if plain { 0x01 } else { 0x41 });
        out.extend([0xff, 0xff, 0, 0, 0, 0]);
        inline_name(out, &self.name);
        if !plain {
            out.extend([0; 4]);
            for (name, value) in &self.attributes {
                out.push(0x06);
                inline_name(out, name);
                substitute(out, value);
            }
        }
        if self.values.is_empty() && self.children.is_empty() {
            out.push(0x03);
            return;
        }
        out.push(0x02);
        for value in &self.values {
            substitute(out, value);
        }
        for child in &self.children {
            child.write(out, values);
        }
        out.push(0x04);
    }
}

/// Write an event as a template instance with an inline definition.
pub fn template(out: &mut Vec<u8>, root: &El) {
    out.extend([0x0f, 1, 1, 0, 0x0c, 1, 1, 0, 0, 0]);
    let definition = u32::try_from(out.len() + 4).unwrap();
    out.extend(definition.to_le_bytes());
    out.extend([0; 24]);
    let body = out.len();
    out.extend([0x0f, 1, 1, 0]);
    let mut values = Vec::new();
    root.write(out, &mut values);
    out.push(0);
    let size = u32::try_from(out.len() - body).unwrap();
    out[body - 4..body].copy_from_slice(&size.to_le_bytes());
    out.extend(u32::try_from(values.len()).unwrap().to_le_bytes());
    for V(kind, bytes) in &values {
        out.extend(u16::try_from(bytes.len()).unwrap().to_le_bytes());
        out.extend([*kind, 0]);
    }
    for V(_, bytes) in values {
        out.extend(bytes);
    }
}

/// One record, valid unless a test changes it.
#[derive(Clone)]
pub struct Rec {
    pub id: u64,
    pub header_id: u64,
    pub time: u64,
    pub event_id: u16,
    pub level: u8,
    pub channel: Option<V>,
    pub provider: &'static str,
    pub data: Vec<El>,
}

pub fn rec(id: u64) -> Rec {
    Rec {
        id,
        header_id: id,
        time: EVENT_TIME + (id % 1_000) * 10_000_000,
        event_id: 4624,
        level: 4,
        channel: Some(text("Security")),
        provider: "HideEyeSaw-Synthetic",
        data: vec![el("EventData").add(el("Data").at("Name", text("User")).val(text("alice")))],
    }
}

impl Rec {
    pub fn data(mut self, data: Vec<El>) -> Self {
        self.data = data;
        self
    }

    fn xml(&self) -> El {
        let mut system = el("System")
            .add(el("Provider").at("Name", text(self.provider)))
            .add(el("EventID").val(u16v(self.event_id)))
            .add(el("Level").val(V(0x04, vec![self.level])))
            .add(el("TimeCreated").at("SystemTime", V(0x11, self.time.to_le_bytes().to_vec())))
            .add(el("EventRecordID").val(V(0x0a, self.id.to_le_bytes().to_vec())))
            .add(
                el("Execution")
                    .at("ProcessID", V(0x08, 4_242_u32.to_le_bytes().to_vec()))
                    .at("ThreadID", V(0x08, 7_u32.to_le_bytes().to_vec())),
            );
        if let Some(channel) = &self.channel {
            system = system.add(el("Channel").val(channel.clone()));
        }
        self.data
            .iter()
            .cloned()
            .fold(el("Event").add(system), El::add)
    }
}

pub fn file(records: &[Rec]) -> Vec<u8> {
    let bodies: Vec<_> = records
        .iter()
        .map(|record| {
            let xml = record.xml();
            (record.header_id, record.time, move |out: &mut Vec<u8>| {
                template(out, &xml);
            })
        })
        .collect();
    evtx_with(&bodies)
}

/// One record holding exactly `root`.
pub fn file_of(root: &El) -> Vec<u8> {
    evtx_with(&[(1, EVENT_TIME, |out: &mut Vec<u8>| template(out, root))])
}

/// Offset and length of every record in a file with one chunk.
pub fn frames(bytes: &[u8]) -> Vec<(usize, usize)> {
    let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
    let (mut at, end) = (super::FIRST_RECORD, 4_096 + u32_at(4_096 + 48));
    let mut out = Vec::new();
    while at < end {
        out.push((at, u32_at(at + 4)));
        at += u32_at(at + 4);
    }
    out
}

/// A workspace with an analyst who may parse and a custodian who may export once approved.
pub struct Desk {
    pub dir: TempDir,
    pub auth: AuthorizationServices,
}

impl Desk {
    pub fn new() -> Self {
        let auth = AuthorizationServices::in_memory().unwrap();
        staff(&auth);
        exporters(&auth);
        Self {
            dir: tempfile::tempdir().unwrap(),
            auth,
        }
    }

    pub fn session(&self) -> Normalizer<'_> {
        Normalizer::new(self.dir.path(), &self.auth).unwrap()
    }

    pub fn parse(&self, bytes: &[u8], config: &ParseConfig) -> EvtxParseResult {
        self.session()
            .parse_bytes(&request(), bytes, config)
            .unwrap()
    }

    pub fn chain(&self, parse: &EvtxParseResult) -> Vec<ChainOfCustodyEvent> {
        read_chain(&self.session().chain_path(&parse.parse_request_id)).unwrap()
    }

    /// Get the approval an export needs.
    pub fn approve(&self, parse: &EvtxParseResult, request: &ExportRequest) -> ExportRequest {
        let refused = self.session().export_to(parse, request, &mut Vec::new());
        let Err(ExportError::Unauthorized(AuthError::ApprovalRequired(id))) = refused else {
            panic!("an export must need approval: {refused:?}");
        };
        self.auth
            .approve(&"reviewer-test".into(), &id, "export test", AT)
            .unwrap();
        ExportRequest {
            approval_id: Some(id),
            ..request.clone()
        }
    }

    pub fn export(
        &self,
        parse: &EvtxParseResult,
        request: &ExportRequest,
    ) -> Result<(String, ExportReceipt), ExportError> {
        let request = self.approve(parse, request);
        let mut out = Vec::new();
        let receipt = self.session().export_to(parse, &request, &mut out)?;
        Ok((String::from_utf8(out).unwrap(), receipt))
    }
}

pub fn exporters(auth: &AuthorizationServices) {
    for role in ["custodian", "reviewer"] {
        let id = format!("{role}-test");
        enroll(auth, &id, SubjectType::HumanUser, role, "CASE-TEST");
    }
}

pub fn request() -> ParseRequest {
    ParseRequest {
        artifact_id: "artifact-1".into(),
        source_artifact_reference: "synthetic://artifact-1.evtx".into(),
        declared_sha256: None,
        case_id: "CASE-TEST".into(),
        actor_id: "analyst-test".into(),
        approval_id: None,
    }
}

pub fn export_request(format: ExportFormat) -> ExportRequest {
    ExportRequest {
        actor_id: "custodian-test".into(),
        approval_id: None,
        destination: "lab".into(),
        format,
        neutralize_csv_formulas: true,
        max_csv_field_chars: None,
    }
}

pub fn limited(change: impl FnOnce(&mut ParserLimits)) -> ParseConfig {
    let mut limits = ParserLimits::fixture();
    change(&mut limits);
    ParseConfig {
        limits,
        ..ParseConfig::default()
    }
}

pub fn config() -> ParseConfig {
    limited(|_| {})
}
