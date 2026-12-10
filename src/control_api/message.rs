use prost::Message;

#[derive(Clone, PartialEq, Message)]
pub(super) struct Empty {}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Modes {
    #[prost(string, repeated, tag = "1")]
    pub available: Vec<String>,
    #[prost(string, tag = "2")]
    pub current: String,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct ModeRequest {
    #[prost(string, tag = "3")]
    pub mode: String,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Selection {
    #[prost(string, tag = "1")]
    pub group: String,
    #[prost(string, tag = "2")]
    pub member: String,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Groups {
    #[prost(message, repeated, tag = "1")]
    pub entries: Vec<Group>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Group {
    #[prost(string, tag = "1")]
    pub tag: String,
    #[prost(string, tag = "2")]
    pub kind: String,
    #[prost(bool, tag = "3")]
    pub can_select: bool,
    #[prost(string, tag = "4")]
    pub selected: String,
    #[prost(message, repeated, tag = "6")]
    pub members: Vec<Member>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Member {
    #[prost(string, tag = "1")]
    pub tag: String,
    #[prost(int32, tag = "4")]
    pub delay_ms: i32,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Lookup {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub resolver: String,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Addresses {
    #[prost(string, repeated, tag = "1")]
    pub ipv4: Vec<String>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct ApplyConfig {
    #[prost(bytes, tag = "1")]
    pub digest: Vec<u8>,
    #[prost(string, tag = "2")]
    pub outbound: String,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Revision {
    #[prost(bytes, tag = "1")]
    pub digest: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub(super) struct Totals {
    #[prost(uint64, tag = "1")]
    pub proxy_tx: u64,
    #[prost(uint64, tag = "2")]
    pub proxy_rx: u64,
    #[prost(uint64, tag = "3")]
    pub direct_tx: u64,
    #[prost(uint64, tag = "4")]
    pub direct_rx: u64,
    #[prost(uint64, tag = "5")]
    pub elapsed: u64,
}
