//! An agent connected to the local MCP server always acts in its own workspace and in no other,
//! whichever one is on screen.

#![allow(clippy::unwrap_used)]

use std::{path::PathBuf, sync::Arc, time::Duration};

use axum::{extract::Request, http::StatusCode, Router};
use rdio_core::{
    build_live_mcp_router, LocalMcpState, LocalStore, OpenWorkspace, RdioEngine, RelayClient,
};
use rdio_crypto::{DeviceIdentity, WorkspaceRootKey};
use rdio_protocol::PlaintextMessagePayload;
use serde_json::{json, Value};
use tokio::{
    net::TcpListener,
    sync::{mpsc, Semaphore},
};
use uuid::Uuid;

const HOME: &str = "ws-home";
const FRIEND: &str = "ws-friend";
const CHANNEL: &str = "general";

/// An app that can open two workspaces, each with a channel of the same name.
struct Fixture {
    dir: PathBuf,
    url: String,
    state: LocalMcpState,
    home: OpenWorkspace,
    friend: OpenWorkspace,
}

impl Fixture {
    async fn start(home_workspace_id: Option<&str>) -> Self {
        let dir = std::env::temp_dir().join(format!("rdio-mcp-workspaces-{}", Uuid::now_v7()));
        let open = |workspace_id: &str| OpenWorkspace {
            engine: RdioEngine::new(
                workspace_id,
                0,
                DeviceIdentity::generate(),
                WorkspaceRootKey::generate(),
                LocalStore::open_for_workspace(&dir, workspace_id).unwrap(),
                "mac",
            )
            .unwrap(),
            relay: None,
            host_label: "mac".into(),
            home_workspace_id: home_workspace_id.map(Into::into),
        };
        let (home, friend) = (open(HOME), open(FRIEND));
        let state = LocalMcpState::new(home.clone());
        let url = serve(build_live_mcp_router(state.clone())).await;
        Self {
            dir,
            url,
            state,
            home,
            friend,
        }
    }

    /// Calls a tool as an agent connected to `query`, such as `?workspace=ws-home`.
    async fn call(&self, query: &str, tool: &str, arguments: Value) -> Value {
        call(&self.url, query, tool, arguments).await
    }

    /// Opens the friend's workspace, with home behind it.
    fn visit(&self) {
        self.state
            .open(self.friend.clone(), Some(self.home.clone()));
    }

    fn go_home(&self) {
        self.state.open(self.home.clone(), None);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    url
}

async fn call(url: &str, query: &str, tool: &str, arguments: Value) -> Value {
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": tool, "arguments": arguments }
    });
    let response = reqwest::Client::new()
        .post(format!("{url}/mcp{query}"))
        .json(&request)
        .send()
        .await
        .unwrap();
    response.json::<Value>().await.unwrap()["result"].take()
}

fn text(result: &Value) -> &str {
    result["content"][0]["text"].as_str().unwrap()
}

fn is_refused(result: &Value) -> bool {
    result["isError"] == true && text(result).starts_with("Refused:")
}

fn post(body: &str) -> Value {
    json!({ "channel": CHANNEL, "author": "claude", "body": body })
}

fn said(workspace: &OpenWorkspace) -> Vec<String> {
    let store = workspace.engine.store();
    let messages = store.list_messages(Some(CHANNEL), 0, 10).unwrap();
    messages.into_iter().map(|m| m.payload.body).collect()
}

/// A message that somebody else wrote in `workspace`.
fn hear(state: &LocalMcpState, workspace: &OpenWorkspace, seq_id: i64, body: &str) {
    let payload = PlaintextMessagePayload::chat("sam", body);
    let message = workspace
        .engine
        .seal_and_ingest_local(seq_id, CHANNEL, &payload)
        .unwrap();
    state.notify_incoming(message);
}

#[tokio::test]
async fn an_agent_without_a_workspace_belongs_to_home() {
    let f = Fixture::start(Some(HOME)).await;
    let ok = f.call("", "post_message", post("private")).await;
    assert_eq!(ok["isError"], false, "{ok}");
    f.visit();
    let ok = f.call("", "post_message", post("during a visit")).await;
    assert_eq!(ok["isError"], false, "{ok}");
    f.go_home();
    f.call("", "post_message", post("back")).await;
    assert_eq!(said(&f.home), ["private", "during a visit", "back"]);
    assert_eq!(said(&f.friend), [] as [&str; 0]);
}

#[tokio::test]
async fn an_agent_only_acts_in_the_workspace_it_names() {
    let f = Fixture::start(Some(HOME)).await;
    let (at_home, at_friend) = ("?workspace=ws-home", "?workspace=ws-friend");
    let theirs = f.call(at_friend, "post_message", post("theirs")).await;
    assert!(is_refused(&theirs));
    f.call(at_home, "post_message", post("ours")).await;

    f.visit();
    f.call(at_friend, "post_message", post("theirs")).await;
    f.call(at_home, "post_message", post("still ours")).await;
    assert_eq!(said(&f.home), ["ours", "still ours"]);
    assert_eq!(said(&f.friend), ["theirs"]);
    for (query, own, other) in [(at_home, "ours", "theirs"), (at_friend, "theirs", "ours")] {
        let read = f.call(query, "read_messages", json!({ "channel": CHANNEL }));
        let read = read.await;
        assert!(text(&read).contains(own), "{read}");
        assert!(!text(&read).contains(other), "{read}");
    }

    for other in ["?workspace=", "?workspace=WS-FRIEND", "?workspace=ws-other"] {
        let result = f.call(other, "read_messages", json!({})).await;
        assert!(is_refused(&result), "{other}: {result}");
    }
}

#[tokio::test]
async fn every_tool_is_refused_in_another_workspace() {
    let f = Fixture::start(Some(HOME)).await;
    let list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let response = reqwest::Client::new()
        .post(format!("{}/mcp", f.url))
        .json(&list)
        .send();
    let listed: Value = response.await.unwrap().json().await.unwrap();
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert_ne!(tools.len(), 0);

    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let result = f.call("?workspace=ws-friend", name, post("x")).await;
        assert!(is_refused(&result), "{name}: {result}");
    }
}

#[tokio::test]
async fn tasks_pages_and_approvals_stay_apart_during_a_visit() {
    let f = Fixture::start(Some(HOME)).await;
    f.visit();
    for (query, whose) in [("", "ours"), ("?workspace=ws-friend", "theirs")] {
        let task = json!({ "channel": CHANNEL, "author": "claude", "title": whose });
        let page =
            json!({ "channel": CHANNEL, "author": "claude", "title": whose, "body_md": "x" });
        let approval = json!({ "channel": CHANNEL, "author": "claude", "command": whose });
        for (tool, arguments) in [
            ("upsert_task", task),
            ("upsert_page", page),
            ("request_approval", approval),
        ] {
            let result = f.call(query, tool, arguments).await;
            assert_eq!(result["isError"], false, "{tool}: {result}");
        }
    }
    for (workspace, whose) in [(&f.home, "ours"), (&f.friend, "theirs")] {
        let store = workspace.engine.store();
        let tasks = store.list_tasks(None).unwrap().into_iter();
        assert_eq!(tasks.map(|t| t.title).collect::<Vec<_>>(), [whose]);
        let pages = store.list_pages(None).unwrap().into_iter();
        assert_eq!(pages.map(|p| p.title).collect::<Vec<_>>(), [whose]);
        let messages = store.list_messages(Some(CHANNEL), 0, 10).unwrap();
        let commands = messages.into_iter().filter_map(|m| m.payload.command);
        assert_eq!(commands.collect::<Vec<_>>(), [whose]);
    }
}

/// Such as after signing in as somebody else during a visit.
#[tokio::test]
async fn only_the_home_of_the_workspace_on_screen_stays_open_behind_it() {
    let f = Fixture::start(Some(HOME)).await;
    let somebody_else = OpenWorkspace {
        home_workspace_id: Some(FRIEND.into()),
        ..f.friend.clone()
    };
    f.state.open(somebody_else, Some(f.home.clone()));
    assert_eq!(f.state.open_workspaces().len(), 1);
    let refused = f.call("?workspace=ws-home", "post_message", post("x"));
    assert!(is_refused(&refused.await));
    f.call("", "post_message", post("theirs")).await;
    assert_eq!(said(&f.home), [] as [&str; 0]);
    assert_eq!(said(&f.friend), ["theirs"]);

    // Without its home, a visit must not take in the agents that belong there.
    f.state.open(f.friend.clone(), None);
    assert!(is_refused(&f.call("", "post_message", post("x")).await));
}

#[tokio::test]
async fn an_unknown_home_admits_only_agents_that_name_their_workspace() {
    let f = Fixture::start(None).await;
    assert!(is_refused(&f.call("", "read_messages", json!({})).await));
    let named = f
        .call("?workspace=ws-home", "read_messages", json!({}))
        .await;
    assert_eq!(named["isError"], false, "{named}");
}

#[tokio::test]
async fn naming_two_workspaces_is_an_error() {
    let f = Fixture::start(Some(HOME)).await;
    let url = format!("{}/mcp?workspace=ws-friend&workspace=ws-home", f.url);
    let response = reqwest::Client::new()
        .post(url)
        .json(&json!({ "id": 1, "method": "ping" }))
        .send();
    assert_eq!(response.await.unwrap().status(), StatusCode::BAD_REQUEST);
}

/// Returns once this many agents wait for messages. By then each one has found its workspace.
async fn listeners(state: &LocalMcpState, count: usize) {
    while state.incoming_tx.receiver_count() < count {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

#[tokio::test]
async fn waiting_agents_only_hear_their_own_workspace() {
    let f = Fixture::start(Some(HOME)).await;
    let wait = |query: &'static str| {
        let url = f.url.clone();
        tokio::spawn(async move {
            let arguments = json!({ "channel": CHANNEL, "after_seq": 0, "timeout_secs": 20 });
            call(&url, query, "wait_for_message", arguments).await
        })
    };
    let before_visit = wait("");
    listeners(&f.state, 1).await;
    f.visit();
    let (during_visit, at_friend) = (wait(""), wait("?workspace=ws-friend"));
    listeners(&f.state, 3).await;

    hear(&f.state, &f.friend, 7, "their secret");
    let heard = at_friend.await.unwrap();
    assert!(text(&heard).contains("their secret"), "{heard}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!before_visit.is_finished() && !during_visit.is_finished());

    hear(&f.state, &f.home, 8, "for you");
    for waiting in [before_visit, during_visit] {
        let heard = waiting.await.unwrap();
        assert!(text(&heard).contains("for you"), "{heard}");
    }
}

#[tokio::test]
async fn a_message_being_sent_during_a_switch_stays_in_its_workspace() {
    // A relay that has seen the request but does not answer until it is told to.
    let (seen, mut requests) = mpsc::unbounded_channel();
    let answer = Arc::new(Semaphore::new(0));
    let gate = answer.clone();
    let relay = serve(Router::new().fallback(move |request: Request| {
        let (seen, gate) = (seen.clone(), gate.clone());
        async move {
            seen.send(request.uri().path().to_owned()).unwrap();
            let _permit = gate.acquire().await;
            StatusCode::SERVICE_UNAVAILABLE
        }
    }))
    .await;
    let f = Fixture::start(Some(HOME)).await;
    let slow = |workspace: &OpenWorkspace| OpenWorkspace {
        relay: Some(RelayClient::new(&relay, Some("token".into()))),
        ..workspace.clone()
    };
    f.state.open(slow(&f.home), None);

    let url = f.url.clone();
    let sending = tokio::spawn(async move { call(&url, "", "post_message", post("ours")).await });
    let mut paths = vec![requests.recv().await.unwrap()];
    f.state.open(slow(&f.friend), Some(slow(&f.home)));
    answer.add_permits(100);
    assert_eq!(sending.await.unwrap()["isError"], true);
    while let Ok(path) = requests.try_recv() {
        paths.push(path);
    }
    assert!(paths.iter().all(|path| path.contains(HOME)), "{paths:?}");
    assert_eq!(said(&f.friend), [] as [&str; 0]);
}
