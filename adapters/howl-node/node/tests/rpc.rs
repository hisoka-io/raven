//! The JSON-RPC chain source against an endpoint that answers like a node does: the table
//! it builds is the one built from the same chain read in-process, through a reorganisation.

#![allow(clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

#[path = "../../../howl/indexer/tests/support/mod.rs"]
mod chain;
mod support;

use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use chain::Fixture;
use howl_node::chain::{unhex, BlockLog, Chain, RpcChain, SELECTOR_NEXT_LEAF_INDEX};
use howl_node::follow::Step;
use howl_node::http::{router, Served};
use howl_node::NodeConfig;
use raven_inspire_session::SessionStoreLimits;
use serde_json::{json, Value};
use support::{extend, fixture_tree, FakeChain, Http, KEYSTORE};

fn hex(bytes: &[u8]) -> String {
    format!(
        "0x{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

fn quantity(value: &Value) -> u64 {
    u64::from_str_radix(value.as_str().expect("hex").trim_start_matches("0x"), 16)
        .expect("quantity")
}

fn log_json(logged: &BlockLog) -> Value {
    let log = &logged.log;
    json!({
        "blockNumber": format!("0x{:x}", log.block_number),
        "logIndex": format!("0x{:x}", log.log_index),
        "address": hex(&log.address),
        "topics": log.topics.iter().map(|t| hex(t)).collect::<Vec<_>>(),
        "data": hex(&log.data),
        "blockHash": hex(&logged.block_hash),
        "removed": false,
    })
}

/// Answers the four methods the node calls from `chain`, checking the requests' shape.
async fn endpoint(
    State((chain, pool)): State<(FakeChain, [u8; 20])>,
    Json(request): Json<Value>,
) -> Json<Value> {
    let params = &request["params"];
    let result = match request["method"].as_str().expect("method") {
        "eth_blockNumber" => json!(format!("0x{:x}", chain.head().await.expect("head"))),
        "eth_getBlockByNumber" => {
            assert_eq!(params[1], json!(false));
            match chain.header(quantity(&params[0])).await.expect("header") {
                Some(header) => json!({
                    "hash": hex(&header.hash),
                    "parentHash": hex(&header.parent),
                    "number": params[0],
                }),
                None => Value::Null,
            }
        }
        "eth_getLogs" => {
            let filter = &params[0];
            assert_eq!(filter["address"], json!([hex(&pool), hex(&KEYSTORE)]));
            assert!(filter.get("topics").is_none(), "every event is read");
            let addresses = [pool, KEYSTORE];
            let read = match filter["blockHash"].as_str() {
                Some(hash) => {
                    let hash = unhex(hash).expect("hex").try_into().expect("32 bytes");
                    chain.block_logs(&addresses, hash).await
                }
                None => {
                    let (from, to) = (&filter["fromBlock"], &filter["toBlock"]);
                    chain.logs(&addresses, quantity(from), quantity(to)).await
                }
            };
            let logs = match read {
                Ok(logs) => logs,
                Err(e) => {
                    return Json(
                        json!({ "jsonrpc": "2.0", "id": request["id"], "error": { "code": -32005, "message": e.to_string() } }),
                    )
                }
            };
            json!(logs.iter().map(log_json).collect::<Vec<_>>())
        }
        "eth_call" => {
            assert_eq!(params[0]["to"], json!(hex(&pool)));
            assert_eq!(
                unhex(params[0]["data"].as_str().expect("data")).expect("hex"),
                SELECTOR_NEXT_LEAF_INDEX
            );
            let block: [u8; 32] = unhex(params[1]["blockHash"].as_str().expect("by hash"))
                .expect("hex")
                .try_into()
                .expect("32 bytes");
            let count = match chain.leaf_count(block).await {
                Ok(count) => count.expect("some"),
                // A call to an address without code succeeds with no bytes.
                Err(howl_node::chain::ChainError::NoCode) => {
                    return Json(json!({ "jsonrpc": "2.0", "id": request["id"], "result": "0x" }))
                }
                Err(e) => panic!("count: {e}"),
            };
            let mut word = [0u8; 32];
            word[24..].copy_from_slice(&count.to_be_bytes());
            json!(hex(&word))
        }
        other => {
            return Json(
                json!({ "jsonrpc": "2.0", "id": request["id"], "error": { "code": -32601, "message": format!("no {other}") } }),
            )
        }
    };
    Json(json!({ "jsonrpc": "2.0", "id": request["id"], "result": result }))
}

async fn serve(chain: FakeChain, pool: [u8; 20]) -> String {
    let app = Router::new()
        .route("/", post(endpoint))
        .with_state((chain, pool));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    format!("http://{address}/")
}

fn config(dir: &std::path::Path, fixture: &Fixture) -> NodeConfig {
    NodeConfig {
        data_dir: dir.to_path_buf(),
        chain_id: fixture.chain_id,
        pool: fixture.pool,
        keystore: KEYSTORE,
        deployment_block: fixture.first_block,
        max_range: 25,
        sessions: SessionStoreLimits {
            max_sessions: 8,
            ttl: Duration::from_secs(60),
        },
        param_set: howl_wire::PARAM_SET_D2048_CELL256,
        seed: Some([7; 32]),
    }
}

async fn follow<C: Chain>(
    follower: &mut howl_node::follow::Follower<C>,
    engine: &howl_node::engine::Engine,
) -> Vec<Step> {
    let mut steps = Vec::new();
    loop {
        assert!(
            steps.len() < 5_000,
            "no idle step after {} steps",
            steps.len()
        );
        let step = follower.step().await.expect("step");
        howl_node::publish(follower, engine, &step).expect("publish");
        let idle = matches!(step, Step::Idle { .. });
        steps.push(step);
        if idle {
            return steps;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_rpc_source_builds_the_table_the_chain_holds() {
    let fixture = Fixture::load();
    let (mut tree, _) = fixture_tree(&fixture);
    let ext = extend(fixture.pool, &mut tree, fixture.head + 1, 80, 9, 0x3c);
    let mut logs = fixture.logs.clone();
    logs.extend(ext.logs.clone());
    let chain = FakeChain::new(
        fixture.pool,
        fixture.first_block,
        logs.clone(),
        ext.last_block,
    );
    let url = serve(chain.clone(), fixture.pool).await;

    let dir = tempfile::tempdir().expect("tempdir");
    let (mut follower, engine) = howl_node::open(
        &config(dir.path(), &fixture),
        RpcChain::new(url, fixture.pool).expect("client"),
    )
    .expect("open");
    follow(&mut follower, &engine).await;
    let reference_dir = tempfile::tempdir().expect("tempdir");
    let (mut reference, reference_engine) =
        howl_node::open(&config(reference_dir.path(), &fixture), chain.clone()).expect("open");
    follow(&mut reference, &reference_engine).await;
    let over_rpc = Http(router(Served::new(Arc::clone(&engine), 2)));
    let in_process = Http(router(Served::new(Arc::clone(&reference_engine), 2)));
    let path = "/howl/v1/sync?since=0&upper=0";
    assert_eq!(over_rpc.get(path).await, in_process.get(path).await);
    assert_eq!(over_rpc.answer(path).await.leaf_count, 160 + 80 * 9);

    // A reorganisation seen through the endpoint.
    let (mut fork_tree, _) = fixture_tree(&fixture);
    let fork_block = fixture.head + 1;
    let fork = extend(fixture.pool, &mut fork_tree, fork_block, 30, 5, 0x3d);
    chain.fork(fork_block, fork.logs);
    chain.set_head(fork.last_block);
    let steps = follow(&mut follower, &engine).await;
    assert!(
        matches!(steps.first(), Some(Step::Rewound { .. })),
        "{steps:?}"
    );
    follow(&mut reference, &reference_engine).await;
    assert_eq!(over_rpc.get(path).await, in_process.get(path).await);
    assert_eq!(over_rpc.answer(path).await.leaf_count, 160 + 30 * 5);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_answer_past_the_byte_limit_is_read_again_in_halves() {
    let fixture = Fixture::load();
    let (mut tree, _) = fixture_tree(&fixture);
    let ext = extend(fixture.pool, &mut tree, fixture.head + 1, 40, 9, 0x3e);
    let mut logs = fixture.logs.clone();
    logs.extend(ext.logs);
    let chain = FakeChain::new(fixture.pool, fixture.first_block, logs, ext.last_block);
    let url = serve(chain.clone(), fixture.pool).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let mut limited_config = config(dir.path(), &fixture);
    limited_config.max_range = 50_000;
    // Room for about three blocks of this chain's logs.
    let source = RpcChain::new(url, fixture.pool)
        .expect("client")
        .with_log_bytes_limit(32 << 10);
    let (mut follower, engine) = howl_node::open(&limited_config, source).expect("open");
    follow(&mut follower, &engine).await;
    let reference_dir = tempfile::tempdir().expect("tempdir");
    let (mut reference, reference_engine) =
        howl_node::open(&config(reference_dir.path(), &fixture), chain).expect("open");
    follow(&mut reference, &reference_engine).await;
    let path = "/howl/v1/sync?since=0&upper=0";
    let limited = Http(router(Served::new(Arc::clone(&engine), 2)));
    let in_process = Http(router(Served::new(reference_engine, 2)));
    assert_eq!(limited.get(path).await, in_process.get(path).await);
    assert_eq!(limited.answer(path).await.leaf_count, 160 + 40 * 9);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_endpoint_error_never_carries_the_url() {
    let secret = "http://127.0.0.1:9/key-0123456789abcdef/";
    let chain = RpcChain::new(secret.to_owned(), [1; 20]).expect("client");
    let error = chain.head().await.expect_err("nothing listens there");
    assert!(
        !error.to_string().contains("key-0123456789abcdef"),
        "{error}"
    );
    assert!(
        !format!("{error:?}").contains("key-0123456789abcdef"),
        "{error:?}"
    );
    assert!(!format!("{chain:?}").contains("key-0123456789abcdef"));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_refusal_of_the_range_is_answered_with_a_smaller_one() {
    use axum::http::StatusCode;
    let too_many = |code: i64, message: &str| {
        json!({ "jsonrpc": "2.0", "id": 1, "error": { "code": code, "message": message } })
            .to_string()
    };
    for (status, body, smaller) in [
        (
            StatusCode::TOO_MANY_REQUESTS,
            "<html>slow down</html>".to_owned(),
            false,
        ),
        (
            StatusCode::TOO_MANY_REQUESTS,
            too_many(-32005, "too many requests"),
            false,
        ),
        (
            StatusCode::OK,
            too_many(-32005, "rate-limit exceeded"),
            false,
        ),
        (
            StatusCode::OK,
            too_many(-32000, "You reached Public endpoint rate limit"),
            false,
        ),
        (
            StatusCode::OK,
            too_many(-32005, "query returned more than 10000 results"),
            true,
        ),
        (
            StatusCode::BAD_REQUEST,
            too_many(-32600, "ranges over 100 blocks"),
            true,
        ),
    ] {
        let answer = (status, body.clone());
        let app = Router::new().route("/", post(move || async move { answer }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/", listener.local_addr().expect("address"));
        tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
        let chain = RpcChain::new(url, [1; 20]).expect("client");
        let error = chain.logs(&[[1; 20]], 1, 9).await.expect_err("refused");
        assert_eq!(error.may_fit_smaller(), smaller, "{status} {body}: {error}");
    }
}
