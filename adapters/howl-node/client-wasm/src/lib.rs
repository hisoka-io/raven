//! WebAssembly client for the private reads of a Howl node.
//!
//! [`HowlClient`] holds one freshly drawn secret and the one packing key built under it, for the
//! parameter set the node's params answer names (1 or 2). It builds batches of private row reads
//! and opens their answers.
//!
//! Every byte layout is `howl_wire`'s; this crate adds no wire of its own.

#![cfg_attr(
    test,
    allow(
        clippy::expect_used,
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

use std::cell::{Cell, RefCell};

use howl_wire::{
    p16_key_mask_version, Answer, Body, KeySource, P16Batch, P16Query, RequestPrefix, CELL_BYTES,
    LADDER_CAP, P16_KEY_BYTES, P16_RESPONSE_BYTES, PARAM_SET_D2048_CELL256,
    PARAM_SET_D2048_CELL256_P16, RECORD_BYTES, ROWS_PER_SHARD,
};
use rand::rngs::OsRng;
use rand::Rng;
use raven_inspire::params::ShardConfig;
use raven_inspire::special_modulus as p16;
use raven_inspire::{ClientSession, ClientState, ServerCrs, ServerResponse, ServerSessionHandle};
use wasm_bindgen::prelude::*;

/// Ring dimension of both parameter sets this client speaks.
const RING_DIM: usize = 2048;

/// Largest leaf count of the pool's depth-32 tree.
const MAX_LEAVES: u64 = 1 << 32;

/// Largest answer this client decodes: a full batch of responses, with room to spare.
const MAX_ANSWER_BYTES: usize = 8 << 20;

/// Largest single PIR response this client decodes.
const MAX_RESPONSE_BYTES: usize = 1 << 20;

fn err(message: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&message.to_string())
}

/// A count or position that crossed the JS boundary as a number.
fn whole(value: f64, what: &str, max: u64) -> Result<u64, String> {
    if value.is_finite() && value >= 0.0 && value.fract() == 0.0 && value <= max as f64 {
        // in range and integral, so the cast is exact
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Ok(value as u64)
    } else {
        Err(format!(
            "{what} {value} is not a whole number in [0, {max}]"
        ))
    }
}

/// Decode an answer of a parameter set this client speaks, refusing params it cannot read under.
fn decode_answer(bytes: &[u8]) -> Result<Answer, String> {
    if bytes.len() > MAX_ANSWER_BYTES {
        return Err(format!(
            "answer of {} bytes exceeds the {MAX_ANSWER_BYTES}-byte cap",
            bytes.len()
        ));
    }
    let answer = Answer::decode(bytes).map_err(|e| e.to_string())?;
    if answer.param_set != PARAM_SET_D2048_CELL256
        && answer.param_set != PARAM_SET_D2048_CELL256_P16
    {
        return Err(format!(
            "answer is for parameter set {}, this client speaks {PARAM_SET_D2048_CELL256} and {PARAM_SET_D2048_CELL256_P16}",
            answer.param_set
        ));
    }
    if answer.leaf_count > MAX_LEAVES {
        return Err(format!(
            "leaf count {} exceeds the tree's capacity",
            answer.leaf_count
        ));
    }
    if let Body::Params(params) = &answer.body {
        let shape = (
            params.entry_bytes as usize,
            u64::from(params.rows_per_shard),
        );
        if shape != (CELL_BYTES, ROWS_PER_SHARD) {
            return Err(format!(
                "node serves {}-byte cells in shards of {} rows; this client reads {CELL_BYTES} in {ROWS_PER_SHARD}",
                params.entry_bytes, params.rows_per_shard
            ));
        }
        if params.ladder_cap == 0 || usize::from(params.ladder_cap) > LADDER_CAP {
            return Err(format!(
                "ladder cap {} is outside 1..={LADDER_CAP}",
                params.ladder_cap
            ));
        }
    }
    Ok(answer)
}

fn check_leaf_count(leaf_count: u64) -> Result<(), String> {
    if leaf_count == 0 || leaf_count > MAX_LEAVES {
        return Err(format!(
            "leaf count {leaf_count} is outside 1..={MAX_LEAVES}"
        ));
    }
    Ok(())
}

fn request(param_set: u16, payload: &[u8]) -> Vec<u8> {
    let mut body = RequestPrefix { param_set }.encode().to_vec();
    body.extend_from_slice(payload);
    body
}

/// The secret half of a client, per parameter set.
enum Reader {
    Gadget {
        session: Box<ClientSession>,
        crs: Box<ServerCrs>,
    },
    Single {
        // Each query draws fresh error and a fresh mask seed from the client.
        client: Box<RefCell<p16::Client>>,
        handle: Cell<Option<u64>>,
    },
}

/// One private-read client: a secret drawn from OS entropy when it is built, and the one
/// packing key built under it.
///
/// No entry point takes a secret or builds a second key. The key goes up once per session
/// ([`Self::session_body`]) or inside one batch when no handle is installed, and it is the
/// same bytes every time. A new secret means a new client, and so does each request sent
/// without a session.
#[wasm_bindgen]
pub struct HowlClient {
    param_set: u16,
    reader: Reader,
    ladder_cap: usize,
    session_body: Vec<u8>,
    sent_inline: Cell<bool>,
}

impl std::fmt::Debug for HowlClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HowlClient")
            .field("param_set", &self.param_set)
            .field("ladder_cap", &self.ladder_cap)
            .field("has_session", &self.holds_session())
            .finish_non_exhaustive()
    }
}

impl HowlClient {
    /// [`Self::new`] for native callers.
    pub fn from_params(params_answer: &[u8]) -> Result<Self, String> {
        let answer = decode_answer(params_answer)?;
        let Body::Params(params) = answer.body else {
            return Err(format!(
                "expected a params answer, got route {}",
                answer.body.kind() as u8
            ));
        };
        let param_set = answer.param_set;
        let (reader, key) = if param_set == PARAM_SET_D2048_CELL256_P16 {
            // The node names only a key-mask version; the client refuses one it does not know.
            let version = p16_key_mask_version(&params.crs).map_err(|e| e.to_string())?;
            let set = p16::Params {
                key_mask_version: version,
                ..p16::Params::ring2048_cell256()
            };
            let client = p16::Client::new(&set).map_err(|e| e.to_string())?;
            let key = client
                .packing_key()
                .to_bytes(client.params())
                .map_err(|e| e.to_string())?;
            if key.len() != P16_KEY_BYTES {
                return Err(format!("a set-2 key of {} bytes", key.len()));
            }
            let reader = Reader::Single {
                client: Box::new(RefCell::new(client)),
                handle: Cell::new(None),
            };
            (reader, key)
        } else {
            let crs = ServerCrs::from_versioned_bytes(&params.crs).map_err(|e| e.to_string())?;
            raven_client::check_parameter_floor(&crs.params)
                .map_err(|e| format!("parameter floor refused the node's key material: {e}"))?;
            if crs.params.ring_dim != RING_DIM
                || crs.inspiring_num_columns != raven_inspire::num_columns(CELL_BYTES)
            {
                return Err(format!(
                    "key material is for ring {} and {} columns; this client reads {CELL_BYTES}-byte cells at ring {RING_DIM}",
                    crs.params.ring_dim, crs.inspiring_num_columns
                ));
            }
            let session =
                ClientSession::with_fresh_secret(crs.clone()).map_err(|e| e.to_string())?;
            let keys = session
                .packing_keys()
                .ok_or("the node's key material has no packing columns")?;
            let key = bincode::serialize(keys).map_err(|e| e.to_string())?;
            let reader = Reader::Gadget {
                session: Box::new(session),
                crs: Box::new(crs),
            };
            (reader, key)
        };
        Ok(Self {
            param_set,
            reader,
            ladder_cap: usize::from(params.ladder_cap),
            session_body: request(param_set, &key),
            sent_inline: Cell::new(false),
        })
    }

    /// The parameter set this client reads under: the one the node's params answer named.
    pub fn param_set(&self) -> u16 {
        self.param_set
    }

    /// Whether batches go by session handle; otherwise the key rides in the one batch.
    pub fn holds_session(&self) -> bool {
        match &self.reader {
            Reader::Gadget { session, .. } => session.session_handle().is_some(),
            Reader::Single { handle, .. } => handle.get().is_some(),
        }
    }

    /// An answer to this client's own requests must come from a node serving its set.
    fn decode_own(&self, bytes: &[u8]) -> Result<Answer, String> {
        let answer = decode_answer(bytes)?;
        if answer.param_set != self.param_set {
            return Err(format!(
                "answer is for parameter set {}, this client reads under {}",
                answer.param_set, self.param_set
            ));
        }
        Ok(answer)
    }

    /// [`Self::install_session`] for native callers.
    pub fn install_session_rust(&mut self, answer: &[u8]) -> Result<(), String> {
        if self.holds_session() {
            return Err(
                "this client already holds a session; build a new client for another".into(),
            );
        }
        if self.sent_inline.get() {
            return Err(
                "this client's key already went out inline; build a new client for a session"
                    .into(),
            );
        }
        let answer = self.decode_own(answer)?;
        let Body::Session(session) = answer.body else {
            return Err(format!(
                "expected a session answer, got route {}",
                answer.body.kind() as u8
            ));
        };
        match &mut self.reader {
            Reader::Gadget {
                session: client, ..
            } => client
                .install_server_session_handle(ServerSessionHandle(session.handle))
                .map_err(|e| e.to_string())?,
            Reader::Single { handle, .. } => handle.set(Some(session.handle)),
        }
        Ok(())
    }

    /// [`Self::build_batch`] for native callers.
    pub fn build_batch_rust(
        &self,
        positions: &[u32],
        leaf_count: u64,
    ) -> Result<HowlBatch, String> {
        let Some(size) = howl_wire::padded_len(positions.len()) else {
            return Err(format!(
                "a batch takes 1 to {LADDER_CAP} positions, got {}",
                positions.len()
            ));
        };
        check_leaf_count(leaf_count)?;
        if let Some(bad) = positions.iter().find(|p| u64::from(**p) >= leaf_count) {
            return Err(format!(
                "position {bad} is not below the leaf count {leaf_count}"
            ));
        }
        // Random slots, so slot order carries nothing about the request.
        let mut slots = shuffled_slots(size);
        let mut targets: Vec<u32> = (0..size)
            .map(|_| {
                // below leaf_count, which is at most 2^32
                #[allow(clippy::cast_possible_truncation)]
                let target = OsRng.gen_range(0..leaf_count) as u32;
                target
            })
            .collect();
        for (position, slot) in positions.iter().zip(&slots) {
            if let Some(target) = targets.get_mut(*slot) {
                *target = *position;
            }
        }
        slots.truncate(positions.len());
        self.build_batch_at_rust(&targets, &slots, leaf_count)
    }

    /// [`Self::build_batch_at`] for native callers.
    pub fn build_batch_at_rust(
        &self,
        targets: &[u32],
        slots: &[usize],
        leaf_count: u64,
    ) -> Result<HowlBatch, String> {
        if howl_wire::padded_len(targets.len()) != Some(targets.len()) {
            return Err(format!(
                "{} targets is not a ladder step up to {LADDER_CAP}",
                targets.len()
            ));
        }
        if targets.len() > self.ladder_cap {
            return Err(format!(
                "{} targets is above the node's cap of {}",
                targets.len(),
                self.ladder_cap
            ));
        }
        check_leaf_count(leaf_count)?;
        if let Some(bad) = targets.iter().find(|t| u64::from(**t) >= leaf_count) {
            return Err(format!(
                "target {bad} is not below the leaf count {leaf_count}"
            ));
        }
        if slots.is_empty() || slots.len() > targets.len() {
            return Err(format!(
                "{} real slots for {} targets",
                slots.len(),
                targets.len()
            ));
        }
        let mut seen = vec![false; targets.len()];
        let mut positions = Vec::with_capacity(slots.len());
        for slot in slots {
            match (seen.get_mut(*slot), targets.get(*slot)) {
                (Some(taken), Some(target)) if !*taken => {
                    *taken = true;
                    positions.push(*target);
                }
                _ => return Err(format!("slot {slot} is repeated or outside the batch")),
            }
        }
        let inline = !self.holds_session();
        if inline && self.sent_inline.get() {
            return Err(
                "this client's key already went out inline; build a new client per request".into(),
            );
        }
        let (states, payload) = match &self.reader {
            Reader::Gadget { session, .. } => {
                let config = ShardConfig::for_ring_dim(RING_DIM, CELL_BYTES, leaf_count)
                    .map_err(|e| e.to_string())?;
                let queries: Vec<u64> = targets.iter().map(|t| u64::from(*t)).collect();
                let (states, batch) = session
                    .query_batch_fresh(&queries, &config)
                    .map_err(|e| e.to_string())?;
                let payload = bincode::serialize(&batch).map_err(|e| e.to_string())?;
                (Slots::Gadget(states), payload)
            }
            Reader::Single { client, handle } => {
                let mut client = client.borrow_mut();
                let key = match handle.get() {
                    Some(handle) => KeySource::Session(handle),
                    None => KeySource::Inline(
                        self.session_body
                            .get(howl_wire::REQUEST_PREFIX_BYTES..)
                            .unwrap_or_default()
                            .to_vec(),
                    ),
                };
                let mut queries = Vec::with_capacity(targets.len());
                for target in targets {
                    // ROWS_PER_SHARD is a power of two: the row is the target's low bits.
                    let row = (u64::from(*target) & (ROWS_PER_SHARD - 1)) as usize;
                    let shard = (u64::from(*target) / ROWS_PER_SHARD) as u32;
                    let query = client.query(row).map_err(|e| e.to_string())?;
                    queries.push(P16Query {
                        shard,
                        query: query.to_bytes(client.params()).map_err(|e| e.to_string())?,
                    });
                }
                let payload = P16Batch { key, queries }.encode();
                (Slots::Single(targets.len()), payload)
            }
        };
        let body = request(self.param_set, &payload);
        if inline {
            self.sent_inline.set(true);
        }
        Ok(HowlBatch {
            param_set: self.param_set,
            states,
            targets: targets.to_vec(),
            slots: slots.to_vec(),
            positions,
            body,
        })
    }

    /// [`Self::open_notes`] for native callers.
    pub fn open_notes_rust(&self, batch: &HowlBatch, answer: &[u8]) -> Result<Vec<u8>, String> {
        if batch.param_set != self.param_set {
            return Err(format!(
                "a set-{} batch opened by a set-{} client",
                batch.param_set, self.param_set
            ));
        }
        let answer = self.decode_own(answer)?;
        let Body::Notes(notes) = &answer.body else {
            return Err(match answer.body {
                Body::Stale => format!(
                    "the node holds {} leaves, behind the rows asked for",
                    answer.leaf_count
                ),
                other => format!("expected a notes answer, got route {}", other.kind() as u8),
            });
        };
        if notes.responses.len() != batch.states.len() {
            return Err(format!(
                "{} responses for a batch of {}",
                notes.responses.len(),
                batch.states.len()
            ));
        }
        if let Some(bad) = batch
            .positions
            .iter()
            .find(|p| u64::from(**p) >= answer.leaf_count)
        {
            return Err(format!(
                "answer was read at {} leaves, which does not hold position {bad}",
                answer.leaf_count
            ));
        }
        let mut cells = Vec::with_capacity(batch.slots.len() * CELL_BYTES);
        for slot in &batch.slots {
            let Some(bytes) = notes.responses.get(*slot) else {
                return Err(format!("slot {slot} is outside the batch"));
            };
            let cell = match (&self.reader, &batch.states) {
                (Reader::Gadget { crs, .. }, Slots::Gadget(states)) => {
                    let state = states
                        .get(*slot)
                        .ok_or_else(|| format!("slot {slot} is outside the batch"))?;
                    let response = decode_response(bytes)?;
                    raven_client::extract_response_rust(crs, state, &response, CELL_BYTES)?
                }
                (Reader::Single { client, .. }, Slots::Single(_)) => {
                    let client = client.borrow();
                    if bytes.len() != P16_RESPONSE_BYTES {
                        return Err(format!(
                            "a set-2 response of {} bytes, not {P16_RESPONSE_BYTES}",
                            bytes.len()
                        ));
                    }
                    let response = p16::Response::from_bytes(client.params(), bytes)
                        .map_err(|e| format!("response does not decode: {e}"))?;
                    // A served cell is its record and zeros.
                    let mut cell = client.decode(&response).map_err(|e| e.to_string())?;
                    if cell.len() != RECORD_BYTES {
                        return Err(format!("a record decoded to {} bytes", cell.len()));
                    }
                    cell.resize(CELL_BYTES, 0);
                    cell
                }
                _ => return Err("the batch is of another parameter set".to_owned()),
            };
            if cell.len() != CELL_BYTES {
                return Err(format!("a cell decoded to {} bytes", cell.len()));
            }
            cells.extend_from_slice(&cell);
        }
        Ok(cells)
    }

    /// The batch's packing key source bytes would carry, for tests that pin key identity.
    #[doc(hidden)]
    pub fn session_body_rust(&self) -> &[u8] {
        &self.session_body
    }
}

fn decode_response(bytes: &[u8]) -> Result<ServerResponse, String> {
    use bincode::Options;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(format!(
            "response of {} bytes exceeds the {MAX_RESPONSE_BYTES}-byte cap",
            bytes.len()
        ));
    }
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .deserialize(bytes)
        .map_err(|e| format!("response does not decode: {e}"))
}

#[wasm_bindgen]
impl HowlClient {
    /// A client for the node whose params answer this is. Draws a fresh secret and builds its
    /// packing key.
    ///
    /// # Errors
    /// An answer that is not a params answer, key material outside the parameter floors or for
    /// another cell size, or no OS entropy.
    #[wasm_bindgen(constructor)]
    pub fn new(params_answer: &[u8]) -> Result<HowlClient, JsValue> {
        Self::from_params(params_answer).map_err(err)
    }

    /// The body of `POST /howl/v1/session`: this client's one packing key. The same bytes on
    /// every call, so a retry resends exactly what was sent.
    #[wasm_bindgen(js_name = sessionBody)]
    pub fn session_body(&self) -> Vec<u8> {
        self.session_body.clone()
    }

    /// Install the handle from the session answer; later batches go by handle.
    ///
    /// # Errors
    /// Not a session answer, or a handle already installed.
    #[wasm_bindgen(js_name = installSession)]
    pub fn install_session(&mut self, answer: &[u8]) -> Result<(), JsValue> {
        self.install_session_rust(answer).map_err(err)
    }

    /// A batch reading the rows at `positions` from a table of `leaf_count` rows, in random slots.
    ///
    /// # Errors
    /// No positions, more than the ladder cap, a position at or past `leaf_count`, or no OS
    /// entropy.
    #[wasm_bindgen(js_name = buildBatch)]
    pub fn build_batch(&self, positions: &[u32], leaf_count: f64) -> Result<HowlBatch, JsValue> {
        let leaf_count = whole(leaf_count, "leaf count", MAX_LEAVES).map_err(err)?;
        self.build_batch_rust(positions, leaf_count).map_err(err)
    }

    /// A batch with the targets and slot order of an earlier one (its `targets` and
    /// `realSlots`), under this client's key, for a read sent again after the node dropped
    /// its session.
    ///
    /// # Errors
    /// Targets that are not a ladder step within the node's cap, a target at or past
    /// `leaf_count`, a repeated or outside slot, or no OS entropy.
    #[wasm_bindgen(js_name = buildBatchAt)]
    pub fn build_batch_at(
        &self,
        targets: &[u32],
        real_slots: &[u32],
        leaf_count: f64,
    ) -> Result<HowlBatch, JsValue> {
        let leaf_count = whole(leaf_count, "leaf count", MAX_LEAVES).map_err(err)?;
        let slots: Vec<usize> = real_slots.iter().map(|s| *s as usize).collect();
        self.build_batch_at_rust(targets, &slots, leaf_count)
            .map_err(err)
    }

    /// The cells the batch asked for, 256 bytes each in request order, from the node's notes answer.
    ///
    /// # Errors
    /// A stale or malformed answer, a response count other than the batch's, an answer read at
    /// a leaf count that does not hold a requested row, or a response that does not decrypt
    /// to a cell.
    #[wasm_bindgen(js_name = openNotes)]
    pub fn open_notes(&self, batch: &HowlBatch, answer: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.open_notes_rust(batch, answer).map_err(err)
    }
}

/// A built batch: its request body, and the per-slot state that opens its answer. The state
/// never leaves this module.
#[wasm_bindgen]
pub struct HowlBatch {
    param_set: u16,
    states: Slots,
    /// The row each slot reads.
    targets: Vec<u32>,
    /// Slot of each requested position, in request order.
    slots: Vec<usize>,
    positions: Vec<u32>,
    body: Vec<u8>,
}

/// What opens each slot's response: per-slot state under set 1; under set 2 the client's
/// secret alone, so only the count.
enum Slots {
    Gadget(Vec<ClientState>),
    Single(usize),
}

impl Slots {
    fn len(&self) -> usize {
        match self {
            Self::Gadget(states) => states.len(),
            Self::Single(n) => *n,
        }
    }
}

impl std::fmt::Debug for HowlBatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HowlBatch")
            .field("slots", &self.states.len())
            .field("real", &self.positions.len())
            .field("body_bytes", &self.body.len())
            .finish_non_exhaustive()
    }
}

#[wasm_bindgen]
impl HowlBatch {
    /// The body of `POST /howl/v1/notes`.
    #[wasm_bindgen(getter)]
    pub fn body(&self) -> Vec<u8> {
        self.body.clone()
    }
    /// The row each slot reads; with `realSlots`, what `buildBatchAt` takes to ask for the same
    /// rows again.
    #[wasm_bindgen(getter)]
    pub fn targets(&self) -> Vec<u32> {
        self.targets.clone()
    }
    /// Slot of each requested position, in request order.
    #[wasm_bindgen(getter, js_name = realSlots)]
    pub fn real_slots(&self) -> Vec<u32> {
        // slots index a batch of at most the ladder cap
        #[allow(clippy::cast_possible_truncation)]
        self.slots.iter().map(|s| *s as u32).collect()
    }
}

impl HowlBatch {
    /// The body, borrowed.
    pub fn body_rust(&self) -> &[u8] {
        &self.body
    }
}

/// The slots `0..count` in a uniformly random order (Fisher-Yates over the OS generator).
fn shuffled_slots(count: usize) -> Vec<usize> {
    let mut slots: Vec<usize> = (0..count).collect();
    for i in (1..count).rev() {
        slots.swap(i, OsRng.gen_range(0..=i));
    }
    slots
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_refuses_fractions_negatives_and_overflow() {
        assert!(whole(3.0, "x", 10).is_ok());
        for bad in [-1.0, 1.5, 11.0, f64::NAN, f64::INFINITY] {
            assert!(whole(bad, "x", 10).is_err(), "{bad}");
        }
    }

    /// Pearson's statistic of `counts` against a uniform spread over them.
    fn chi_square(counts: &[u32]) -> f64 {
        let total: u32 = counts.iter().sum();
        let expected = f64::from(total) / counts.len() as f64;
        counts
            .iter()
            .map(|&c| (f64::from(c) - expected).powi(2) / expected)
            .sum()
    }

    // The upper 1e-6 point of chi-square with 15 degrees of freedom: a uniform sampler fails
    // this once in a million runs.
    const CHI2_15_AT_1E6: f64 = 56.49;

    #[test]
    fn the_first_real_slot_is_uniform_over_the_batch() {
        let draws = 20_000;
        let mut first = [0u32; 16];
        for _ in 0..draws {
            first[shuffled_slots(16)[0]] += 1;
        }
        let stat = chi_square(&first);
        assert!(
            stat < CHI2_15_AT_1E6,
            "chi-square {stat:.2} over {draws}: {first:?}"
        );
    }
}
