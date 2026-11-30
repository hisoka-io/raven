// A wallet that finds its notes and its Merkle paths through a Raven Howl node, and nothing else.
// The chain is used only to send transactions and for the reads Raven does not serve (spent set,
// isKnownRoot). An independent ScanEngine over the chain's own logs grades it, every step. A path is
// built at the pool's newest saved root; before a spend whose inputs are past it, the agent calls
// `checkpoint()` and waits for Raven to serve the new root, so every spend proves at a saved count.
import { ethers } from "ethers";
import {
  DarkAccount,
  Fr,
  toFr,
  addressToFr,
  completeComplianceHistory,
  computeNullifier,
  computePsi,
  deriveCek,
  unwrapCek,
  recoverEvenY,
  discoveryTag,
  isEvenY,
  publicKey,
  pubkeyOwner,
  leaf as computeLeaf,
  SelfMintPreflight,
  buildPublicClaim,
  type HowlNoteRecord,
  type DiscoverySource,
  type OccurrenceRequest,
  type SelfMintAuthorization,
} from "@hisoka/wallets";
import {
  assembleDeposit,
  assembleWithdraw,
  assembleTransfer,
  assembleSplit,
  assembleJoin,
} from "@hisoka/wallets/tx";
import type { AssemblyContext, MerkleWitnessSource } from "@hisoka/wallets/tx";
import {
  KeyRepository,
  InMemoryEphemeralCounterStore,
  UtxoRepository,
  ScanEngine,
  PublicMemoScanner,
  type WalletNote,
  type DiscoveredPublicMemo,
} from "@hisoka/wallets/reference";
import {
  proveDeposit,
  proveWithdraw,
  proveTransfer,
  proveSplit,
  proveJoin,
  provePublicClaim,
  type ProofData,
} from "@hisoka/prover";
import { syncViaDiscovery, type TagCandidate } from "@hisoka/howl-e2e";
import type { Point } from "@zk-kit/baby-jubjub";
import { COMPLIANCE_PK, noteToInput } from "../helpers/fixtures";
import type { DarkPool, MockERC20 } from "../../typechain-types";

const NOTE_TYPE_STANDARD = 0n;
const ASSET_MODULUS = 1n << 160n;
const SELF_LOOKAHEAD = 10;
const INCOMING_LOOKAHEAD = 5;

const HISTORY = completeComplianceHistory({
  genesisPk: COMPLIANCE_PK,
  rotations: [],
  currentPk: COMPLIANCE_PK,
  currentVersion: 1,
});

/** The parts of the Raven client this harness uses. */
export interface RavenSource {
  sync(): Promise<{
    leafCount: number;
    block: number;
    savedLeafCount: number;
    rowsAdded: number;
    rewoundTo?: number;
  }>;
  probeFirst(
    tags: readonly Fr[],
  ): Promise<{ tag: Fr; record: HowlNoteRecord; occurrenceCount: number }[]>;
  fetchOccurrences(
    requests: readonly OccurrenceRequest[],
  ): Promise<(HowlNoteRecord | null)[]>;
  fetchLeafBlock(blockIndex: number): Promise<Fr[]>;
  merkleWitness(
    leafIndex: number,
    leafCount?: number,
  ): Promise<{
    leafIndex: number;
    leafCount: number;
    block: number;
    siblings: Fr[];
    root: Fr;
    leaf: Fr;
  }>;
  readonly state: { leafCount: number; block: number; savedLeafCount: number };
  close(): void;
}

/** Howl's wallet ports as the Raven client package exports them. */
export interface RavenPorts {
  discoverySource(raven: RavenSource): DiscoverySource;
  witnessSource(options: {
    source: RavenSource;
    field: { fromBytes(b: Uint8Array): Fr; toBytes(f: Fr): Uint8Array };
    leafIndexOf(commitment: Fr): number | undefined;
    isKnownRoot(root: Fr): Promise<boolean>;
    leafCount: number;
    observe?(
      witness: { leafIndex: number; leafCount: number; block: number; root: Fr },
      knownRoot: boolean,
    ): Promise<void>;
  }): MerkleWitnessSource;
}

let ports: RavenPorts | undefined;

/** The package the suite loaded; every agent takes Howl's ports from it. */
export function useRavenPorts(sdk: RavenPorts): void {
  ports = sdk;
}

function ravenPorts(): RavenPorts {
  if (ports === undefined)
    throw new Error("useRavenPorts(sdk) was not called before the agents ran");
  return ports;
}

/**
 * Howl's DiscoverySource over the Raven client, as shipped: a tag with no feed match gets the
 * client's padded miss record, which both Howl's scanner and its self-mint preflight accept.
 */
export function discoveryView(raven: RavenSource): DiscoverySource {
  return ravenPorts().discoverySource(raven);
}

const FR_FIELD = {
  fromBytes: (b: Uint8Array) => Fr.fromBuffer(Buffer.from(b)),
  toBytes: (f: Fr) => new Uint8Array(f.toBuffer()),
};

export interface WitnessRecord {
  leafIndex: number;
  leafCount: number;
  block: number;
  root: string;
  knownRoot: boolean;
  chainRootAtCount: boolean;
}

export interface FoundNote {
  leafIndex: number;
  commitment: string;
  value: bigint;
  asset: string;
  spent: boolean;
  incoming: boolean;
}

export interface ReceiveAddress {
  inKey: Fr;
  inPub: Point<bigint>;
  index: number;
}

export type ChainRootAt = (leafCount: number) => Promise<string | undefined>;

/** A note found through Raven, with the key that opens it. */
export type AgentNote = WalletNote & { asset: string; spendScalar: Fr };

/**
 * One dark account per agent name: the signature login derives one account per signer, so each name
 * seeds its own recovery phrase from a per-name signature (as darkpool's own fuji-sim agents do).
 */
export async function agentAccount(
  signer: ethers.Signer,
  name: string,
): Promise<DarkAccount> {
  const seed = ethers.keccak256(
    await signer.signMessage(`Hisoka Test Login ${name}`),
  );
  return DarkAccount.fromMnemonic(
    ethers.Mnemonic.fromEntropy(ethers.dataSlice(seed, 0, 16)).phrase,
  );
}

export class RavenAgent {
  account!: DarkAccount;
  keyRepo!: KeyRepository;
  chainId = 31337n;
  /** Notes found through Raven at the last discovery, keyed by leaf index. */
  notes = new Map<number, AgentNote>();
  /** `checkpoint()` calls this wallet sent to save a root over a note it spends. */
  checkpointsSent = 0;
  readonly issued: ReceiveAddress[] = [];
  readonly witnesses: WitnessRecord[] = [];
  #selfCache = new Map<number, { eph: Fr; tag: Fr } | null>();
  #inCache = new Map<number, { inKey: Fr; inPub: Point<bigint> } | null>();

  private constructor(
    readonly name: string,
    readonly strategy: string,
    readonly signer: ethers.Signer & { address: string },
    readonly darkPool: DarkPool,
    readonly token: MockERC20,
    readonly raven: RavenSource,
    readonly chainRootAt: ChainRootAt,
  ) {}

  static async create(
    name: string,
    strategy: string,
    signer: ethers.Signer & { address: string },
    darkPool: DarkPool,
    token: MockERC20,
    raven: RavenSource,
    chainRootAt: ChainRootAt,
  ): Promise<RavenAgent> {
    const a = new RavenAgent(
      name,
      strategy,
      signer,
      darkPool,
      token,
      raven,
      chainRootAt,
    );
    a.account = await agentAccount(signer, name);
    a.chainId = (await signer.provider!.getNetwork()).chainId;
    a.keyRepo = new KeyRepository(
      a.account,
      new InMemoryEphemeralCounterStore(),
    );
    return a;
  }

  get address(): string {
    return this.signer.address;
  }

  async receiveAddress(): Promise<ReceiveAddress> {
    const addr = await this.keyRepo.nextIncomingAddress();
    const r = { inKey: addr.inKey, inPub: addr.inPub, index: addr.index };
    this.issued.push(r);
    return r;
  }

  async #self(index: number) {
    if (!this.#selfCache.has(index)) {
      const eph = await this.account.getSelfEphemeral(BigInt(index));
      const pub = publicKey(eph);
      this.#selfCache.set(
        index,
        isEvenY(pub) ? { eph, tag: new Fr(pub[0]) } : null,
      );
    }
    return this.#selfCache.get(index)!;
  }

  async #incoming(index: number) {
    if (!this.#inCache.has(index)) {
      const inKey = await this.account.getIncomingKey(BigInt(index));
      const inPub = publicKey(inKey);
      this.#inCache.set(index, isEvenY(inPub) ? { inKey, inPub } : null);
    }
    return this.#inCache.get(index)!;
  }

  /**
   * Find every note this wallet owns through Raven: Howl's own two-round discovery client over
   * the Raven source, with the wallet's tags from its key schedule. Spent status comes from the
   * pool (the spent set is not Raven's).
   */
  async discover(): Promise<{
    found: number;
    rejected: number;
    truncated: number;
  }> {
    const state = this.keyRepo.getState();
    const selfOwner = await pubkeyOwner(await this.account.getSelfSpendPub());
    const ceks = new Map<string, Fr>();
    const spendFor = new Map<
      string,
      { scalar: Fr; incoming: boolean; index: number }
    >();
    const candidates: TagCandidate[] = [];
    for (let i = 0; i < state.selfMintCounter + SELF_LOOKAHEAD; i++) {
      const s = await this.#self(i);
      if (s === null) continue;
      const key = s.tag.toString();
      spendFor.set(key, {
        scalar: await this.account.getSelfSpendKey(),
        incoming: false,
        index: i,
      });
      candidates.push({
        tag: s.tag,
        ownerCommitment: selfOwner,
        cekFor: async (record) => {
          const cek = deriveCek(s.eph, COMPLIANCE_PK);
          ceks.set(`${key}:${record.leafIndex}`, cek);
          return cek;
        },
      });
    }
    for (let i = 0; i < state.incomingIssueCounter + INCOMING_LOOKAHEAD; i++) {
      const s = await this.#incoming(i);
      if (s === null) continue;
      const tag = discoveryTag(s.inPub);
      const key = tag.toString();
      spendFor.set(key, { scalar: s.inKey, incoming: true, index: i });
      candidates.push({
        tag,
        ownerCommitment: await pubkeyOwner(s.inPub),
        cekFor: async (record) => {
          const cek = await unwrapCek(
            record.cekWrap,
            s.inKey,
            recoverEvenY(record.ephemeralPkX.toBigInt()),
          );
          ceks.set(`${key}:${record.leafIndex}`, cek);
          return cek;
        },
      });
    }

    const result = await syncViaDiscovery(
      discoveryView(this.raven),
      candidates,
    );
    const next = new Map<number, AgentNote>();
    for (const n of result.notes) {
      const key = n.tag.toString();
      const cek = ceks.get(`${key}:${n.leafIndex}`);
      const owner = spendFor.get(key);
      if (cek === undefined || owner === undefined)
        throw new Error(`${this.name}: no key for found note ${n.leafIndex}`);
      const p = n.plaintext;
      const psi = await computePsi(cek);
      const note = {
        noteVersion: p[0],
        assetId: p[1],
        noteType: p[2],
        conditionsHash: p[3],
        value: p[4].toBigInt(),
        owner: p[5],
        psi,
        parents: p[6],
      };
      // the same rules Howl's NoteProcessor applies before it counts a note
      if (note.noteType.toBigInt() !== NOTE_TYPE_STANDARD) continue;
      if (note.assetId.toBigInt() >= ASSET_MODULUS) continue;
      if (!note.owner.equals(await pubkeyOwner(publicKey(owner.scalar))))
        continue;
      const commitment = await computeLeaf(note);
      const nullifier = await computeNullifier(
        psi,
        new Fr(BigInt(n.leafIndex)),
      );
      const spent = await this.darkPool.isNullifierSpent(nullifier.toString());
      next.set(n.leafIndex, {
        note,
        commitment,
        leafIndex: n.leafIndex,
        nullifier,
        spendScalar: owner.scalar,
        isIncoming: owner.incoming,
        derivationIndex: owner.index,
        spent,
        asset: ethers.getAddress(ethers.toBeHex(note.assetId.toBigInt(), 20)),
      });
    }
    this.notes = next;
    return {
      found: next.size,
      rejected: result.rejected,
      truncated: result.truncatedTags.length,
    };
  }

  found(): FoundNote[] {
    return [...this.notes.values()]
      .map((n) => ({
        leafIndex: n.leafIndex,
        commitment: n.commitment.toString(),
        value: n.note.value,
        asset: n.asset,
        spent: n.spent,
        incoming: n.isIncoming,
      }))
      .sort((a, b) => a.leafIndex - b.leafIndex);
  }

  balance(asset: string): bigint {
    let total = 0n;
    for (const n of this.notes.values())
      if (!n.spent && n.asset === ethers.getAddress(asset))
        total += n.note.value;
    return total;
  }

  unspent(asset: string): AgentNote[] {
    return [...this.notes.values()]
      .filter((n) => !n.spent && n.asset === ethers.getAddress(asset))
      .sort((a, b) => a.leafIndex - b.leafIndex);
  }

  spentNotes(): AgentNote[] {
    return [...this.notes.values()].filter((n) => n.spent);
  }

  /** The chain's own view of this wallet, from every note event the pool emitted. */
  async oracle(): Promise<FoundNote[]> {
    const account = await agentAccount(this.signer, this.name);
    const keys = new KeyRepository(
      account,
      new InMemoryEphemeralCounterStore(),
    );
    const utxo = new UtxoRepository();
    const scan = new ScanEngine(
      this.darkPool as unknown as ethers.Contract,
      keys,
      utxo,
      COMPLIANCE_PK,
      undefined,
      20,
      0,
    );
    await scan.sync(0);
    return utxo
      .getAllNotes()
      .map((n) => ({
        leafIndex: Number(n.leafIndex),
        commitment: n.commitment.toString(),
        value: n.note.value,
        asset: ethers.getAddress(ethers.toBeHex(n.note.assetId.toBigInt(), 20)),
        spent: n.spent,
        incoming: n.isIncoming,
      }))
      .sort((a, b) => a.leafIndex - b.leafIndex);
  }

  /**
   * Save a root over `leafIndex` with `checkpoint()` and wait until Raven serves it: the pool saves
   * one on its own only at 16 pending leaves or an inserting action 10 minutes after the last.
   */
  async saveRootOver(leafIndex: number): Promise<void> {
    await (await this.darkPool.connect(this.signer).checkpoint()).wait();
    this.checkpointsSent += 1;
    const t0 = Date.now();
    while ((await this.raven.sync(), this.raven.state.savedLeafCount) <= leafIndex) {
      if (Date.now() - t0 > 120_000)
        throw new Error(
          `${this.name}: Raven serves no saved root over leaf ${leafIndex} after checkpoint()`,
        );
      await new Promise((r) => setTimeout(r, 50));
    }
  }

  /**
   * Before a spend: every input under one saved root, so all its paths are taken at one count. A
   * root saved between two paths of one spend would put them under different roots.
   */
  async #cover(...inputs: AgentNote[]): Promise<void> {
    const last = Math.max(...inputs.map((n) => Number(n.leafIndex)));
    await this.raven.sync();
    if (this.raven.state.savedLeafCount <= last) await this.saveRootOver(last);
  }

  /**
   * Merkle paths from Raven only, checked against the pool before a proof is built on them, all
   * at the saved count the last sync read (a spend's `#cover` syncs first).
   */
  witnessSource(): MerkleWitnessSource {
    return ravenPorts().witnessSource({
      source: this.raven,
      field: FR_FIELD,
      leafCount: this.raven.state.savedLeafCount,
      leafIndexOf: (commitment) => {
        const owned = [...this.notes.values()].find((n) =>
          n.commitment.equals(commitment),
        );
        return owned === undefined ? undefined : Number(owned.leafIndex);
      },
      isKnownRoot: (root) => this.darkPool.isKnownRoot(root.toString()),
      observe: async (w, knownRoot) => {
        const root = w.root.toString();
        const chainRoot = await this.chainRootAt(w.leafCount);
        this.witnesses.push({
          leafIndex: w.leafIndex,
          leafCount: w.leafCount,
          block: w.block,
          root,
          knownRoot,
          chainRootAtCount:
            chainRoot !== undefined && BigInt(chainRoot) === BigInt(root),
        });
      },
    });
  }

  ctx(): AssemblyContext {
    return {
      compliancePk: COMPLIANCE_PK,
      complianceVersion: 1,
      complianceHistory: HISTORY,
      chainId: this.chainId,
      poolAddress: this.darkPool.target.toString(),
      deploymentAnchor: 0n,
      merkle: this.witnessSource(),
    };
  }

  async #selfMints(count: 1 | 2): Promise<readonly SelfMintAuthorization[]> {
    const preflight = new SelfMintPreflight({
      allocator: { next: () => this.keyRepo.nextSelfEphemeral() },
      discovery: discoveryView(this.raven),
      history: HISTORY,
      ownerCommitment: await pubkeyOwner(await this.keyRepo.getSelfSpendPub()),
      domain: {
        chainId: this.chainId,
        poolAddress: this.darkPool.target.toString(),
        deploymentAnchor: 0n,
      },
    });
    return count === 1 ? preflight.take(1) : preflight.take(2);
  }

  /**
   * Two self ephemerals that Howl's self-mint preflight cleared over Raven, for outputs minted by a
   * circuit with no Howl assembler (Kage's swap_intent). The authorization handles are opaque and
   * Howl exports no way to consume them, so the allocator is wrapped and a run that skipped any
   * candidate is refused instead of guessed at.
   */
  async clearedSelfEphemerals(): Promise<
    [{ eph: Fr; index: number }, { eph: Fr; index: number }]
  > {
    const issued: { eph: Fr; index: number }[] = [];
    const preflight = new SelfMintPreflight({
      allocator: {
        next: async () => {
          const c = await this.keyRepo.nextSelfEphemeral();
          issued.push({ eph: c.eph, index: c.index });
          return c;
        },
      },
      discovery: discoveryView(this.raven),
      history: HISTORY,
      ownerCommitment: await pubkeyOwner(await this.keyRepo.getSelfSpendPub()),
      domain: {
        chainId: this.chainId,
        poolAddress: this.darkPool.target.toString(),
        deploymentAnchor: 0n,
      },
    });
    await preflight.take(2);
    if (issued.length !== 2)
      throw new Error(
        `${this.name}: preflight skipped ${issued.length - 2} candidates; refusing to guess which were cleared`,
      );
    return [issued[0]!, issued[1]!];
  }

  /** Raven's path for an owned note at a count the wallet picks, checked like witnessFor. */
  async witnessAt(n: AgentNote, leafCount: number) {
    const w = await this.raven.merkleWitness(Number(n.leafIndex), leafCount);
    if (!w.leaf.equals(n.commitment))
      throw new Error(
        `${this.name}: Raven's leaf ${n.leafIndex} is not the note`,
      );
    const root = w.root.toString();
    const knownRoot = await this.darkPool.isKnownRoot(root);
    const chainRoot = await this.chainRootAt(w.leafCount);
    this.witnesses.push({
      leafIndex: w.leafIndex,
      leafCount: w.leafCount,
      block: w.block,
      root,
      knownRoot,
      chainRootAtCount:
        chainRoot !== undefined && BigInt(chainRoot) === BigInt(root),
    });
    if (!knownRoot)
      throw new Error(
        `${this.name}: Raven's root at ${leafCount} is not known`,
      );
    return w;
  }

  async selfSpendScalar(): Promise<Fr> {
    return this.account.getSelfSpendKey();
  }

  #input(n: AgentNote) {
    return {
      note: noteToInput(n.note),
      leaf: n.commitment,
      leafIndex: Number(n.leafIndex),
      spendScalar: n.spendScalar,
    };
  }

  pick(asset: string, min: bigint): AgentNote {
    const n = this.unspent(asset).find((x) => x.note.value >= min);
    if (n === undefined)
      throw new Error(
        `${this.name}: no unspent note of ${asset} holding ${min}`,
      );
    return n;
  }

  // ---- proofs (built only from Raven-found notes and Raven paths) ----

  async proveDeposit(amount: bigint, asset: string): Promise<ProofData> {
    const [selfMint] = await this.#selfMints(1);
    const assembled = await assembleDeposit(this.ctx(), {
      value: amount,
      assetId: addressToFr(asset),
      spendScalar: await this.account.getSelfSpendKey(),
      selfMint: selfMint!,
    });
    return proveDeposit(assembled.inputs);
  }

  async proveWithdraw(
    input: AgentNote,
    amount: bigint,
    recipient: string,
    intentHash: Fr = toFr(0n),
  ): Promise<ProofData> {
    await this.#cover(input);
    const [changeMint] = await this.#selfMints(1);
    const assembled = await assembleWithdraw(this.ctx(), {
      input: this.#input(input),
      value: amount,
      recipient: addressToFr(recipient),
      selfSpendScalar: await this.account.getSelfSpendKey(),
      changeMint: changeMint!,
      intentHash,
    });
    return proveWithdraw(assembled.inputs);
  }

  async proveTransfer(
    input: AgentNote,
    amount: bigint,
    to: Point<bigint>,
  ): Promise<ProofData> {
    await this.#cover(input);
    const [changeMint] = await this.#selfMints(1);
    const assembled = await assembleTransfer(this.ctx(), {
      input: this.#input(input),
      value: amount,
      recipientInPub: to,
      selfSpendScalar: await this.account.getSelfSpendKey(),
      changeMint: changeMint!,
    });
    return proveTransfer(assembled.inputs);
  }

  async proveSplit(input: AgentNote, amountA: bigint): Promise<ProofData> {
    await this.#cover(input);
    const selfMints = await this.#selfMints(2);
    const assembled = await assembleSplit(this.ctx(), {
      input: this.#input(input),
      value1: amountA,
      selfSpendScalar: await this.account.getSelfSpendKey(),
      selfMints: selfMints as readonly [
        SelfMintAuthorization,
        SelfMintAuthorization,
      ],
    });
    return proveSplit(assembled.inputs);
  }

  async proveJoin(a: AgentNote, b: AgentNote): Promise<ProofData> {
    await this.#cover(a, b);
    const [selfMint] = await this.#selfMints(1);
    const assembled = await assembleJoin(this.ctx(), {
      inputA: this.#input(a),
      inputB: this.#input(b),
      selfSpendScalar: await this.account.getSelfSpendKey(),
      selfMint: selfMint!,
    });
    return proveJoin(assembled.inputs);
  }

  /** A public receiving address for an incoming public memo (a swap output or a public transfer). */
  async publicAddress(): Promise<Point<bigint>> {
    return this.account.getPublicIncomingPub(BigInt(this.publicIssued++));
  }
  publicIssued = 0;

  /** Public memos addressed to this wallet, found as Howl finds them today: from the pool's logs. */
  async publicMemos(): Promise<DiscoveredPublicMemo[]> {
    const scanner = new PublicMemoScanner(
      this.darkPool as unknown as ethers.Contract,
      await this.account.getViewKey(),
    );
    return scanner.scan(0);
  }

  async proveClaim(memo: DiscoveredPublicMemo): Promise<ProofData> {
    const [selfMint] = await this.#selfMints(1);
    const assembled = await buildPublicClaim({
      memo,
      viewKey: await this.account.getViewKey(),
      ownerIndex: memo.ownerIndex,
      compliancePk: COMPLIANCE_PK,
      complianceVersion: 1,
      complianceHistory: HISTORY,
      chainId: this.chainId,
      poolAddress: this.darkPool.target.toString(),
      deploymentAnchor: 0n,
      keys: this.keyRepo,
      selfMint: selfMint!,
      currentTimestamp: Number(
        (await this.signer.provider!.getBlock("latest"))!.timestamp,
      ),
    });
    return provePublicClaim(assembled.inputs);
  }
}
