#!/usr/bin/env node
// A JSON-RPC endpoint that passes every call on and leaves the last log of one contract out of every
// answer: what a node fed by it lists must fail compare-logs.
//
//   drop-log.mjs <port> <upstream> <contract>
import { createServer } from "node:http";

const [port, upstream, contract] = process.argv.slice(2);
const call = async (body) => {
  const response = await fetch(upstream, { method: "POST", headers: { "content-type": "application/json" }, body });
  return response.json();
};
const filter = { address: contract, fromBlock: "0x0", toBlock: "latest" };
const { result } = await call(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getLogs", params: [filter] }));
const dropped = result.at(-1);
if (dropped === undefined) throw new Error(`${contract} has no log to leave out`);

createServer(async (request, response) => {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  const answer = await call(Buffer.concat(chunks));
  if (Array.isArray(answer.result)) {
    answer.result = answer.result.filter(
      (log) => log.blockHash !== dropped.blockHash || log.logIndex !== dropped.logIndex,
    );
  }
  response.setHeader("content-type", "application/json");
  response.end(JSON.stringify(answer));
}).listen(Number(port), "127.0.0.1");
