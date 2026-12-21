import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Fastify, { type FastifyInstance } from "fastify";
import { Keypair, Networks, TransactionBuilder } from "@stellar/stellar-sdk";
import { createAdminRoutes } from "./admin.js";
import type { MaintenanceState } from "../lib/maintenance.js";

const ADMIN_KEYPAIR = Keypair.random();
const OTHER_KEYPAIR = Keypair.random();
const SERVER_KEYPAIR = Keypair.random();
const TOKEN_SECRET = "a-test-token-secret-that-is-at-least-32-bytes";
const AUTH_DOMAIN = "ipredict.example";

function buildTestServer(
  maintenanceState: MaintenanceState,
  redis?: { set: (...args: string[]) => Promise<"OK" | null> },
  threshold = 1,
): FastifyInstance {
  const app = Fastify({ logger: false });
  app.register(createAdminRoutes({
    maintenanceState,
    serverSecret: SERVER_KEYPAIR.secret(),
    tokenSecret: TOKEN_SECRET,
    adminAddresses: [ADMIN_KEYPAIR.publicKey()],
    networkPassphrase: Networks.TESTNET,
    authDomain: AUTH_DOMAIN,
    redis: redis as never,
    loadAccount: async (address) => ({
      thresholds: { med_threshold: threshold },
      signers: [{ key: address, weight: 1 }],
    }),
  }));
  return app;
}

async function authenticate(app: FastifyInstance, keypair = ADMIN_KEYPAIR): Promise<string> {
  const challenge = await app.inject({
    method: "POST",
    url: "/admin/auth/challenge",
    payload: { address: keypair.publicKey() },
  });
  expect(challenge.statusCode).toBe(200);

  const transaction = TransactionBuilder.fromXDR(
    challenge.json<{ transaction: string }>().transaction,
    Networks.TESTNET,
  );
  transaction.sign(keypair);
  const signed = transaction.toEnvelope().toXDR("base64").toString();

  const verified = await app.inject({
    method: "POST",
    url: "/admin/auth/verify",
    payload: { transaction: signed },
  });
  expect(verified.statusCode).toBe(200);
  return verified.json<{ token: string }>().token;
}

describe("Admin maintenance routes with SEP-10 authentication", () => {
  let app: FastifyInstance;
  let mockState: MaintenanceState;

  beforeEach(() => {
    mockState = {
      getMode: vi.fn().mockResolvedValue("off"),
      setMode: vi.fn().mockResolvedValue(undefined),
    };
    app = buildTestServer(mockState);
  });

  afterEach(async () => {
    await app?.close();
    vi.useRealTimers();
  });

  it("does not issue a challenge to a wallet outside the configured admin list", async () => {
    const res = await app.inject({
      method: "POST",
      url: "/admin/auth/challenge",
      payload: { address: OTHER_KEYPAIR.publicKey() },
    });
    expect(res.statusCode).toBe(401);
  });

  it("exchanges a valid admin-signed SEP-10 challenge for a short-lived token", async () => {
    const token = await authenticate(app);
    expect(token.split(".")).toHaveLength(3);
  });

  it("rejects missing, malformed and invalid bearer tokens with 401", async () => {
    const missing = await app.inject({ method: "GET", url: "/admin/maintenance" });
    const malformed = await app.inject({
      method: "GET",
      url: "/admin/maintenance",
      headers: { authorization: "Bearer not-a-jwt" },
    });
    expect(missing.statusCode).toBe(401);
    expect(malformed.statusCode).toBe(401);
  });

  it("rejects an expired token", async () => {
    const token = await authenticate(app);
    vi.setSystemTime(Date.now() + 6 * 60 * 1000);

    const res = await app.inject({
      method: "GET",
      url: "/admin/maintenance",
      headers: { authorization: `Bearer ${token}` },
    });
    expect(res.statusCode).toBe(401);
  });

  it("rejects a wallet signature that does not meet its medium threshold", async () => {
    await app.close();
    app = buildTestServer(mockState, undefined, 2);
    const challenge = await app.inject({
      method: "POST",
      url: "/admin/auth/challenge",
      payload: { address: ADMIN_KEYPAIR.publicKey() },
    });
    const transaction = TransactionBuilder.fromXDR(
      challenge.json<{ transaction: string }>().transaction,
      Networks.TESTNET,
    );
    transaction.sign(ADMIN_KEYPAIR);
    const signed = transaction.toEnvelope().toXDR("base64").toString();

    const res = await app.inject({
      method: "POST",
      url: "/admin/auth/verify",
      payload: { transaction: signed },
    });
    expect(res.statusCode).toBe(401);
  });

  it("rejects a signed challenge from a non-admin wallet", async () => {
    const challenge = await app.inject({
      method: "POST",
      url: "/admin/auth/challenge",
      payload: { address: ADMIN_KEYPAIR.publicKey() },
    });
    const transaction = TransactionBuilder.fromXDR(
      challenge.json<{ transaction: string }>().transaction,
      Networks.TESTNET,
    );
    transaction.sign(OTHER_KEYPAIR);
    const signed = transaction.toEnvelope().toXDR("base64").toString();

    const res = await app.inject({
      method: "POST",
      url: "/admin/auth/verify",
      payload: { transaction: signed },
    });
    expect(res.statusCode).toBe(401);
  });

  it("rejects replaying the same signed challenge", async () => {
    const challenge = await app.inject({
      method: "POST",
      url: "/admin/auth/challenge",
      payload: { address: ADMIN_KEYPAIR.publicKey() },
    });
    const transaction = TransactionBuilder.fromXDR(
      challenge.json<{ transaction: string }>().transaction,
      Networks.TESTNET,
    );
    transaction.sign(ADMIN_KEYPAIR);
    const signed = transaction.toEnvelope().toXDR("base64").toString();

    const first = await app.inject({
      method: "POST",
      url: "/admin/auth/verify",
      payload: { transaction: signed },
    });
    const replay = await app.inject({
      method: "POST",
      url: "/admin/auth/verify",
      payload: { transaction: signed },
    });
    expect(first.statusCode).toBe(200);
    expect(replay.statusCode).toBe(401);
  });

  it("allows a valid token to read maintenance mode", async () => {
    vi.mocked(mockState.getMode).mockResolvedValue("read_only");
    const token = await authenticate(app);

    const res = await app.inject({
      method: "GET",
      url: "/admin/maintenance",
      headers: { authorization: `Bearer ${token}` },
    });

    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ mode: "read_only" });
  });

  it("allows a valid token to change maintenance mode", async () => {
    const token = await authenticate(app);

    const res = await app.inject({
      method: "PUT",
      url: "/admin/maintenance",
      headers: { authorization: `Bearer ${token}` },
      payload: { mode: "read_only" },
    });

    expect(res.statusCode).toBe(200);
    expect(mockState.setMode).toHaveBeenCalledWith("read_only");
    expect(res.json()).toEqual({ mode: "read_only", previous: "off" });
  });
});
