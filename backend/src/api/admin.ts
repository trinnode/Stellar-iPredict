import type { FastifyPluginAsync } from "fastify";
import type { Redis } from "ioredis";
import type { MaintenanceState, MaintenanceMode } from "../lib/maintenance.js";
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { Horizon, Keypair, Networks, WebAuth } from "@stellar/stellar-sdk";

const CHALLENGE_TTL_SECONDS = 300;
const TOKEN_TTL_SECONDS = 300;
const TOKEN_ISSUER = "ipredict-admin";
const TOKEN_AUDIENCE = "ipredict-admin";

export interface AdminRoutesOptions {
  maintenanceState: MaintenanceState;
  serverSecret: string;
  tokenSecret: string;
  adminAddresses: string[];
  networkPassphrase: string;
  authDomain: string;
  redis?: Redis;
  horizonUrl?: string;
  loadAccount?: (address: string) => Promise<{
    thresholds: { med_threshold: number };
    signers: Array<{ key: string; weight: number }>;
  }>;
}

interface AdminTokenPayload {
  iss: string;
  aud: string;
  sub: string;
  iat: number;
  exp: number;
}

const consumedChallenges = new Map<string, number>();

function base64Url(value: string | Buffer): string {
  return Buffer.from(value).toString("base64url");
}

function signToken(address: string, secret: string, now = Math.floor(Date.now() / 1000)): string {
  const header = base64Url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload: AdminTokenPayload = {
    iss: TOKEN_ISSUER,
    aud: TOKEN_AUDIENCE,
    sub: address,
    iat: now,
    exp: now + TOKEN_TTL_SECONDS,
  };
  const encodedPayload = base64Url(JSON.stringify(payload));
  const signingInput = `${header}.${encodedPayload}`;
  const signature = createHmac("sha256", secret).update(signingInput).digest();
  return `${signingInput}.${signature.toString("base64url")}`;
}

function verifyToken(
  token: string,
  secret: string,
  allowedAddresses: Set<string>,
  now = Math.floor(Date.now() / 1000),
): string | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;

  const [encodedHeader, encodedPayload, encodedSignature] = parts;
  try {
    const header = JSON.parse(Buffer.from(encodedHeader, "base64url").toString("utf8")) as {
      alg?: string;
      typ?: string;
    };
    if (header.alg !== "HS256" || header.typ !== "JWT") return null;

    const expected = createHmac("sha256", secret)
      .update(`${encodedHeader}.${encodedPayload}`)
      .digest();
    const supplied = Buffer.from(encodedSignature, "base64url");
    if (supplied.length !== expected.length || !timingSafeEqual(supplied, expected)) return null;

    const payload = JSON.parse(Buffer.from(encodedPayload, "base64url").toString("utf8")) as Partial<AdminTokenPayload>;
    if (
      payload.iss !== TOKEN_ISSUER ||
      payload.aud !== TOKEN_AUDIENCE ||
      typeof payload.sub !== "string" ||
      typeof payload.iat !== "number" ||
      typeof payload.exp !== "number" ||
      payload.iat > now + 30 ||
      payload.exp <= now ||
      payload.exp <= payload.iat ||
      payload.exp - payload.iat > TOKEN_TTL_SECONDS ||
      !allowedAddresses.has(payload.sub)
    ) {
      return null;
    }
    return payload.sub;
  } catch {
    return null;
  }
}

export const createAdminRoutes = (options: AdminRoutesOptions): FastifyPluginAsync => {
  return async (server) => {
    const serverKeypair = Keypair.fromSecret(options.serverSecret);
    const horizonUrl = options.horizonUrl ?? (
      options.networkPassphrase === Networks.TESTNET
        ? "https://horizon-testnet.stellar.org"
        : "https://horizon.stellar.org"
    );
    const loadAccount = options.loadAccount ?? (async (address: string) => {
      const account = await new Horizon.Server(horizonUrl).loadAccount(address);
      return { thresholds: account.thresholds, signers: account.signers };
    });
    const allowedAddresses = new Set(options.adminAddresses);
    if (allowedAddresses.size === 0) {
      throw new Error("ADMIN_WALLETS must contain at least one Stellar public key");
    }
    if (Buffer.byteLength(options.tokenSecret, "utf8") < 32) {
      throw new Error("ADMIN_TOKEN_SECRET must contain at least 32 bytes");
    }

    const consumeChallenge = async (hash: string): Promise<boolean> => {
      const key = `admin:challenge:used:${hash}`;
      if (options.redis) {
        return (await options.redis.set(key, "1", "EX", CHALLENGE_TTL_SECONDS, "NX")) === "OK";
      }

      const now = Date.now();
      for (const [knownHash, expiresAt] of consumedChallenges) {
        if (expiresAt <= now) consumedChallenges.delete(knownHash);
      }
      if (consumedChallenges.has(hash)) return false;
      consumedChallenges.set(hash, now + CHALLENGE_TTL_SECONDS * 1000);
      return true;
    };

    const authenticate = (authHeader: string | undefined): string | null => {
      if (!authHeader) return null;
      const match = /^Bearer\s+([^\s]+)$/i.exec(authHeader);
      if (!match) return null;
      return verifyToken(match[1], options.tokenSecret, allowedAddresses);
    };

    // SEP-10 challenge issuance. Only configured admin wallets may request a challenge.
    server.post<{ Body: { address: string } }>(
      "/admin/auth/challenge",
      { schema: { hide: true } },
      async (request, reply) => {
        const address = request.body?.address;
        if (typeof address !== "string" || !allowedAddresses.has(address)) {
          return reply.status(401).send({ error: "Unauthorized" });
        }

        try {
          const transaction = WebAuth.buildChallengeTx(
            serverKeypair,
            address,
            options.authDomain,
            CHALLENGE_TTL_SECONDS,
            options.networkPassphrase,
            options.authDomain,
          );
          request.log.info(
            { event: "admin_auth_challenge_issued", actor: address },
            "Admin authentication challenge issued",
          );
          reply.header("Cache-Control", "no-store");
          return reply.status(200).send({
            transaction,
            networkPassphrase: options.networkPassphrase,
            expiresIn: CHALLENGE_TTL_SECONDS,
          });
        } catch {
          return reply.status(400).send({ error: "Invalid challenge request" });
        }
      },
    );

    // Verify the server-issued SEP-10 transaction and exchange it for a short-lived bearer token.
    server.post<{ Body: { transaction: string } }>(
      "/admin/auth/verify",
      { schema: { hide: true } },
      async (request, reply) => {
        const signedTransaction = request.body?.transaction;
        if (typeof signedTransaction !== "string" || signedTransaction.length === 0) {
          return reply.status(401).send({ error: "Unauthorized" });
        }

        try {
          const { clientAccountID, tx } = WebAuth.readChallengeTx(
            signedTransaction,
            serverKeypair.publicKey(),
            options.networkPassphrase,
            options.authDomain,
            options.authDomain,
          );
          if (!allowedAddresses.has(clientAccountID)) {
            return reply.status(401).send({ error: "Unauthorized" });
          }

          // Load the wallet's current signer weights and enforce its medium threshold,
          // rather than treating a master-key signature as sufficient on every account.
          const account = await loadAccount(clientAccountID);
          const verifiedSigners = WebAuth.verifyChallengeTxThreshold(
            signedTransaction,
            serverKeypair.publicKey(),
            options.networkPassphrase,
            account.thresholds.med_threshold,
            account.signers,
            options.authDomain,
            options.authDomain,
          );
          if (verifiedSigners.length === 0) {
            return reply.status(401).send({ error: "Unauthorized" });
          }

          // Transaction.hash() excludes envelope signatures, preventing the same challenge
          // from being replayed with a differently encoded signature set.
          const challengeHash = createHash("sha256").update(tx.hash()).digest("hex");
          if (!(await consumeChallenge(challengeHash))) {
            return reply.status(401).send({ error: "Unauthorized" });
          }

          const token = signToken(clientAccountID, options.tokenSecret);
          request.log.info(
            { event: "admin_authenticated", actor: clientAccountID },
            "Admin wallet authenticated",
          );
          reply.header("Cache-Control", "no-store");
          return reply.status(200).send({
            token,
            tokenType: "Bearer",
            expiresIn: TOKEN_TTL_SECONDS,
            address: clientAccountID,
          });
        } catch {
          request.log.warn({ event: "admin_authentication_failed" }, "Admin wallet authentication failed");
          return reply.status(401).send({ error: "Unauthorized" });
        }
      },
    );

    // GET /admin/maintenance — query current maintenance mode.
    server.get(
      "/admin/maintenance",
      { schema: { hide: true } },
      async (request, reply) => {
        const actor = authenticate(request.headers.authorization);
        if (!actor) return reply.status(401).send({ error: "Unauthorized" });

        request.log.info(
          { event: "admin_action", action: "maintenance_read", actor },
          "Admin action",
        );
        reply.header("Cache-Control", "no-store");
        const mode = await options.maintenanceState.getMode();
        return reply.status(200).send({ mode });
      },
    );

    // PUT /admin/maintenance — set maintenance mode.
    server.put<{ Body: { mode: MaintenanceMode } }>(
      "/admin/maintenance",
      { schema: { hide: true } },
      async (request, reply) => {
        const actor = authenticate(request.headers.authorization);
        if (!actor) return reply.status(401).send({ error: "Unauthorized" });

        request.log.info(
          { event: "admin_action", action: "maintenance_mode_change", actor },
          "Admin action",
        );
        const mode = request.body?.mode;
        if (!mode || !["off", "read_only", "full"].includes(mode)) {
          return reply.status(400).send({
            error: "Bad Request",
            message: 'mode must be one of: "off", "read_only", "full"',
          });
        }

        const oldMode = await options.maintenanceState.getMode();
        await options.maintenanceState.setMode(mode);
        request.log.warn(
          {
            event: "maintenance_mode_changed",
            oldMode,
            newMode: mode,
            actor,
          },
          "Maintenance mode changed",
        );
        return reply.status(200).send({ mode, previous: oldMode });
      },
    );
  };
};
