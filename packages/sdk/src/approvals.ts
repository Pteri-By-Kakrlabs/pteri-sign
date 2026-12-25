/**
 * Ask a person for a yes through the Pteri app, and act only on their signed answer.
 *
 * Your service signs a request. The app shows it, the person unlocks the device and
 * answers, and the app signs that answer for this exact text. The checks run here, in
 * your own process, so nothing between you and the person can invent an approval.
 */
import { bytesToBase64url, bytesToHex, utf8 } from './encoding.js';
import { MemoryNonceStore, verifyEnvelope, type NonceStore, type SignedEnvelope } from './envelope.js';
import { isAddress, verifyMessage } from './keys.js';
import { PteriSigner } from './signer.js';
import { randomBytes, sha256 } from './webcrypto.js';

const REQUEST_TYPE = 'pteri.approval.request.v1';
const ANSWER_TYPE = 'pteri.approval.answer.v1';
const FETCH_TYPE = 'pteri.approval.fetch.v1';
const LINK_TYPE = 'pteri.connect.v1';
const DEVICE_TYPE = 'pteri.device.v1';
const LINK_PREFIX = 'pteri-connect:';

export const DEFAULT_APPROVAL_TTL_MS = 10 * 60_000;
/** The app refuses requests that live longer. */
export const MAX_APPROVAL_TTL_MS = 24 * 60 * 60_000;
const DEFAULT_LINK_TTL_MS = 10 * 60_000;

/** Line breaks, invisible characters and direction overrides can make text look different from what it says. */
const MISLEADING = /[\p{Cc}\p{Cs}\u061C\u200B\u200E\u200F\u2028-\u202E\u2060-\u206F\uFEFF\u{E0000}-\u{E007F}]/u;

/** A text and the signature of whoever wrote it. */
export interface SignedText {
  address: string;
  message: string;
  signature: string;
}

export interface LinkedDevice {
  /** Pteri address of the person's app. */
  address: string;
  /** What the person's device calls itself. For display only. */
  name: string;
}

/** Remembers which device belongs to which account. Implement it over your database. */
export interface DeviceStore {
  get(account: string): LinkedDevice | null | undefined | Promise<LinkedDevice | null | undefined>;
  set(account: string, device: LinkedDevice): unknown;
}

export interface PteriApprovalsOptions {
  /** Your service's own key. Use the same one every time: linked apps accept requests from this key only. */
  signer: PteriSigner;
  /** Your service's name, as people see it. Up to 60 characters. */
  name: string;
  /** Where the app reaches receive(). Must be https, or http on this computer. */
  url: string;
  /** Unique ID of your service. Default: the host in `url`. */
  service?: string;
  /** Default: in memory, so links are lost when the process stops. */
  devices?: DeviceStore;
  /** Default: in memory. Share one between processes, as for verifyEnvelope(). */
  nonceStore?: NonceStore;
  /** Most requests that one account can have waiting. Default 5. */
  maxWaiting?: number;
}

export interface AskOptions {
  /** The account that you used in linkCode(). */
  to: string;
  /** The question. Up to 120 characters. */
  title: string;
  /** What the person needs to know to decide: at most 12. Labels up to 40 characters, values up to 200. */
  facts?: Record<string, string>;
  /** Who or what is asking. Default: the service's name. */
  requestedBy?: string;
  /** 'signin' makes the person type a number that you show on the sign-in screen. Default 'task'. */
  kind?: 'task' | 'signin';
  /** How long the person has to answer. Default 10 minutes, at most 24 hours. */
  ttlMs?: number;
}

export interface ApprovalAnswer {
  id: string;
  /** The only field to check before you act. */
  approved: boolean;
  status: 'approved' | 'denied' | 'expired' | 'cancelled';
  /** The person says that they did not start this sign-in. Somebody may know their password. */
  reported: boolean;
  /** Keep this: it proves who answered, and to exactly what. Null if nobody answered. */
  proof: ApprovalProof | null;
}

export interface ApprovalProof {
  request: SignedText;
  answer: SignedEnvelope;
}

export interface PendingApproval {
  id: string;
  /** For 'signin': show this on the sign-in screen, and nowhere else. */
  number: string | null;
  expiresAt: number;
  answer: Promise<ApprovalAnswer>;
  /** Withdraw the question. */
  cancel(): void;
}

export type ApprovalErrorCode = 'NOT_LINKED' | 'TOO_MANY_WAITING' | 'ALREADY_LINKED';

export class PteriApprovalError extends Error {
  constructor(
    readonly code: ApprovalErrorCode,
    message: string,
  ) {
    super(message);
    this.name = 'PteriApprovalError';
  }
}

interface Waiting {
  to: string;
  account: string;
  number: string | null;
  signed: SignedText;
  hash: string;
  expiresAt: number;
  finish(status: ApprovalAnswer['status'], reported?: boolean, answer?: SignedEnvelope): void;
}

/** Sent back to the app as the reason for a 400. */
class Refused extends Error {}

export class PteriApprovals {
  readonly service: string;
  private readonly signer: PteriSigner;
  private readonly name: string;
  private readonly url: string;
  private readonly devices: DeviceStore;
  private readonly nonceStore: NonceStore;
  private readonly maxWaiting: number;
  private readonly links = new Map<string, { account: string; replace: boolean; expiresAt: number }>();
  private readonly waiting = new Map<string, Waiting>();

  constructor(options: PteriApprovalsOptions) {
    if (!(options.signer instanceof PteriSigner)) throw new TypeError('signer must be a PteriSigner');
    const url = new URL(options.url);
    const local = url.protocol === 'http:' && ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    if (url.protocol !== 'https:' && !local) throw new TypeError('url must use https');
    this.signer = options.signer;
    this.url = checkText(options.url, 'url', 300);
    this.name = checkText(options.name, 'name', 60);
    this.service = checkText(options.service ?? url.host, 'service', 100);
    this.devices = options.devices ?? new Map<string, LinkedDevice>();
    this.nonceStore = options.nonceStore ?? new MemoryNonceStore();
    this.maxWaiting = options.maxWaiting ?? 5;
  }

  /**
   * A one-time code that links a person's app to `account`. Show it as a QR code, and only to that person, after they
   * signed in: whoever uses it can approve for this account.
   */
  async linkCode(account: string, options: { ttlMs?: number; replace?: boolean } = {}): Promise<string> {
    checkAccount(account);
    const replace = options.replace ?? false;
    if (!replace && (await this.devices.get(account))) {
      throw new PteriApprovalError('ALREADY_LINKED', 'This account already has a linked app. Pass { replace: true } to change it.');
    }
    const now = Date.now();
    for (const [token, link] of this.links) {
      if (link.expiresAt <= now || link.account === account) this.links.delete(token); // the newest code is the only one
    }
    const token = bytesToBase64url(randomBytes(24));
    const expiresAt = now + checkTtl(options.ttlMs ?? DEFAULT_LINK_TTL_MS);
    this.links.set(token, { account, replace, expiresAt });
    const signed = await this.sign({ type: LINK_TYPE, service: this.service, name: this.name, url: this.url, token, expiresAt });
    // The signature contains the address, so these two parts are everything. Short enough for a QR code.
    return `${LINK_PREFIX}${signed.signature}.${bytesToBase64url(utf8(signed.message))}`;
  }

  /** Ask and wait for the answer. Act only if `answer.approved` is true. */
  async ask(options: AskOptions): Promise<ApprovalAnswer> {
    return (await this.start(options)).answer;
  }

  /** Like ask(), but returns at once. Use it for sign-in, where you must show the number while you wait. */
  async start(options: AskOptions): Promise<PendingApproval> {
    const { to: account, kind = 'task' } = options;
    checkAccount(account);
    if (kind !== 'task' && kind !== 'signin') throw new TypeError("kind must be 'task' or 'signin'");
    const title = checkText(options.title, 'title', 120);
    const requestedBy = checkText(options.requestedBy ?? this.name, 'requestedBy', 100);
    const facts = Object.entries(options.facts ?? {}).map(([label, value]) => ({
      label: checkText(label, 'a fact label', 40),
      value: checkText(value, `the fact "${label}"`, 200),
    }));
    if (facts.length > 12) throw new RangeError('facts can have at most 12 entries');
    const ttl = checkTtl(options.ttlMs ?? DEFAULT_APPROVAL_TTL_MS);

    const device = await this.devices.get(account);
    if (!device) throw new PteriApprovalError('NOT_LINKED', 'No Pteri app is linked to this account.');
    if (!isAddress(device.address)) throw new TypeError('The device store returned an invalid address');

    const id = bytesToHex(randomBytes(12));
    const number = kind === 'signin' ? twoDigits() : null;
    const createdAt = Date.now();
    const expiresAt = createdAt + ttl;
    const signed = await this.sign({
      type: REQUEST_TYPE,
      id,
      service: this.service,
      to: device.address,
      kind,
      title,
      requestedBy,
      facts,
      number: number !== null,
      createdAt,
      expiresAt,
    });
    const hash = await textHash(signed.message);

    // Nothing is awaited between this check and the insert below, so the limit cannot be raced.
    if ([...this.waiting.values()].filter((w) => w.account === account).length >= this.maxWaiting) {
      throw new PteriApprovalError('TOO_MANY_WAITING', `${this.maxWaiting} requests are already waiting for this account.`);
    }
    let resolve!: (answer: ApprovalAnswer) => void;
    const answer = new Promise<ApprovalAnswer>((r) => (resolve = r));
    const finish: Waiting['finish'] = (status, reported = false, envelope) => {
      if (!this.waiting.delete(id)) return;
      clearTimeout(timer);
      resolve({ id, approved: status === 'approved', status, reported, proof: envelope ? { request: signed, answer: envelope } : null });
    };
    const timer = setTimeout(() => finish('expired'), ttl);
    // In Node, a waiting question should not stop your process from ending. Browsers return a number here.
    (timer as unknown as { unref?: () => void }).unref?.();
    this.waiting.set(id, { to: device.address, account, number, signed, hash, expiresAt, finish });
    return { id, number, expiresAt, answer, cancel: () => finish('cancelled') };
  }

  /**
   * Handles a POST from the app. `action` is the last part of the path: 'devices', 'requests' or 'answers'.
   * `body` is the parsed JSON. Send back `status` and `body` as JSON. Never throws because of bad input.
   */
  async receive(action: string, body: unknown): Promise<{ status: number; body: Record<string, unknown> }> {
    try {
      switch (action) {
        case 'devices':
          return { status: 200, body: await this.link(body) };
        case 'requests':
          return { status: 200, body: await this.list(body) };
        case 'answers':
          return { status: 200, body: await this.accept(body) };
        default:
          return { status: 404, body: { error: 'NOT_FOUND' } };
      }
    } catch (error) {
      if (error instanceof Refused) return { status: 400, body: { error: error.message } };
      throw error; // your device store failed: let your server report it
    }
  }

  private async link(body: unknown): Promise<Record<string, unknown>> {
    const { payload, signer } = await this.open(body, DEVICE_TYPE);
    const token = String(payload.token);
    const link = this.links.get(token);
    this.links.delete(token); // one use only, whatever happens next
    if (!link || link.expiresAt <= Date.now()) throw new Refused('LINK_CODE_NOT_VALID');
    if (!link.replace && (await this.devices.get(link.account))) throw new Refused('ALREADY_LINKED');
    const name = typeof payload.device === 'string' ? payload.device.replace(new RegExp(MISLEADING, 'gu'), '').slice(0, 60) : '';
    await this.devices.set(link.account, { address: signer, name: name || 'Pteri app' });
    // Questions for the old device can no longer be answered by the right person.
    for (const w of [...this.waiting.values()]) if (w.account === link.account && w.to !== signer) w.finish('cancelled');
    return {};
  }

  private async list(body: unknown): Promise<Record<string, unknown>> {
    const { envelope, signer } = await this.open(body, FETCH_TYPE);
    const mine = () => [...this.waiting.values()].filter((w) => w.to === signer && w.expiresAt > Date.now());
    // Anyone can make a key, so nothing is remembered about strangers: they could fill the store.
    if (mine().length === 0) return { requests: [] };
    const fresh = await this.nonceStore.checkAndSet(`${signer}:${envelope.nonce}`, envelope.expiresAt + 30_000, Date.now());
    if (!fresh) throw new Refused('REPLAYED');
    return { requests: mine().map((w) => w.signed) };
  }

  private async accept(body: unknown): Promise<Record<string, unknown>> {
    const { payload, signer } = await this.open(body, ANSWER_TYPE);
    // From here to finish() nothing is awaited, so one request can never be answered twice.
    const request = this.waiting.get(String(payload.request));
    if (!request || request.to !== signer || request.expiresAt <= Date.now()) throw new Refused('NOT_WAITING');
    if (payload.requestHash !== request.hash) throw new Refused('WRONG_TEXT');
    if (payload.decision !== 'approved' && payload.decision !== 'denied') throw new Refused('WRONG_DECISION');
    // A wrong number means that the person is not looking at your sign-in screen.
    const approved = payload.decision === 'approved' && (request.number === null || payload.number === request.number);
    request.finish(approved ? 'approved' : 'denied', payload.reported === true, copyEnvelope(body as SignedEnvelope));
    return {};
  }

  private async open(body: unknown, type: string) {
    const result = await verifyEnvelope(body, { audience: this.service });
    if (!result.valid) throw new Refused(result.reason);
    const payload = parseObject(result.envelope.payload);
    if (payload?.type !== type) throw new Refused('WRONG_TYPE');
    return { payload, envelope: result.envelope, signer: result.signer };
  }

  private async sign(body: Record<string, unknown>): Promise<SignedText> {
    const message = JSON.stringify(body);
    return { address: this.signer.address, message, signature: await this.signer.signMessage(message) };
  }
}

export type VerifyProofResult =
  | { valid: true; approved: boolean; title: string; facts: Record<string, string>; answeredAt: number }
  | { valid: false };

/**
 * Checks a stored proof, even years later. `service` and `person` are the addresses that you expect: your own,
 * and the one that was linked to the account. For sign-in, the proof does not show which number was right.
 */
export async function verifyApprovalProof(
  proof: ApprovalProof,
  expected: { service: string; person: string },
): Promise<VerifyProofResult> {
  try {
    const { request, answer } = proof;
    if (request.address.toLowerCase() !== expected.service.toLowerCase()) return { valid: false };
    if (!(await verifyMessage(request.address, request.message, request.signature))) return { valid: false };
    const asked = parseObject(request.message);
    // The envelope expired long ago. What matters is that it was valid when it was signed.
    const answeredAt = answer.envelope.timestamp;
    const result = await verifyEnvelope(answer, { address: expected.person, audience: String(asked?.service), now: answeredAt });
    if (!asked || !result.valid) return { valid: false };
    const said = parseObject(result.envelope.payload);
    if (
      asked.type !== REQUEST_TYPE ||
      asked.to !== result.signer ||
      said?.type !== ANSWER_TYPE ||
      said.request !== asked.id ||
      said.requestHash !== (await textHash(request.message)) ||
      (said.decision !== 'approved' && said.decision !== 'denied')
    ) {
      return { valid: false };
    }
    const facts = (asked.facts as { label: string; value: string }[]).map((f) => [f.label, f.value] as const);
    return { valid: true, approved: said.decision === 'approved', title: String(asked.title), facts: Object.fromEntries(facts), answeredAt };
  } catch {
    return { valid: false };
  }
}

// ── helpers ────────────────────────────────────────────────

const textHash = async (text: string) => bytesToHex(await sha256(utf8(text)));

function checkText(value: unknown, name: string, max: number): string {
  if (typeof value !== 'string' || value.trim() === '') throw new TypeError(`${name} must be text`);
  if (value.length > max) throw new RangeError(`${name} can have at most ${max} characters`);
  if (MISLEADING.test(value)) throw new TypeError(`${name} has line breaks or invisible characters`);
  return value;
}

function checkAccount(account: unknown): void {
  if (typeof account !== 'string' || account === '') throw new TypeError('the account must be a non-empty string');
}

function checkTtl(ms: number): number {
  if (!Number.isInteger(ms) || ms <= 0 || ms > MAX_APPROVAL_TTL_MS) {
    throw new RangeError(`ttlMs must be an integer in 1..${MAX_APPROVAL_TTL_MS}`);
  }
  return ms;
}

/** 10 to 99, each equally likely. */
function twoDigits(): string {
  for (;;) {
    const [byte] = randomBytes(1);
    if (byte < 180) return String(10 + (byte % 90));
  }
}

function parseObject(text: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(text);
    return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** Only the known fields, so that nothing unsigned ends up in a proof. */
const copyEnvelope = ({ envelope, address, signature }: SignedEnvelope): SignedEnvelope => ({ envelope: { ...envelope }, address, signature });
