/** Uniform stateless digest contract and immutable registry. */
/** Mutable incremental digest state returned by a HashHandler. */
export interface IncrementalHasher {
  /** Incorporate the next byte chunk into the digest state. */
  update(data: Uint8Array): unknown;
  /** Finalize the digest and return its bytes. */
  digest(): Uint8Array;
}
/** Uniform one-shot and incremental hashing operations for a registered algorithm. */
export interface HashHandler<Id extends string = string> {
  readonly id: Id; readonly name: string; readonly digestLengthBytes: number;
  digest(input: Uint8Array): Uint8Array; create(): IncrementalHasher;
}
/** Construction options for adapting a concrete one-shot/incremental hash primitive. */
export interface MajikHashHandlerOptions<Id extends string = string> {
  readonly id: Id; readonly name: string; readonly digestLengthBytes: number;
  readonly digest: (input: Uint8Array) => Uint8Array;
  readonly create: () => IncrementalHasher;
}
/** Validating adapter for one synchronous digest implementation. */
/** Validating adapter that enforces the declared algorithm ID and digest length. */
export class MajikHashHandler<Id extends string = string> implements HashHandler<Id> {
  readonly id: Id; readonly name: string; readonly digestLengthBytes: number;
  readonly #digest: MajikHashHandlerOptions<Id>["digest"];
  readonly #create: MajikHashHandlerOptions<Id>["create"];
  /** Create an immutable handler from the supplied digest functions and metadata. */
  constructor(options: MajikHashHandlerOptions<Id>) {
    if (!options || typeof options !== "object" || typeof options.id !== "string" ||
        options.id.length === 0 || typeof options.name !== "string" ||
        options.name.trim().length === 0 || !Number.isSafeInteger(options.digestLengthBytes) ||
        options.digestLengthBytes <= 0 || typeof options.digest !== "function" ||
        typeof options.create !== "function") {
      throw new TypeError("Hash handler requires an id, name, positive digest length, digest, and create function");
    }
    this.id = options.id; this.name = options.name;
    this.digestLengthBytes = options.digestLengthBytes;
    this.#digest = options.digest; this.#create = options.create;
    Object.freeze(this);
  }
  /** Hash one complete byte array and validate the primitive's digest length. */
  digest(input: Uint8Array): Uint8Array {
    if (!(input instanceof Uint8Array)) throw new TypeError("Hash input must be a Uint8Array");
    const output = this.#digest(input);
    if (!(output instanceof Uint8Array) || output.byteLength !== this.digestLengthBytes) {
      throw new TypeError(`${this.name} handler returned an invalid digest length`);
    }
    return Uint8Array.from(output);
  }
  /** Create an independent incremental state for a streaming digest operation. */
  create(): IncrementalHasher {
    const writer = this.#create();
    if (!writer || typeof writer.update !== "function" || typeof writer.digest !== "function") {
      throw new TypeError(`${this.name} handler returned an invalid incremental writer`);
    }
    return writer;
  }
}
/** Read-only registry that rejects duplicate algorithm identifiers. */
/** Immutable lookup table for validated hash handlers. */
export class HashHandlerRegistry<Id extends string = string> {
  readonly #handlers: ReadonlyMap<Id, HashHandler<Id>>;
  /** Register a unique set of handlers; duplicate IDs are rejected. */
  constructor(handlers: readonly HashHandler<Id>[]) {
    const registry = new Map<Id, HashHandler<Id>>();
    for (const handler of handlers) {
      if (registry.has(handler.id)) throw new TypeError(`Duplicate hash handler: ${handler.id}`);
      registry.set(handler.id, handler);
    }
    this.#handlers = registry; Object.freeze(this);
  }
  /** Return the handler for an ID, or undefined when it is not registered. */
  get(id: Id): HashHandler<Id> | undefined { return this.#handlers.get(id); }
  /** Return a frozen snapshot of registered handlers. */
  list(): readonly HashHandler<Id>[] { return Object.freeze([...this.#handlers.values()]); }
  /** Check whether an algorithm ID has a registered handler. */
  has(id: Id): boolean { return this.#handlers.has(id); }
}
