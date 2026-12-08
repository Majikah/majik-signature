/** Uniform stateless digest contract and immutable registry. */
export interface IncrementalHasher {
  update(data: Uint8Array): unknown;
  digest(): Uint8Array;
}
export interface HashHandler<Id extends string = string> {
  readonly id: Id; readonly name: string; readonly digestLengthBytes: number;
  digest(input: Uint8Array): Uint8Array; create(): IncrementalHasher;
}
export interface MajikHashHandlerOptions<Id extends string = string> {
  readonly id: Id; readonly name: string; readonly digestLengthBytes: number;
  readonly digest: (input: Uint8Array) => Uint8Array;
  readonly create: () => IncrementalHasher;
}
/** Validating adapter for one synchronous digest implementation. */
export class MajikHashHandler<Id extends string = string> implements HashHandler<Id> {
  readonly id: Id; readonly name: string; readonly digestLengthBytes: number;
  readonly #digest: MajikHashHandlerOptions<Id>["digest"];
  readonly #create: MajikHashHandlerOptions<Id>["create"];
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
  digest(input: Uint8Array): Uint8Array {
    if (!(input instanceof Uint8Array)) throw new TypeError("Hash input must be a Uint8Array");
    const output = this.#digest(input);
    if (!(output instanceof Uint8Array) || output.byteLength !== this.digestLengthBytes) {
      throw new TypeError(`${this.name} handler returned an invalid digest length`);
    }
    return Uint8Array.from(output);
  }
  create(): IncrementalHasher {
    const writer = this.#create();
    if (!writer || typeof writer.update !== "function" || typeof writer.digest !== "function") {
      throw new TypeError(`${this.name} handler returned an invalid incremental writer`);
    }
    return writer;
  }
}
/** Read-only registry that rejects duplicate algorithm identifiers. */
export class HashHandlerRegistry<Id extends string = string> {
  readonly #handlers: ReadonlyMap<Id, HashHandler<Id>>;
  constructor(handlers: readonly HashHandler<Id>[]) {
    const registry = new Map<Id, HashHandler<Id>>();
    for (const handler of handlers) {
      if (registry.has(handler.id)) throw new TypeError(`Duplicate hash handler: ${handler.id}`);
      registry.set(handler.id, handler);
    }
    this.#handlers = registry; Object.freeze(this);
  }
  get(id: Id): HashHandler<Id> | undefined { return this.#handlers.get(id); }
  list(): readonly HashHandler<Id>[] { return Object.freeze([...this.#handlers.values()]); }
  has(id: Id): boolean { return this.#handlers.has(id); }
}
