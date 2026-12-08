const STANDARD_OBJECT_PROTOTYPE_KEYS = new Set([
  "constructor",
  "__defineGetter__",
  "__defineSetter__",
  "hasOwnProperty",
  "__lookupGetter__",
  "__lookupSetter__",
  "isPrototypeOf",
  "propertyIsEnumerable",
  "toLocaleString",
  "toString",
  "valueOf",
  "__proto__",
]);

function hasUnpollutedObjectPrototype(): boolean {
  try {
    const keys = Reflect.ownKeys(Object.prototype);
    return (
      keys.length === STANDARD_OBJECT_PROTOTYPE_KEYS.size &&
      keys.every(
        (key) =>
          typeof key === "string" &&
          STANDARD_OBJECT_PROTOTYPE_KEYS.has(key),
      )
    );
  } catch {
    return false;
  }
}

/**
 * Check that a value is an ordinary JSON-like data record suitable for an
 * untrusted protocol parser. It must have an accepted prototype and own,
 * enumerable data properties only; accessors, symbols, unexpected prototypes,
 * and a polluted Object.prototype are rejected. Hostile Proxy traps cannot be
 * made side-effect free by these runtime shape checks.
 */
export function isPlainDataRecord(
  value: unknown,
): value is Record<string, unknown> {
  if (
    value === null ||
    typeof value !== "object" ||
    Array.isArray(value) ||
    value instanceof Uint8Array
  ) {
    return false;
  }

  try {
    const prototype = Object.getPrototypeOf(value);
    if (prototype === Object.prototype && !hasUnpollutedObjectPrototype()) {
      return false;
    }
    if (prototype !== Object.prototype && prototype !== null) return false;

    const ownKeys = Reflect.ownKeys(value);
    if (ownKeys.some((key) => typeof key !== "string")) return false;
    const descriptors = Object.getOwnPropertyDescriptors(value);
    return ownKeys.every((key) => {
      const descriptor = descriptors[key as keyof typeof descriptors];
      return (
        descriptor !== undefined &&
        Object.hasOwn(descriptor, "value") &&
        descriptor.enumerable === true
      );
    });
  } catch {
    return false;
  }
}

/** Check that an array is dense and contains only ordinary own data elements. */
export function isDenseDataArray(
  value: unknown,
  maxLength = Number.MAX_SAFE_INTEGER,
): value is unknown[] {
  if (!Array.isArray(value)) return false;

  try {
    if (
      Object.getPrototypeOf(value) !== Array.prototype ||
      !Number.isSafeInteger(value.length) ||
      value.length > maxLength
    ) {
      return false;
    }

    const descriptors = Object.getOwnPropertyDescriptors(value);
    if (Reflect.ownKeys(descriptors).length !== value.length + 1) {
      return false;
    }

    for (let index = 0; index < value.length; index++) {
      const descriptor = descriptors[String(index)];
      if (
        descriptor === undefined ||
        !Object.hasOwn(descriptor, "value") ||
        descriptor.enumerable !== true
      ) {
        return false;
      }
    }

    return true;
  } catch {
    return false;
  }
}

/** Return an own data property without invoking a getter; accessors return undefined. */
export function getOwnDataProperty(
  value: unknown,
  key: string,
): unknown {
  if (value === null || typeof value !== "object") return undefined;
  try {
    const descriptor = Object.getOwnPropertyDescriptor(value, key);
    return descriptor && Object.hasOwn(descriptor, "value")
      ? descriptor.value
      : undefined;
  } catch {
    return undefined;
  }
}

/** Check whether UTF-8 encoding exceeds a byte limit without allocating a copy of attacker input. */
export function exceedsUtf8ByteLimit(value: string, maxBytes: number): boolean {
  let bytes = 0;
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code <= 0x7f) bytes += 1;
    else if (code <= 0x7ff) bytes += 2;
    else if (
      code >= 0xd800 &&
      code <= 0xdbff &&
      index + 1 < value.length &&
      value.charCodeAt(index + 1) >= 0xdc00 &&
      value.charCodeAt(index + 1) <= 0xdfff
    ) {
      bytes += 4;
      index++;
    } else {
      bytes += 3;
    }
    if (bytes > maxBytes) return true;
  }
  return false;
}
