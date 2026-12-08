/**
 * Runtime shape checks for untrusted protocol objects.
 *
 * TypeScript interfaces do not protect runtime parsers from accessor-backed
 * objects, custom prototypes, or sparse arrays. These helpers accept ordinary
 * JSON-like data objects only and reject accessor properties without reading
 * them. They are not intended to make hostile Proxy traps side-effect free.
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
    if (prototype !== Object.prototype && prototype !== null) return false;

    const descriptors = Object.getOwnPropertyDescriptors(value);
    return Reflect.ownKeys(descriptors).every((key) => {
      const descriptor = descriptors[key as keyof typeof descriptors];
      return descriptor !== undefined && Object.hasOwn(descriptor, "value");
    });
  } catch {
    return false;
  }
}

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

/** Return a field only when it is an own data property (never invoke a getter). */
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
