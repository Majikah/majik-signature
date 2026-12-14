import { describe, expect, it } from "vitest";
import { KeyId } from "@majikah/majik-key";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  resolveSignatureAlgorithms,
  signatureAlgorithmIds,
} from "../src/core/signature/index.js";
import {
  SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS,
  SIGNATURE_PROFILE_HYBRID_LIGHT_ALGORITHMS,
  SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
  SIGNATURE_PROFILE_MAXIMUM_PQ_ALGORITHMS,
} from "../src/core/signature/profiles.js";

const profiles = [
  {
    name: "Hybrid Standard",
    algorithms: SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS,
    expected: [KeyId.ED25519, KeyId.ML_DSA_87],
  },
  {
    name: "Hybrid Light",
    algorithms: SIGNATURE_PROFILE_HYBRID_LIGHT_ALGORITHMS,
    expected: [KeyId.ED25519, KeyId.ML_DSA_44],
  },
  {
    name: "PQ Hybrid Compact",
    algorithms: SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
    expected: [KeyId.ML_DSA_87, KeyId.SLH_DSA_SHA2_128S],
  },
  {
    name: "Maximum PQ",
    algorithms: SIGNATURE_PROFILE_MAXIMUM_PQ_ALGORITHMS,
    expected: [KeyId.ML_DSA_87, KeyId.SLH_DSA_SHAKE_256S],
  },
] as const;

describe("signature profile presets", () => {
  it.each(profiles)("$name exposes a frozen, resolvable algorithm tuple", ({ algorithms, expected }) => {
    expect(Object.isFrozen(algorithms)).toBe(true);
    expect(algorithms).toEqual(expected);
    expect(signatureAlgorithmIds(resolveSignatureAlgorithms(algorithms))).toEqual(
      [...expected].sort(),
    );
  });

  it("keeps the existing default API aligned with Hybrid Standard", () => {
    expect(DEFAULT_SIGNATURE_ALGORITHMS).toBe(
      SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS,
    );
    expect(DEFAULT_SIGNATURE_ALGORITHMS).toEqual([
      KeyId.ED25519,
      KeyId.ML_DSA_87,
    ]);
  });
});
