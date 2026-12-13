import { opencodeGlmReasoningFields } from "../opencode/reasoning-policy.mjs";

const MAXIMUM_EFFORT_BY_PROVIDER = Object.freeze({
  navyai: "max",
  linkapi: "high",
});
const NANOGPT_GLM_REASONING_CEILINGS = new Map([
  ["glm-5.1", "high"],
  ["glm-5.2", "max"],
  ["glm-5.3", "max"],
  ["glm-5.3-flash", "max"],
  // NanoGPT answers 400 to `xhigh` for glm-5.4:thinking: "Supported values are: high, max".
  ["glm-5.4", "max"],
]);
const REASONING_EFFORT_ORDER = Object.freeze([
  "none",
  "minimal",
  "low",
  "medium",
  "high",
  "xhigh",
  "max",
]);

function normalizedCandidate(candidate) {
  return {
    provider:
      typeof candidate?.provider === "string"
        ? candidate.provider.toLowerCase()
        : "",
    family:
      typeof candidate?.family === "string"
        ? candidate.family.toLowerCase()
        : "",
    model:
      typeof candidate?.model === "string"
        ? candidate.model.toLowerCase()
        : "",
  };
}

export function maximumReasoningProfile(candidate) {
  const { provider, family, model } = normalizedCandidate(candidate);

  if (provider === "opencode") {
    // Kimi K2.6 exposes fixed native thinking through OpenCode Go without a
    // supported effort overlay. OpenCode GLM 5.3 and 5.2 accept `max`.
    return family === "glm"
      ? { mode: "max", effort: "max", fields: opencodeGlmReasoningFields() }
      : { mode: "max", effort: "native", fields: {} };
  }

  if (provider === "openrouter") {
    // OpenRouter maps xhigh to GLM 5.2's native maximum. High is the strongest
    // portable reasoning profile for Kimi and other routed reasoning models.
    const effort = family === "glm" ? "xhigh" : "high";
    return {
      mode: "max",
      effort,
      fields: { reasoning: { effort } },
    };
  }

  if (provider === "cline-pass") {
    // Cline takes OpenRouter's reasoning object; GLM and MiMo accept xhigh.
    return {
      mode: "max",
      effort: "xhigh",
      fields: { reasoning: { effort: "xhigh" } },
    };
  }

  if (provider === "nanogpt") {
    // Model-specific GLM tiers override the generic API's xhigh spelling.
    const modelName = model.split("/").at(-1).split(":", 1)[0];
    const effort = model.includes("glm-5.3-flash-uncensored")
      ? "high"
      : NANOGPT_GLM_REASONING_CEILINGS.get(modelName) ?? "xhigh";
    return {
      mode: "max",
      effort,
      fields: { reasoning_effort: effort },
    };
  }

  const effort = MAXIMUM_EFFORT_BY_PROVIDER[provider];
  if (effort) {
    return {
      mode: "max",
      effort,
      fields: { reasoning_effort: effort },
    };
  }

  throw new TypeError(`No maximum reasoning profile for provider: ${provider}`);
}

function reasoningFields(candidate, effort) {
  const { provider, family } = normalizedCandidate(candidate);
  const maximum = maximumReasoningProfile(candidate).effort;
  if (maximum === "native" || (provider === "opencode" && family !== "glm")) {
    return {};
  }
  // Some transports call their strongest tier `max`; `xhigh` is an alternate
  // gateway spelling and must not be forwarded to those contracts.
  const providerEffort =
    effort === "xhigh" && maximum === "max" ? "max" : effort;
  const requestedIndex = REASONING_EFFORT_ORDER.indexOf(providerEffort);
  const maximumIndex = REASONING_EFFORT_ORDER.indexOf(maximum);
  const mappedEffort = REASONING_EFFORT_ORDER[
    Math.min(requestedIndex, maximumIndex)
  ];
  if (provider === "openrouter" || provider === "cline-pass") {
    return { reasoning: { effort: mappedEffort } };
  }
  if (provider === "opencode" && family === "glm") {
    return opencodeGlmReasoningFields(mappedEffort);
  }
  return { reasoning_effort: mappedEffort };
}

export function requestedReasoningEffort(payload, candidate, configuredDefault) {
  if (payload.reasoning_effort != null) return payload.reasoning_effort;
  const { provider, model } = normalizedCandidate(candidate);
  if (provider === "nanogpt") return undefined;
  return provider === "opencode" && model === "glm-5.3-flash"
    ? "max"
    : configuredDefault;
}

export function applyReasoningPolicy(
  payload,
  candidate,
  { defaultEffort } = {},
) {
  const normalized = { ...payload };
  const explicitEffort = requestedReasoningEffort(normalized, candidate, defaultEffort);
  // NanoGPT owns the default thinking mode, including memory compaction.
  // Only an explicit caller effort should select an upstream effort overlay.
  if (normalizedCandidate(candidate).provider === "nanogpt" && explicitEffort === undefined) {
    return normalized;
  }
  if (
    explicitEffort !== undefined &&
    !REASONING_EFFORT_ORDER.includes(explicitEffort)
  ) {
    return normalized;
  }
  delete normalized.reasoning;
  delete normalized.reasoning_effort;
  const fields = explicitEffort === undefined
    ? maximumReasoningProfile(candidate).fields
    : reasoningFields(candidate, explicitEffort);
  if (Object.hasOwn(normalized, "thinking")) delete fields.thinking;
  return {
    ...normalized,
    ...fields,
  };
}
