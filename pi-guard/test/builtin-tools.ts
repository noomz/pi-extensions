/** pi's built-in tools as pi.getAllTools() lists them (SPEC-decidable I.admit), for the fake pi in extension tests. */
export const BUILTIN_TOOLS = ["read", "grep", "find", "ls", "bash", "edit", "write"].map((name) => ({ name, sourceInfo: { path: `builtin:${name}`, source: "builtin", scope: "user", origin: "top-level" } }));
export const getAllTools = () => BUILTIN_TOOLS;
