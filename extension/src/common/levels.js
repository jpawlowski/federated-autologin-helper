// The input escalation levels, shared by the background and the content script.
//
// Kept separate so the background can name a level in a plan without importing anything
// that touches the DOM.

export const LEVELS = {
  /** Native value setter. Invisible to password managers; the default. */
  NATIVE_SETTER: "native_setter",

  /** Full key sequence per character. Convinces fields that watch for typing. */
  SYNTHETIC_KEYS: "synthetic_keys",

  /**
   * Genuine browser events through the debugger interface.
   *
   * The only thing that satisfies an event.isTrusted check. Chrome only, shows a visible
   * banner, and excluded from store builds entirely.
   */
  CDP_INPUT: "cdp_input",
};
