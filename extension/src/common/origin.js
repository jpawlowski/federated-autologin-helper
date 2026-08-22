// How a server address becomes an identifier.
//
// One definition, because two would be a security bug rather than an inconsistency: the
// content script decides with it whether a message may be answered, and the background
// decides with it which server a message is about. If those two ever normalised
// differently, the gate would admit what the lookup then failed to match — silently.

/** A stable identifier derived from the URL, used to key keys, sessions and choices. */
export function identifierFor(url) {
  try {
    return new URL(url).origin;
  } catch {
    return String(url);
  }
}
