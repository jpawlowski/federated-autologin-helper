// Break-glass sign-in.
//
// Deliberately dependency-free: this page has to work when as little as possible is
// working, which is the entire reason the path exists.

const button = document.getElementById("signin");
const status = document.getElementById("status");

function fromBase64Url(value) {
  const padded = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(padded + "===".slice((padded.length + 3) % 4));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

function toBase64Url(buffer) {
  return btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

button?.addEventListener("click", async () => {
  button.disabled = true;
  status.textContent = "Waiting for your security key…";

  try {
    const begun = await fetch("/admin/breakglass/begin", { method: "POST" });
    if (!begun.ok) throw new Error(await begun.text());

    const options = (await begun.json()).publicKey;
    options.challenge = fromBase64Url(options.challenge);
    if (options.allowCredentials) {
      options.allowCredentials = options.allowCredentials.map((c) => ({
        ...c,
        id: fromBase64Url(c.id),
      }));
    }

    const assertion = await navigator.credentials.get({ publicKey: options });

    const finished = await fetch("/admin/breakglass/finish", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: assertion.id,
        rawId: toBase64Url(assertion.rawId),
        type: assertion.type,
        response: {
          authenticatorData: toBase64Url(assertion.response.authenticatorData),
          clientDataJSON: toBase64Url(assertion.response.clientDataJSON),
          signature: toBase64Url(assertion.response.signature),
          userHandle: assertion.response.userHandle
            ? toBase64Url(assertion.response.userHandle)
            : null,
        },
      }),
    });

    if (!finished.ok) throw new Error(await finished.text());
    window.location.href = (await finished.json()).redirect;
  } catch (error) {
    // The message from the server is shown as-is: a refusal because the role snapshot
    // is stale needs to say so, or an owner is left guessing.
    status.textContent = error.message || "Sign-in failed.";
    button.disabled = false;
  }
});
