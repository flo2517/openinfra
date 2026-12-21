package faucet

import "net/http"

// pageHTML is the faucet's single web page. It has no user data in it: the
// script reads the address from the form and POSTs it to the same origin's
// /faucet endpoint, then shows the answer as text.
const pageHTML = `<!doctype html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OpenInfra testnet faucet</title>
<style>
body { font-family: system-ui, sans-serif; max-width: 40rem; margin: 3rem auto; padding: 0 1rem; color: #1a1a1a; }
input { width: 100%; font: inherit; padding: 0.5rem; box-sizing: border-box; }
button { font: inherit; padding: 0.5rem 1rem; margin-top: 0.75rem; }
#result { margin-top: 1rem; white-space: pre-wrap; }
.note { color: #555; font-size: 0.9rem; }
</style>
</head>
<body>
<h1>Faucet du testnet OpenInfra</h1>
<p>Jetons de test sans valeur. Vous en recevez une quantité limitée par adresse et par jour (UTC).</p>
<form id="form">
<label for="address">Adresse du compte (64 caractères hexadécimaux, préfixe 0x accepté)</label>
<input id="address" name="address" autocomplete="off" spellcheck="false" required>
<button type="submit">Demander des jetons</button>
</form>
<div id="result" role="status"></div>
<p class="note">Le quota quotidien est réinitialisé à minuit UTC. Le réseau de test peut être remis à zéro à tout moment.</p>
<script>
const form = document.getElementById("form");
const result = document.getElementById("result");
form.addEventListener("submit", async (event) => {
  event.preventDefault();
  result.textContent = "Envoi…";
  const address = document.getElementById("address").value.trim();
  try {
    const response = await fetch("/faucet", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ address }),
    });
    const text = await response.text();
    if (response.ok) {
      const body = JSON.parse(text);
      result.textContent = "Jetons accordés : " + body.granted;
    } else if (response.status === 504) {
      result.textContent = "Transfert non confirmé : vérifiez le solde avant de redemander.";
    } else {
      result.textContent = "Refusé (" + response.status + ") : " + text.trim();
    }
  } catch (error) {
    result.textContent = "Erreur réseau : " + error;
  }
});
</script>
</body>
</html>
`

// Page serves the faucet's web page at any GET path that the mux routes to it.
func Page() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'")
		_, _ = w.Write([]byte(pageHTML))
	})
}
