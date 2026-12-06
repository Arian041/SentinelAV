// SentinelAV Web Protection — avertit si une page suspecte est ouverte.
// Nécessite le serveur local SentinelAV actif : python -m sentinel.webprotect (port 8765)
chrome.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (details.frameId !== 0) return;
  try {
    const resp = await fetch("http://127.0.0.1:8765/check?url=" + encodeURIComponent(details.url));
    const data = await resp.json();
    if (data.blocked) {
      chrome.notifications.create({
        type: "basic",
        iconUrl: "icon.png",
        title: "🛡 SentinelAV — lien bloqué",
        message: data.url + " : " + data.reason,
        priority: 2
      });
    }
  } catch (e) {
    // serveur local absent : on ne bloque rien, on ignore silencieusement
  }
});
